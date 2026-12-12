//! The typed dispatcher. Every call: exact name → capability → policy decision for the
//! `Agent` caller → strict argument parsing → handler → audit record. Nothing in the
//! arguments or in any artifact can change the decision.
use crate::chain;
use crate::imports::ImportRoot;
use crate::input::Args;
use crate::oak;
use crate::provider::{ReadProvider, Unavailable};
use crate::qwatch;
use crate::raeto;
use crate::verify::{self, ProviderInfo};
use qlayer_agent_policy::approval::{self, NewRequest, State, Store};
use qlayer_agent_policy::audit::{AuditLog, Record, truncate};
use qlayer_agent_policy::error::{Denial, ErrorCode, deny};
use qlayer_agent_policy::{Caller, Capability, Level, Policy, authorize, resolve_tool};
use qlayer_raeto::{canonical::canonical, record, trust};
use qlayer_types::AlgorithmId;
use serde_json::{Value, json};
use std::time::Duration;

pub struct Service {
    pub policy: Policy,
    audit: AuditLog,
    imports: Option<ImportRoot>,
    store: Option<Store>,
    rt: tokio::runtime::Runtime,
}

pub struct ToolResult {
    pub value: Value,
    pub is_error: bool,
}

fn artifact_schema(description: &str) -> Value {
    json!({
        "type": "object",
        "description": description,
        "additionalProperties": false,
        "properties": {
            "importId": {"type": "string", "pattern": "^[A-Za-z0-9_-][A-Za-z0-9._-]{0,95}$",
                "description": "File name of an artifact the user placed in the import directory"},
            "base64": {"type": "string", "description": "The artifact bytes, base64"},
            "text": {"type": "string", "description": "The artifact as text, exactly as another tool returned it (UTF-8). Use when no import directory is available"}
        },
        "oneOf": [{"required": ["importId"]}, {"required": ["base64"]}, {"required": ["text"]}]
    })
}

fn object(props: Value, required: &[&str]) -> Value {
    json!({"type": "object", "additionalProperties": false, "properties": props, "required": required})
}

const CHAIN_ID: &str = "Chain id; only networks in the operator policy (default: Robinhood Chain testnet 46630, and mainnet 4663 for reads)";

fn agent_id_schema() -> Value {
    json!({"type": "string", "pattern": "^(0|[1-9][0-9]{0,77})$",
           "description": "ERC-8004 agent id on Robinhood Chain mainnet, in decimal (for example \"20515\")"})
}

impl Service {
    pub fn new(policy: Policy) -> Result<Self, String> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("runtime: {e}"))?;
        let store = match (&policy.signing.state_dir, policy.signing.enabled) {
            (Some(d), true) => Some(Store::open(d).map_err(|e| e.to_string())?),
            _ => None,
        };
        Ok(Self {
            audit: AuditLog::new(policy.audit_log.clone()),
            imports: policy.imports.as_deref().map(ImportRoot::new),
            store,
            rt,
            policy,
        })
    }

    fn timeout(&self) -> Duration {
        Duration::from_secs(self.policy.limits.verification_timeout_seconds)
    }

    /// Tools the agent can discover: enabled read capabilities, plus attestation staging
    /// when the operator switched signing on. Never signing itself or registry writes.
    pub fn tools(&self) -> Vec<Value> {
        Capability::ALL
            .into_iter()
            .filter(|c| {
                c.tool_name().is_some() && authorize(&self.policy, Caller::Agent, *c).is_ok()
            })
            .map(|c| self.describe(c))
            .collect()
    }

    fn describe(&self, c: Capability) -> Value {
        let (title, description, schema, open_world) = match c {
            Capability::Status => (
                "Status",
                "Runtime status: provider health, configured networks, enabled capabilities and policy revision.",
                object(json!({}), &[]),
                false,
            ),
            Capability::Algorithms => (
                "Algorithms",
                "Exact algorithm identifiers the native provider supports, with what they are and are not.",
                object(json!({}), &[]),
                false,
            ),
            Capability::VerifyProof => (
                "Verify a QLP-001 proof",
                "Verifies a QLP-001 bundle with the native provider. Reports format, payload integrity and signature separately; with chain=true also identity binding, key status and anchoring.",
                object(
                    json!({
                        "proof": artifact_schema("The QLP-001 bundle (JSON)"),
                        "payload": artifact_schema("The signed payload bytes (optional; without it payload integrity is not checked)"),
                        "chain": {"type": "boolean", "description": "Also read the registries on the proof's chain"}
                    }),
                    &["proof"],
                ),
                true,
            ),
            Capability::VerifyReceipt => (
                "Verify a selected receipt",
                "Verifies a QLP-001 attestation over a receipt the user selected (for example an exported Oak approval receipt or receipt log). For Oak's format it also checks the receipt hash chain, which can show tampering but not who issued it. Receipt provenance and transaction evidence are reported separately and are not inferred from the signature.",
                object(
                    json!({
                        "receipt": artifact_schema("The exact receipt bytes that were signed: one receipt line, or a whole log ending in a newline"),
                        "proof": artifact_schema("The QLP-001 bundle over the receipt"),
                        "receiptLog": artifact_schema("Optional: the Oak approval-receipts.jsonl the receipt should appear in"),
                        "chain": {"type": "boolean"}
                    }),
                    &["receipt", "proof"],
                ),
                true,
            ),
            Capability::InspectQuantumReport => (
                "Inspect an Oak quantum-check report",
                "Checks a selected oak_quantum_check output against Oak's documented fields; optionally compares it with QLAYER's own observation of the same address.",
                object(
                    json!({
                        "report": artifact_schema("The oak_quantum_check JSON output"),
                        "crossCheck": object(json!({"chainId": {"type": "integer", "minimum": 1}, "address": {"type": "string", "pattern": "^0x[0-9a-fA-F]{40}$"}}), &["chainId", "address"])
                    }),
                    &["report"],
                ),
                true,
            ),
            Capability::IdentityGet => (
                "Read a QID",
                "Reads a QLAYER identity (controller, key count, active key version) from the registry.",
                object(
                    json!({
                        "chainId": {"type": "integer", "description": CHAIN_ID},
                        "qid": {"type": "string", "pattern": "^0x[0-9a-fA-F]{64}$"}
                    }),
                    &["chainId", "qid"],
                ),
                true,
            ),
            Capability::KeyHistory => (
                "Key history",
                "Reads every key version of a QID: key hash, algorithm, registration and revocation blocks.",
                object(
                    json!({
                        "chainId": {"type": "integer", "description": CHAIN_ID},
                        "qid": {"type": "string", "pattern": "^0x[0-9a-fA-F]{64}$"}
                    }),
                    &["chainId", "qid"],
                ),
                true,
            ),
            Capability::ProofStatus => (
                "Anchor status",
                "Reads whether a proof commitment is anchored in the proof registry, and by which identity and key version.",
                object(
                    json!({
                        "chainId": {"type": "integer", "description": CHAIN_ID},
                        "commitment": {"type": "string", "pattern": "^0x[0-9a-fA-F]{64}$"}
                    }),
                    &["chainId", "commitment"],
                ),
                true,
            ),
            Capability::CryptoBenchmark => (
                "Fixed crypto benchmark",
                "Runs a fixed suite on this machine with throw-away keys: sign-verify-v1 (timings and sizes) or tamper-v1 (changed message, signature and key must be rejected).",
                object(
                    json!({
                        "suite": {"type": "string", "enum": ["sign-verify-v1", "tamper-v1"]}
                    }),
                    &["suite"],
                ),
                false,
            ),
            Capability::QuantumAssess => (
                "Key exposure observation",
                "Observes whether a public address's secp256k1 public key is visible on chain (key_visible / no_signature_seen / unknown). Not a quantum-safety rating.",
                object(
                    json!({
                        "chainId": {"type": "integer", "description": CHAIN_ID},
                        "address": {"type": "string", "pattern": "^0x[0-9a-fA-F]{40}$"}
                    }),
                    &["chainId", "address"],
                ),
                true,
            ),
            Capability::AttestationStatus => (
                "Attestation status",
                "Where a staged attestation stands; returns the public QLP-001 bundle once the operator approved and signed it.",
                object(
                    json!({
                        "requestId": {"type": "string", "pattern": "^[0-9a-f]{32}$"}
                    }),
                    &["requestId"],
                ),
                false,
            ),
            Capability::PrepareAttestation => (
                "Prepare an attestation",
                "Stages a selected artifact for a post-quantum attestation. Nothing is signed: the operator reviews and approves it at a local terminal with `qlayer-agent approve`.",
                object(
                    json!({
                        "artifact": artifact_schema("The bytes to attest"),
                        "purpose": {"type": "string", "enum": self.policy.signing.purposes},
                        "mediaType": {"type": "string", "maxLength": 127},
                        "keyId": {"type": "string", "enum": self.policy.signing.allowed_keys}
                    }),
                    &["artifact", "purpose", "mediaType", "keyId"],
                ),
                false,
            ),
            Capability::RaetoRecordVerify => (
                "Verify a Raeto account record",
                "RecordGuard. Reads an agent's Raeto account record (raeto-account/v1) from Robinhood Chain mainnet and checks it independently: the five checks of Raeto's reference verifier (found, files, chain, anchors, corrections), the profile's own rules, and source finality. One status per check (PASS, FAIL, UNAVAILABLE, NOT_CHECKED). The figures are Raeto's statement and are not checked; this is not a credit or trust assessment.",
                object(json!({"agentId": agent_id_schema()}), &["agentId"]),
                true,
            ),
            Capability::RaetoTrustVerify => (
                "Verify a Raeto trust answer",
                "RecordGuard. Fetches Raeto's public Trust API answer for an agent and checks its EIP-712 signatures against Raeto's pinned attester (domain, types, signer, agent, validity), compares the readable fields with the signed values, and lists what no signature covers. Never judges the agent: Raeto's verdict is not repeated as a QLAYER result.",
                object(
                    json!({
                        "agentId": agent_id_schema(),
                        "crossCheckRecord": {"type": "boolean", "description": "Also read the on-chain record and check that the signed latestStatement is one of its statements"}
                    }),
                    &["agentId"],
                ),
                true,
            ),
            Capability::RaetoRecordAttest => (
                "Stage an attestation of a Raeto record check",
                "RecordGuard. Checks the record again and stages QLAYER's exact report bytes for a post-quantum attestation; the model never supplies or edits the report. Nothing is signed: the operator reviews and approves at a local terminal with `qlayer-agent approve`. The attestation is QLAYER's statement about what it checked, never Raeto's issuer signature.",
                object(
                    json!({
                        "agentId": agent_id_schema(),
                        "purpose": {"type": "string", "enum": self.policy.signing.purposes},
                        "keyId": {"type": "string", "enum": self.policy.signing.allowed_keys}
                    }),
                    &["agentId", "purpose", "keyId"],
                ),
                true,
            ),
            _ => unreachable!("not an agent tool"),
        };
        json!({
            "name": c.tool_name().expect("agent tool"),
            "title": title,
            "description": description,
            "inputSchema": schema,
            "annotations": {
                "readOnlyHint": c.level() != Level::L2,
                "destructiveHint": false,
                "idempotentHint": c.level() != Level::L2,
                "openWorldHint": open_world,
            }
        })
    }

    /// Dispatches one tool call from the agent.
    pub fn call(&self, name: &str, args: &Value) -> ToolResult {
        let mut raw = [0u8; 8];
        let _ = getrandom::fill(&mut raw);
        let action_id = hex::encode(raw);
        let digest = approval::sha256_hex(args.to_string().as_bytes());
        let decided = resolve_tool(name).and_then(|c| {
            authorize(&self.policy, Caller::Agent, c)?;
            Ok(c)
        });
        let outcome = decided.and_then(|c| self.handle(c, args));
        let (decision, code) = match &outcome {
            Ok(_) => ("allow", None),
            Err(d) => ("deny", Some(d.code.as_str())),
        };
        self.audit.write(&Record {
            at: crate::now(),
            action_id: &action_id,
            caller: "agent",
            requested: truncate(name),
            decision,
            code,
            policy_revision: &self.policy.revision,
            digest: Some(&digest),
        });
        match outcome {
            Ok(value) => ToolResult {
                value,
                is_error: false,
            },
            Err(d) => ToolResult {
                value: json!({"error": d, "actionId": action_id}),
                is_error: true,
            },
        }
    }

    fn worker(&self) -> Result<ReadProvider, Denial> {
        ReadProvider::start(&self.policy.worker_path(), self.timeout())
            .map_err(|e| Denial::new(ErrorCode::Unavailable, format!("native provider: {e}")))
    }

    fn handle(&self, c: Capability, args: &Value) -> Result<Value, Denial> {
        let max = self.policy.limits.max_import_bytes;
        let depth = self.policy.limits.max_json_depth;
        let imports = self.imports.as_ref();
        match c {
            Capability::Status => {
                Args::new(args, &[])?;
                Ok(self.status())
            }
            Capability::Algorithms => {
                Args::new(args, &[])?;
                let caps = self
                    .worker()?
                    .capabilities()
                    .map_err(|e| Denial::new(ErrorCode::Unavailable, e.to_string()))?;
                let notes = |a: AlgorithmId| match a {
                    AlgorithmId::CellframeDilithiumMode1 => {
                        "Cellframe DAP Dilithium MODE_1 (pre-FIPS 204). Not ML-DSA and not interoperable with ML-DSA."
                    }
                    AlgorithmId::CellframeFalcon => {
                        "Cellframe DAP Falcon, upstream default parameters. Not a certified implementation."
                    }
                };
                Ok(json!({
                    "provider": caps.provider,
                    "providerVersion": caps.provider_version,
                    "abiVersion": caps.abi_version,
                    "algorithms": caps.algorithms.iter().map(|a| json!({"id": a.as_str(), "kind": "signature", "note": notes(*a)})).collect::<Vec<_>>(),
                    "providerNotes": caps.notes,
                    "notOffered": ["ML-DSA (FIPS 204)", "ML-KEM (FIPS 203, a key-establishment mechanism, not a signature)", "SPHINCS+ (disabled: upstream out-of-bounds read, R0-F4)"],
                }))
            }
            Capability::VerifyProof | Capability::VerifyReceipt => {
                let receipt = c == Capability::VerifyReceipt;
                let a = if receipt {
                    Args::new(args, &["receipt", "proof", "receiptLog", "chain"])?
                } else {
                    Args::new(args, &["proof", "payload", "chain"])?
                };
                let (proof, _) = a.artifact(
                    "proof",
                    imports,
                    max.min(qlayer_proof::strict::MAX_ENVELOPE_BYTES),
                )?;
                let payload = if receipt {
                    Some(a.artifact("receipt", imports, max)?)
                } else {
                    a.opt_artifact("payload", imports, max)?
                };
                let log = if receipt {
                    a.opt_artifact("receiptLog", imports, max)?
                } else {
                    None
                };
                let on_chain = a.opt_bool("chain")?;
                let oak = if receipt {
                    payload.as_ref().and_then(|p| {
                        oak::receipt_provenance(&p.0, log.as_ref().map(|l| l.0.as_slice()), depth)
                    })
                } else {
                    None
                };
                Ok(self.verify(
                    &proof,
                    payload.as_ref().map(|p| p.0.as_slice()),
                    on_chain,
                    receipt.then_some(oak),
                ))
            }
            Capability::InspectQuantumReport => {
                let a = Args::new(args, &["report", "crossCheck"])?;
                let (bytes, source) = a.artifact("report", imports, max)?;
                let (_, mut out) = oak::inspect_quantum_report(&bytes, depth)?;
                out["artifactSource"] = json!(source);
                if let Some(cc) = a.opt("crossCheck") {
                    let cc = Args::new(cc, &["chainId", "address"])?;
                    let (chain_id, address) = (cc.u64("chainId")?, cc.address("address")?);
                    let observed = self.rt.block_on(qwatch::assess(
                        &self.policy,
                        chain_id,
                        &address,
                        self.timeout(),
                    ));
                    // Oak's output does not name the wallet it describes, so two
                    // reports for different addresses can be byte-identical.
                    let binding = format!(
                        "The report does not name an address. That it describes {} is the \
                         caller's statement; QLAYER compared the claim with that address only.",
                        address
                    );
                    out["crossCheck"] = match observed {
                        Ok(o) => {
                            let reported = out["reported"]["status"]
                                .as_str()
                                .unwrap_or_default()
                                .to_string();
                            let agreement =
                                oak::compare(&reported, o["status"].as_str().unwrap_or_default());
                            json!({"agreement": agreement, "addressBinding": binding,
                                   "qlayerObservation": o})
                        }
                        Err(d) => json!({"agreement": "unavailable", "addressBinding": binding,
                                         "error": d}),
                    };
                }
                Ok(out)
            }
            Capability::IdentityGet | Capability::KeyHistory => {
                let a = Args::new(args, &["chainId", "qid"])?;
                let (chain_id, qid) = (a.u64("chainId")?, chain::word(&a.word("qid")?)?);
                self.rt.block_on(async {
                    let s = chain::open(&self.policy, chain_id, self.timeout()).await?;
                    if c == Capability::IdentityGet {
                        chain::identity(&s, qid).await
                    } else {
                        chain::key_history(&s, qid).await
                    }
                })
            }
            Capability::ProofStatus => {
                let a = Args::new(args, &["chainId", "commitment"])?;
                let (chain_id, commitment) =
                    (a.u64("chainId")?, chain::word(&a.word("commitment")?)?);
                self.rt.block_on(async {
                    let s = chain::open(&self.policy, chain_id, self.timeout()).await?;
                    chain::anchor(&s, commitment).await
                })
            }
            Capability::CryptoBenchmark => {
                let a = Args::new(args, &["suite"])?;
                let suite = a.str("suite", 32)?;
                let mut w = self.worker()?;
                let caps = w
                    .capabilities()
                    .map_err(|e| Denial::new(ErrorCode::Unavailable, e.to_string()))?;
                let result = match suite {
                    "sign-verify-v1" => w.bench(10),
                    "tamper-v1" => w.tamper(),
                    _ => {
                        return deny(
                            ErrorCode::InvalidInput,
                            "suite must be sign-verify-v1 or tamper-v1",
                        );
                    }
                }
                .map_err(|e| Denial::new(ErrorCode::Unavailable, e.to_string()))?;
                Ok(json!({
                    "suite": suite,
                    "evidenceLabel": "measured on this machine with throw-away keys",
                    "provider": caps.provider, "providerVersion": caps.provider_version,
                    "os": std::env::consts::OS, "arch": std::env::consts::ARCH,
                    "result": result,
                }))
            }
            Capability::QuantumAssess => {
                let a = Args::new(args, &["chainId", "address"])?;
                let (chain_id, address) = (a.u64("chainId")?, a.address("address")?);
                self.rt.block_on(qwatch::assess(
                    &self.policy,
                    chain_id,
                    &address,
                    self.timeout(),
                ))
            }
            Capability::AttestationStatus => {
                let a = Args::new(args, &["requestId"])?;
                let id = a.str("requestId", 32)?;
                let Some(store) = &self.store else {
                    return deny(
                        ErrorCode::PolicyDenied,
                        "signing is disabled in the operator policy",
                    );
                };
                if !approval::valid_id(id) {
                    return deny(ErrorCode::InvalidInput, "requestId must be 32 hex digits");
                }
                Ok(match store.state(id) {
                    State::Pending => {
                        json!({"requestId": id, "state": "pending", "next": "waiting for the operator at the local terminal"})
                    }
                    State::Rejected => json!({"requestId": id, "state": "rejected"}),
                    State::Unknown => json!({"requestId": id, "state": "unknown"}),
                    State::Consumed { result: false } => {
                        json!({"requestId": id, "state": "approved-no-result", "note": "approved but no result was recorded (for example a crash or a cancelled passphrase); it is not retried automatically"})
                    }
                    State::Consumed { result: true } => {
                        json!({"requestId": id, "state": "finished", "result": store.result(id)})
                    }
                })
            }
            Capability::PrepareAttestation => {
                let a = Args::new(args, &["artifact", "purpose", "mediaType", "keyId"])?;
                let (bytes, source) = a.artifact("artifact", imports, max)?;
                let purpose = a.str("purpose", 64)?;
                let media_type = a.str("mediaType", 127)?;
                let key_id = a.str("keyId", 66)?;
                self.check_purpose_and_key(purpose, key_id)?;
                if media_type.is_empty()
                    || !media_type.contains('/')
                    || media_type.bytes().any(|c| !(0x21..0x7f).contains(&c))
                {
                    return deny(
                        ErrorCode::InvalidInput,
                        "mediaType must be a type/subtype without spaces",
                    );
                }
                let store = self
                    .store
                    .as_ref()
                    .ok_or_else(|| Denial::new(ErrorCode::PolicyDenied, "signing is disabled"))?;
                let (staged, digest) = store.prepare(
                    &NewRequest {
                        purpose,
                        media_type,
                        key_id,
                        source: &source,
                        policy_revision: &self.policy.revision,
                        ttl_seconds: self.policy.limits.approval_ttl_seconds,
                    },
                    &bytes,
                    crate::now(),
                )?;
                Ok(json!({
                    "requestId": staged.id,
                    "requestDigest": digest,
                    "artifactSha256": staged.artifact_sha256,
                    "expiresAt": staged.expires_at,
                    "state": "pending",
                    "next": format!("Nothing is signed yet. The operator reviews and approves at a local terminal: qlayer-agent approve {}. The agent cannot approve.", staged.id),
                }))
            }
            Capability::RaetoRecordVerify => {
                let a = Args::new(args, &["agentId"])?;
                let report = self.raeto_record(a.str("agentId", 78)?)?;
                let bytes = canonical(&report).map_err(|e| {
                    Denial::new(ErrorCode::Unavailable, format!("report encoding: {e}"))
                })?;
                Ok(json!({
                    "report": report,
                    "reportSha256": approval::sha256_hex(bytes.as_bytes()),
                    "reportEncoding": "canonical JSON (keys sorted, no whitespace); the bytes qlayer_raeto_record_attest would stage",
                }))
            }
            Capability::RaetoTrustVerify => {
                let a = Args::new(args, &["agentId", "crossCheckRecord"])?;
                let id = a.str("agentId", 78)?;
                let cross = a.opt_bool("crossCheckRecord")?;
                let (answer, attester) = self.rt.block_on(raeto::trust(id, self.timeout()))?;
                let mut r = trust::verify(id, &answer, attester.as_ref().ok(), crate::now());
                if let Err(e) = &attester {
                    r["attesterDocumentError"] = json!(e);
                }
                if cross {
                    r["recordCrossCheck"] = match self.raeto_record(id) {
                        Ok(rec) => record_cross_check(&r, &rec),
                        Err(d) => json!({"status": "UNAVAILABLE", "detail": d.message}),
                    };
                }
                Ok(r)
            }
            Capability::RaetoRecordAttest => {
                let a = Args::new(args, &["agentId", "purpose", "keyId"])?;
                let id = a.str("agentId", 78)?;
                let purpose = a.str("purpose", 64)?;
                let key_id = a.str("keyId", 66)?;
                self.check_purpose_and_key(purpose, key_id)?;
                let store = self
                    .store
                    .as_ref()
                    .ok_or_else(|| Denial::new(ErrorCode::PolicyDenied, "signing is disabled"))?;
                let report = self.raeto_record(id)?;
                let bytes = canonical(&report).map_err(|e| {
                    Denial::new(ErrorCode::Unavailable, format!("report encoding: {e}"))
                })?;
                let source = format!("raeto-record:{id}@{}", report["source"]["block"]);
                let (staged, digest) = store.prepare(
                    &NewRequest {
                        purpose,
                        media_type: "application/json",
                        key_id,
                        source: &source,
                        policy_revision: &self.policy.revision,
                        ttl_seconds: self.policy.limits.approval_ttl_seconds,
                    },
                    bytes.as_bytes(),
                    crate::now(),
                )?;
                Ok(json!({
                    "requestId": staged.id,
                    "requestDigest": digest,
                    "artifactSha256": staged.artifact_sha256,
                    "expiresAt": staged.expires_at,
                    "state": "pending",
                    "reportOverall": report["overall"],
                    "report": report,
                    "next": format!("Nothing is signed yet. The operator reviews and approves at a local terminal: qlayer-agent approve {}. The agent cannot approve.", staged.id),
                    "meaning": "Once signed, this is QLAYER's post-quantum attestation of what QLAYER checked. It is not Raeto's issuer signature and does not make the record's figures true.",
                }))
            }
            Capability::ExecuteAuthorizedSign
            | Capability::PrepareRegistryWrite
            | Capability::SubmitAuthorizedRegistryWrite => {
                deny(ErrorCode::AuthRequired, "not available to the agent")
            }
        }
    }

    fn check_purpose_and_key(&self, purpose: &str, key_id: &str) -> Result<(), Denial> {
        let s = &self.policy.signing;
        if !s.purposes.iter().any(|p| p == purpose) {
            return deny(
                ErrorCode::PolicyDenied,
                "purpose is not in the operator's allowlist",
            );
        }
        if !s.allowed_keys.iter().any(|k| k == key_id) {
            return deny(
                ErrorCode::PolicyDenied,
                "key is not in the operator's allowlist",
            );
        }
        Ok(())
    }

    /// Reads and checks one agent's Raeto record.
    pub fn raeto_record(&self, agent_id: &str) -> Result<Value, Denial> {
        let snap = self
            .rt
            .block_on(raeto::snapshot(&self.policy, agent_id, self.timeout()))?;
        Ok(record::verify(&snap, verifier_name()))
    }

    fn verify(
        &self,
        proof: &[u8],
        payload: Option<&[u8]>,
        on_chain: bool,
        receipt: Option<Option<Result<Value, oak::Broken>>>,
    ) -> Value {
        let kind = if receipt.is_some() {
            "selected-receipt"
        } else {
            "qlp-001-proof"
        };
        let mut report = match self.worker() {
            Ok(mut w) => {
                let caps = w.capabilities().ok();
                let info = ProviderInfo {
                    provider: caps.as_ref().map(|c| c.provider.clone()),
                    version: caps.as_ref().map(|c| c.provider_version.clone()),
                };
                verify::offline(proof, payload, &mut w, &info, kind)
            }
            Err(_) => verify::offline(
                proof,
                payload,
                &mut Unavailable,
                &ProviderInfo {
                    provider: None,
                    version: None,
                },
                kind,
            ),
        };
        if on_chain {
            let chain_id = qlayer_proof::Bundle::parse(proof)
                .ok()
                .map(|b| b.envelope.domain.chain_id);
            self.rt.block_on(async {
                let session = match chain_id {
                    Some(id) => chain::open(&self.policy, id, self.timeout()).await,
                    None => Err(Denial::new(
                        ErrorCode::InvalidInput,
                        "no chain id in the proof",
                    )),
                };
                verify::add_chain(&mut report, proof, session.as_ref()).await;
            });
        }
        if let Some(oak) = receipt {
            verify::as_receipt(&mut report, oak);
        }
        serde_json::to_value(&report).expect("serializes")
    }

    fn status(&self) -> Value {
        let provider = match self.worker().and_then(|mut w| {
            w.capabilities()
                .map_err(|e| Denial::new(ErrorCode::Unavailable, e.to_string()))
        }) {
            Ok(c) => {
                json!({"status": "available", "provider": c.provider, "providerVersion": c.provider_version, "algorithms": c.algorithms})
            }
            Err(d) => json!({"status": "unavailable", "reason": d.message}),
        };
        let caps: Vec<Value> = Capability::ALL
            .into_iter()
            .map(|c| {
                let decision = authorize(&self.policy, Caller::Agent, c);
                json!({
                    "capability": format!("{c:?}"),
                    "tool": c.tool_name(),
                    "level": c.level(),
                    "availableToAgent": decision.is_ok(),
                    "reason": decision.err().map(|d| d.message),
                })
            })
            .collect();
        json!({
            "agent": "QLAYER",
            "scope": "post-quantum cryptographic verification, identity, signatures, readiness research. No trading, transfers, general tasks, generic tool execution or key export.",
            "version": env!("CARGO_PKG_VERSION"),
            "policyRevision": self.policy.revision,
            "provider": provider,
            "networks": self.policy.networks.iter().map(|n| json!({
                "chainId": n.chain_id, "rpcHost": chain::host_of(&n.rpc_url), "registries": if n.deployment.is_some() { "policy record" } else if n.chain_id == chain::TESTNET_CHAIN_ID { "built-in testnet record" } else { "none" }
            })).collect::<Vec<_>>(),
            "imports": if self.imports.is_some() { "configured" } else { "not configured" },
            "signing": if self.policy.signing.enabled { "staging only; approval and signing happen at the operator's local terminal" } else { "disabled" },
            "registryWrites": if self.policy.chain_writes.enabled { "guarded preparation by the local operator; no wallet connected" } else { "disabled" },
            "oak": {
                "connection": "none: Oak evidence enters only as artifacts the user selects",
                "nativeIntegration": "not approved by Oak maintainers; none claimed",
            },
            "raeto": {
                "reads": "public only: Raeto's records on Robinhood Chain mainnet through the policy's RPC endpoint, and Raeto's public trust answers from api.raeto.cc. No Raeto API key exists in this program.",
                "trustRoots": {"writers": qlayer_raeto::WRITERS, "anchorWallet": qlayer_raeto::ANCHOR_WALLET, "trustAttester": qlayer_raeto::TRUST_ATTESTER, "pinned": qlayer_raeto::SPEC_RETRIEVED},
                "compute": "not available: Raeto inference needs an owner-funded key and a budget broker, not built",
                "receipts": "not available: no genuine owner export or export schema to check against",
                "partnership": "none; Raeto has not reviewed or endorsed this",
            },
            "capabilities": caps,
        })
    }
}

/// `qlayer-mcp <version>`, as reports name their verifier.
pub fn verifier_name() -> &'static str {
    concat!("qlayer-mcp ", env!("CARGO_PKG_VERSION"))
}

/// Whether the trust answer's signed `latestStatement` is a statement of the record QLAYER
/// read and checked itself.
fn record_cross_check(trust: &Value, rec: &Value) -> Value {
    let Some(latest) = trust["raetoSignedValues"]["agentTrust"]["latestStatement"].as_str() else {
        return json!({"status": "NOT_CHECKED", "detail": "no verified AgentTrust payload"});
    };
    if rec["overall"] != "VERIFIED_FOR_SCOPE" {
        return json!({"status": "UNAVAILABLE", "detail": format!("the record did not verify for its scope ({})", rec["overall"]), "recordOverall": rec["overall"]});
    }
    let latest = latest.to_ascii_lowercase();
    let hashes = record::statement_hashes(rec);
    let block = &rec["source"]["block"];
    match hashes.iter().find(|(_, h)| *h == latest) {
        Some((seq, _)) => {
            let newest = hashes.last().map(|(s, _)| *s) == Some(*seq);
            json!({"status": "PASS", "detail": format!(
                "the signed latestStatement is statement {seq} of the record QLAYER verified at block {block}{}",
                if newest { ", its newest" } else { "; the record has newer statements" })})
        }
        None => json!({"status": "FAIL", "detail": format!(
            "the signed latestStatement {latest} is not among the {} statements QLAYER read at block {block} (a statement newer than that block would also explain this)",
            hashes.len())}),
    }
}
