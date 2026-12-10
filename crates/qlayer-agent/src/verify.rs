//! Verification facade over the existing QLP-001 pipeline (partial 02).
//!
//! `qlayer_proof::verify_bundle` does the work: strict parse, schema, payload hash, key
//! commitment and the native signature check in the worker. This module only maps its
//! evidence onto the agent's dimensions, adds the registry reads when asked, and computes
//! the overall result for the required dimensions.
use crate::chain::{self, Session};
use crate::report::{
    Checks, Dim, Dimension, LIMITATIONS, Overall, Status, VerificationReport, overall,
};
use qlayer_chain::{KeyStatus, assess, claim_matches_deployment};
use qlayer_proof::{Bundle, SignatureVerifier, verify_bundle};
use qlayer_types::Check;

pub struct ProviderInfo {
    pub provider: Option<String>,
    pub version: Option<String>,
}

/// Offline part: format, payload integrity, signature.
pub fn offline(
    bundle: &[u8],
    payload: Option<&[u8]>,
    verifier: &mut dyn SignatureVerifier,
    info: &ProviderInfo,
    kind: &'static str,
) -> VerificationReport {
    let r = verify_bundle(bundle, payload, verifier);
    let mut checks = Checks::default();
    let unsupported = r.evidence.envelope_well_formed == Check::Fail
        && r.notes.iter().any(|n| n.contains("unsupported"));
    checks.format = if unsupported {
        Dimension::with(Status::Unsupported, r.notes.join("; "))
    } else if r.evidence.envelope_well_formed == Check::Fail {
        Dimension::with(Status::Invalid, r.notes.join("; "))
    } else {
        Dimension::with(
            Status::Valid,
            "QLP-001 v1 bundle, strict JSON, schema checked",
        )
    };
    checks.payload_integrity = match (r.evidence.payload_match, payload) {
        (Check::NotChecked, None) if checks.format.status == Status::Valid => {
            Dimension::with(Status::NotChecked, "payload not provided")
        }
        (c, _) => Dimension::new(c.into()),
    };
    checks.signature = match r.evidence.signature {
        Check::Pass => Dimension::with(
            Status::Valid,
            "verified by the native provider in qlayer-crypto-worker",
        ),
        Check::Unavailable => {
            Dimension::with(Status::Unavailable, "signature provider unavailable")
        }
        c if unsupported => Dimension::with(Status::Unsupported, format!("{:?}", c)),
        c => Dimension::new(c.into()),
    };
    let required = vec![Dim::Format, Dim::PayloadIntegrity, Dim::Signature];
    VerificationReport {
        kind,
        overall: overall(&checks, &required),
        required,
        checks,
        algorithm: r.algorithm,
        provider: info.provider.clone(),
        provider_version: info.version.clone(),
        commitment_hash: r.commitment,
        chain: None,
        oak_receipt: None,
        notes: r
            .notes
            .into_iter()
            .filter(|n| n != qlayer_proof::OFFLINE_NOTE)
            .collect(),
        limitations: LIMITATIONS.iter().map(|s| s.to_string()).collect(),
    }
}

/// Adds key binding, key status and anchoring from the registries. `session` is `None`
/// when the chain could not be reached: the dimensions become `unavailable`, never pass.
pub async fn add_chain(
    report: &mut VerificationReport,
    bundle: &[u8],
    session: Result<&Session, &qlayer_agent_policy::Denial>,
) {
    report.required.push(Dim::IdentityBinding);
    report.required.push(Dim::Commitment);
    let parsed = Bundle::parse(bundle)
        .ok()
        .and_then(|b| b.envelope.validate().ok().map(|a| (b, a)));
    let (Some((b, alg)), Some(commitment)) = (parsed, report.commitment_hash.clone()) else {
        report
            .notes
            .push("the envelope is not well formed; the chain was not read".into());
        report.overall = overall(&report.checks, &report.required);
        return;
    };
    let session = match session {
        Ok(s) => s,
        Err(d) => {
            let why = d.to_string();
            report.checks.identity_binding = Dimension::with(Status::Unavailable, why.clone());
            report.checks.key_status = Dimension::with(Status::Unavailable, why.clone());
            report.checks.commitment = Dimension::with(Status::Unavailable, why);
            report.overall = overall(&report.checks, &report.required);
            return;
        }
    };
    report.chain = Some(session.context());
    let claim = match chain::claim_of(&b.envelope, alg, &commitment) {
        Ok(c) => c,
        Err(d) => {
            report.notes.push(d.message);
            report.overall = overall(&report.checks, &report.required);
            return;
        }
    };
    if let Err(why) = claim_matches_deployment(&claim, session.reader.deployment()) {
        report.checks.identity_binding = Dimension::with(Status::NotApplicable, why.clone());
        report.checks.commitment = Dimension::with(Status::NotApplicable, why);
        report.overall = overall(&report.checks, &report.required);
        return;
    }
    match session.view().facts(&claim).await {
        Ok(facts) => {
            let a = assess(&claim, &facts);
            report.checks.identity_binding = Dimension::new(a.key_binding.into());
            report.checks.commitment = Dimension::new(a.anchored.into());
            report.checks.key_status = match a.key_status {
                Some(KeyStatus::Active) => {
                    Dimension::with(Status::Valid, "active at the block read")
                }
                Some(KeyStatus::Revoked) => Dimension::with(
                    Status::Invalid,
                    "revoked at the block read; a signature made before revocation keeps its historical meaning",
                ),
                None => Dimension::with(Status::NotApplicable, "no registered key for this claim"),
            };
            if matches!(claim.subject, qlayer_chain::ClaimSubject::Key) {
                // A bare-key proof names no identity: binding is not applicable, and only
                // the anchor stays required.
                report.checks.identity_binding = Dimension::with(
                    Status::NotApplicable,
                    "the proof's subject is a bare key, not a QID",
                );
                report.required.retain(|d| *d != Dim::IdentityBinding);
            }
            report.notes.extend(a.notes);
        }
        Err(e) => {
            let why = format!("chain: {e}");
            report.checks.identity_binding = Dimension::with(Status::Unavailable, why.clone());
            report.checks.commitment = Dimension::with(Status::Unavailable, why);
        }
    }
    report.overall = overall(&report.checks, &report.required);
}

/// Receipt-specific dimensions (partial 03). Oak publishes no receipt schema and signs no
/// receipt, so provenance can be disproved here (a broken or inconsistent hash chain) but
/// never proved: it stays required, and the overall result for a receipt is at best
/// indeterminate, and says why.
pub fn as_receipt(
    report: &mut VerificationReport,
    oak: Option<Result<serde_json::Value, crate::oak::Broken>>,
) {
    report.kind = "selected-receipt";
    const UNSIGNED: &str = "Oak receipts carry no issuer signature; whoever can write the log can rewrite and re-link all of it, so an intact chain does not show that Oak issued it";
    report.checks.receipt_provenance = match &oak {
        None => Dimension::with(
            Status::Unavailable,
            "not in the Oak approval-receipt format QLAYER can check; this QLP-001 signature shows who attested these bytes, not who issued them",
        ),
        Some(Err(b)) => Dimension::with(
            Status::Invalid,
            if b.line == 0 {
                b.reason.clone()
            } else {
                format!("line {}: {}", b.line, b.reason)
            },
        ),
        Some(Ok(_)) => Dimension::with(
            Status::Unavailable,
            format!("Oak receipt hash chain intact, issuer unauthenticated. {UNSIGNED}"),
        ),
    };
    let tx: Vec<String> = match &oak {
        Some(Ok(v)) => {
            let mut e: Vec<&serde_json::Value> = vec![];
            if let Some(x) = v["receipt"].get("entry") {
                e.push(x);
            }
            if let Some(serde_json::Value::Array(a)) = v["receipt"].get("entries") {
                e.extend(a.iter());
            }
            e.iter()
                .filter_map(|x| x["transactionHash"].as_str().map(str::to_string))
                .collect()
        }
        _ => vec![],
    };
    report.checks.transaction_evidence = Dimension::with(
        Status::NotChecked,
        if tx.is_empty() {
            "the receipt names no transaction; an approval receipt is not evidence that a transaction succeeded".to_string()
        } else {
            format!(
                "the receipt names {} transaction hash(es); QLAYER does not look them up, and a receipt is not evidence that a transaction succeeded",
                tx.len()
            )
        },
    );
    report.oak_receipt = match oak {
        Some(Ok(v)) => Some(v),
        Some(Err(b)) => Some(serde_json::json!({"broken": {"line": b.line, "reason": b.reason}})),
        None => None,
    };
    report.required.push(Dim::ReceiptProvenance);
    report.limitations.push(
        "A redacted or re-serialized receipt is a derivative: the original receipt is verified only with its original bytes.".into(),
    );
    report.overall = overall(&report.checks, &report.required);
}

pub fn is_pass(r: &VerificationReport) -> bool {
    r.overall == Overall::Pass
}
