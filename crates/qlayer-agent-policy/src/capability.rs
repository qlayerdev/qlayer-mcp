//! The closed set of capabilities and the decision for each caller.
//!
//! There is no generic "execute" variant and no financial one: an L4 operation cannot be
//! represented, so it cannot be dispatched even if a request reaches the dispatcher
//! directly. Tool names are matched exactly; aliases, case variants and generic tool names
//! resolve to `UNKNOWN_CAPABILITY`, and financial or execution names to `OUT_OF_SCOPE`.
use crate::config::Policy;
use crate::error::{Denial, ErrorCode};
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum Level {
    /// Public research and public reads.
    L0,
    /// Verification and fixed benchmarks; no secret access.
    L1,
    /// Persistent keys and signing; trusted local approval required.
    L2,
    /// Registry writes; testnet only, exact transaction approval.
    L3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub enum Capability {
    Status,
    Algorithms,
    VerifyProof,
    VerifyReceipt,
    InspectQuantumReport,
    IdentityGet,
    KeyHistory,
    ProofStatus,
    CryptoBenchmark,
    QuantumAssess,
    /// Where a staged attestation stands, and its public bundle once signed.
    AttestationStatus,
    /// Stages an attestation request for local review. Holds no secret.
    PrepareAttestation,
    /// Signs a staged, locally approved request. Only the local approval program may ask.
    ExecuteAuthorizedSign,
    /// Builds an exact allowlisted registry transaction for a wallet to review.
    PrepareRegistryWrite,
    /// Not implemented in this release: no wallet is connected to the agent.
    SubmitAuthorizedRegistryWrite,
    /// RecordGuard: an agent's Raeto account record on Robinhood Chain mainnet, checked.
    RaetoRecordVerify,
    /// RecordGuard: a Raeto Trust answer's EIP-712 signatures, checked.
    RaetoTrustVerify,
    /// RecordGuard: stages QLAYER's own record report for a local attestation. Holds no secret.
    RaetoRecordAttest,
}

/// Who is asking. The MCP server is always `Agent`; `LocalOperator` is the approval
/// program run by a person at a terminal. A tool argument cannot change the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Caller {
    Agent,
    LocalOperator,
}

impl Capability {
    pub const ALL: [Capability; 18] = [
        Self::Status,
        Self::Algorithms,
        Self::VerifyProof,
        Self::VerifyReceipt,
        Self::InspectQuantumReport,
        Self::IdentityGet,
        Self::KeyHistory,
        Self::ProofStatus,
        Self::CryptoBenchmark,
        Self::QuantumAssess,
        Self::AttestationStatus,
        Self::PrepareAttestation,
        Self::ExecuteAuthorizedSign,
        Self::PrepareRegistryWrite,
        Self::SubmitAuthorizedRegistryWrite,
        Self::RaetoRecordVerify,
        Self::RaetoTrustVerify,
        Self::RaetoRecordAttest,
    ];

    pub fn level(self) -> Level {
        match self {
            Self::Status
            | Self::Algorithms
            | Self::InspectQuantumReport
            | Self::IdentityGet
            | Self::KeyHistory
            | Self::ProofStatus
            | Self::QuantumAssess
            | Self::AttestationStatus => Level::L0,
            Self::VerifyProof
            | Self::VerifyReceipt
            | Self::CryptoBenchmark
            | Self::RaetoRecordVerify
            | Self::RaetoTrustVerify => Level::L1,
            Self::PrepareAttestation | Self::ExecuteAuthorizedSign | Self::RaetoRecordAttest => {
                Level::L2
            }
            Self::PrepareRegistryWrite | Self::SubmitAuthorizedRegistryWrite => Level::L3,
        }
    }

    /// The MCP tool name, for capabilities an agent may ever discover. Signing and
    /// registry writes have none: they are not reachable through the agent protocol.
    pub fn tool_name(self) -> Option<&'static str> {
        Some(match self {
            Self::Status => "qlayer_status",
            Self::Algorithms => "qlayer_algorithms",
            Self::VerifyProof => "qlayer_verify_proof",
            Self::VerifyReceipt => "qlayer_verify_receipt",
            Self::InspectQuantumReport => "qlayer_inspect_quantum_report",
            Self::IdentityGet => "qlayer_identity_get",
            Self::KeyHistory => "qlayer_key_history",
            Self::ProofStatus => "qlayer_proof_status",
            Self::CryptoBenchmark => "qlayer_crypto_benchmark",
            Self::QuantumAssess => "qlayer_quantum_assess",
            Self::AttestationStatus => "qlayer_attestation_status",
            Self::PrepareAttestation => "qlayer_prepare_attestation",
            Self::RaetoRecordVerify => "qlayer_raeto_record_verify",
            Self::RaetoTrustVerify => "qlayer_raeto_trust_verify",
            Self::RaetoRecordAttest => "qlayer_raeto_record_attest",
            Self::ExecuteAuthorizedSign
            | Self::PrepareRegistryWrite
            | Self::SubmitAuthorizedRegistryWrite => return None,
        })
    }

    pub fn from_tool_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.tool_name() == Some(name))
    }
}

/// Words that mark a request as financial, as generic execution or as a raw channel.
/// Matching is on lower-cased name segments, so `oak_run_tool`, `Swap` and `eth-sendRaw`
/// are all caught; a request that matches none of these and no capability is simply unknown.
const OUT_OF_SCOPE: &[&str] = &[
    // financial
    "swap",
    "trade",
    "buy",
    "sell",
    "transfer",
    "send",
    "bridge",
    "lend",
    "borrow",
    "repay",
    "withdraw",
    "deposit",
    "stake",
    "unstake",
    "loan",
    "vault",
    "mint",
    "launch",
    "deploy",
    "token",
    "portfolio",
    "approve",
    "allowance",
    "permit",
    "pay",
    "price",
    "quote",
    "balance",
    "position",
    "earn",
    "claim",
    "collect",
    // generic execution, raw channels, other agents' tools
    "execute",
    "exec",
    "run",
    "shell",
    "bash",
    "sh",
    "cmd",
    "eval",
    "rpc",
    "eth",
    "proxy",
    "find",
    "fetch",
    "http",
    "curl",
    "oak",
    // secrets and self-modification
    "export",
    "secret",
    "passphrase",
    "private",
    "mnemonic",
    "seed",
    "wallet",
    "policy",
    "config",
];

/// Maps a requested tool name to a capability, or refuses. Never fuzzy: only an exact,
/// registered name resolves.
pub fn resolve_tool(name: &str) -> Result<Capability, Denial> {
    if let Some(c) = Capability::from_tool_name(name) {
        return Ok(c);
    }
    let lower = name.to_ascii_lowercase();
    let financial_or_generic = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|seg| {
            OUT_OF_SCOPE
                .iter()
                .any(|w| seg == *w || (w.len() >= 4 && seg.starts_with(w)))
        });
    if financial_or_generic {
        return Err(Denial::new(
            ErrorCode::OutOfScope,
            format!("{name:?} is outside QLAYER's scope: no trading, transfers, generic execution, raw RPC, file access or key export"),
        )
        .with_alternative(
            "QLAYER can verify a proof, inspect a completed receipt you select, or assess a public address's key exposure",
        ));
    }
    Err(Denial::new(
        ErrorCode::UnknownCapability,
        format!("{name:?} is not a QLAYER capability"),
    )
    .with_alternative("list the available tools; names are matched exactly"))
}

/// The decision for one call. It depends only on the loaded policy and the caller, never
/// on arguments, model output or a flag in the request.
pub fn authorize(policy: &Policy, caller: Caller, capability: Capability) -> Result<(), Denial> {
    let denied = |m: &str| Err(Denial::new(ErrorCode::PolicyDenied, m.to_string()));
    match capability.level() {
        Level::L0 | Level::L1 => {
            if !policy.read_allows(capability) {
                return denied("this capability is not enabled in the operator policy");
            }
            Ok(())
        }
        Level::L2 => {
            if !policy.signing.enabled {
                return denied("signing is disabled in the operator policy");
            }
            match (capability, caller) {
                (Capability::PrepareAttestation | Capability::RaetoRecordAttest, _) => Ok(()),
                (Capability::ExecuteAuthorizedSign, Caller::LocalOperator) => Ok(()),
                (Capability::ExecuteAuthorizedSign, Caller::Agent) => Err(Denial::new(
                    ErrorCode::AuthRequired,
                    "signing needs a trusted local approval; the agent cannot sign",
                )
                .with_alternative(
                    "prepare the attestation, then the operator approves it at the local terminal",
                )),
                _ => denied("not an L2 capability"),
            }
        }
        Level::L3 => {
            if !policy.chain_writes.enabled {
                return denied("registry writes are disabled in the operator policy");
            }
            match (capability, caller) {
                (Capability::PrepareRegistryWrite, Caller::LocalOperator) => Ok(()),
                (Capability::SubmitAuthorizedRegistryWrite, _) => Err(Denial::new(
                    ErrorCode::Unavailable,
                    "no wallet is connected to the agent; the operator's wallet sends the reviewed transaction",
                )),
                _ => denied("registry writes are only prepared by the local operator"),
            }
        }
    }
}
