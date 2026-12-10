//! Structured verification result (ARCHITECTURE.md "Evidence state").
//!
//! Each trust dimension is reported on its own. The overall result is computed from the
//! dimensions the request requires: any `invalid` fails it; anything else that is not
//! `valid` (unavailable, unsupported, not checked) makes it indeterminate, never a pass.
//! These are application result fields; QLP-001 itself is unchanged.
use qlayer_types::Check;
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Valid,
    Invalid,
    NotChecked,
    Unavailable,
    NotApplicable,
    Unsupported,
}

impl From<Check> for Status {
    fn from(c: Check) -> Self {
        match c {
            Check::Pass => Status::Valid,
            Check::Fail => Status::Invalid,
            Check::NotChecked => Status::NotChecked,
            Check::Unavailable => Status::Unavailable,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Overall {
    Pass,
    Fail,
    Indeterminate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Dim {
    Format,
    PayloadIntegrity,
    Signature,
    IdentityBinding,
    KeyStatus,
    ReceiptProvenance,
    TransactionEvidence,
    Commitment,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Dimension {
    pub status: Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl Dimension {
    pub fn new(status: Status) -> Self {
        Self {
            status,
            detail: None,
        }
    }
    pub fn with(status: Status, detail: impl Into<String>) -> Self {
        Self {
            status,
            detail: Some(detail.into()),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationReport {
    /// `qlp-001-proof` or `selected-receipt`.
    pub kind: &'static str,
    pub overall: Overall,
    pub required: Vec<Dim>,
    pub checks: Checks,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_version: Option<String>,
    /// keccak256 of the canonical signed envelope (what a registry anchors).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commitment_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain: Option<serde_json::Value>,
    /// What the Oak receipt hash chain shows, when the receipt is in Oak's log format.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oak_receipt: Option<serde_json::Value>,
    pub notes: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Checks {
    pub format: Dimension,
    pub payload_integrity: Dimension,
    pub signature: Dimension,
    pub identity_binding: Dimension,
    pub key_status: Dimension,
    pub receipt_provenance: Dimension,
    pub transaction_evidence: Dimension,
    pub commitment: Dimension,
}

impl Default for Checks {
    fn default() -> Self {
        let nc = || Dimension::new(Status::NotChecked);
        Self {
            format: nc(),
            payload_integrity: nc(),
            signature: nc(),
            identity_binding: nc(),
            key_status: nc(),
            receipt_provenance: Dimension::new(Status::NotApplicable),
            transaction_evidence: Dimension::new(Status::NotApplicable),
            commitment: nc(),
        }
    }
}

impl Checks {
    pub fn get(&self, d: Dim) -> &Dimension {
        match d {
            Dim::Format => &self.format,
            Dim::PayloadIntegrity => &self.payload_integrity,
            Dim::Signature => &self.signature,
            Dim::IdentityBinding => &self.identity_binding,
            Dim::KeyStatus => &self.key_status,
            Dim::ReceiptProvenance => &self.receipt_provenance,
            Dim::TransactionEvidence => &self.transaction_evidence,
            Dim::Commitment => &self.commitment,
        }
    }
}

/// The overall result for the required dimensions. `not_applicable` counts as satisfied
/// only for a dimension that is not required.
pub fn overall(checks: &Checks, required: &[Dim]) -> Overall {
    let statuses: Vec<Status> = required.iter().map(|d| checks.get(*d).status).collect();
    if statuses.contains(&Status::Invalid) {
        Overall::Fail
    } else if statuses.iter().all(|s| *s == Status::Valid) {
        Overall::Pass
    } else {
        Overall::Indeterminate
    }
}

pub const LIMITATIONS: &[&str] = &[
    "A valid signature shows that the holder of this key signed these exact bytes. It does not show that the content is true, who the holder is, or that any transaction happened.",
    "An onchain commitment records a hash; it is not onchain post-quantum verification and does not protect Robinhood Chain consensus or ordinary account keys.",
    "Cellframe Dilithium mode 1 is pre-FIPS 204 and is not ML-DSA; Falcon here is not a certified implementation. No quantum-proof claim is made.",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_never_passes() {
        let mut c = Checks {
            format: Dimension::new(Status::Valid),
            payload_integrity: Dimension::new(Status::Valid),
            signature: Dimension::new(Status::Unavailable),
            ..Default::default()
        };
        let req = [Dim::Format, Dim::PayloadIntegrity, Dim::Signature];
        assert_eq!(overall(&c, &req), Overall::Indeterminate);
        c.signature = Dimension::new(Status::Unsupported);
        assert_eq!(overall(&c, &req), Overall::Indeterminate);
        c.signature = Dimension::new(Status::NotApplicable);
        assert_eq!(overall(&c, &req), Overall::Indeterminate);
        c.signature = Dimension::new(Status::Valid);
        assert_eq!(overall(&c, &req), Overall::Pass);
        c.payload_integrity = Dimension::new(Status::Invalid);
        assert_eq!(overall(&c, &req), Overall::Fail);
    }
}
