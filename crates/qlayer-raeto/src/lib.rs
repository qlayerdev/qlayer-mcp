//! RecordGuard: QLAYER's independent checks of Raeto's public records.
//!
//! * [`record`]: an agent's account record (`raeto-account/v1`) as Raeto's writers posted it
//!   on the ERC-8004 reputation registry on Robinhood Chain, checked the way Raeto's own
//!   reference verifier checks it, plus the stricter rules its profile states.
//! * [`trust`]: a Raeto Trust API answer, whose EIP-712 signatures are checked against the
//!   pinned attester. Only what the signatures cover is reported as signed.
//! * [`canonical`], [`anchor`], [`merkle`]: the encodings those depend on.
//!
//! Everything here is a pure function of data that was already read: no network, no keys,
//! no clock (the caller passes the time). A check that could not be made is `UNAVAILABLE` or
//! `NOT_CHECKED`, never `PASS`.
//!
//! What a passing record proves, in Raeto's own words: the record is complete, unaltered and
//! anchored hour by hour. The figures are Raeto's statement of what it saw. A valid trust
//! signature proves Raeto's attester signed those fields; it does not make them true, and
//! QLAYER does not assess credit or trust.
pub mod anchor;
pub mod canonical;
pub mod merkle;
pub mod record;
pub mod trust;

use serde::Serialize;

/// Robinhood Chain mainnet, where Raeto's records live.
pub const CHAIN_ID: u64 = 4663;
/// The profile this crate implements (https://raeto.cc/account-history).
pub const PROFILE: &str = "raeto-account/v1";
/// ERC-8004 reputation registry on Robinhood Chain.
pub const REPUTATION_REGISTRY: &str = "0x8004baa17c55a88189ae136b182e5fda19de9b63";
/// ERC-8004 identity registry on Robinhood Chain.
pub const IDENTITY_REGISTRY: &str = "0x8004a169fb4a3325136eb29fa0ceb6d2e539a432";
/// Raeto's statement writers, current and past, as `GET /v1/statements/writers` and the
/// reference verifier listed them on 2026-12-12. A writer added later is not trusted until
/// this list is updated in a release.
pub const WRITERS: &[&str] = &["0x9d420a047ee7cdc4fcbcbe891308306543ee2dff"];
/// Raeto's receipts anchor wallet.
pub const ANCHOR_WALLET: &str = "0xb0cde84c3f65c2551f309c560d0fd0a192522b59";
/// First block worth reading: before Raeto's first statement and anchor (Nov 1, 2026), as
/// the reference verifier sets it.
pub const FROM_BLOCK: u64 = 103_000_000;
/// The Raeto Trust attester, as `GET /v1/trust/attester` published it on 2026-12-12.
pub const TRUST_ATTESTER: &str = "0xe0243b26908e41f707f0a2f7b65d039cb876a2cc";
/// Fixed origin of Raeto's public API. No other host is ever contacted for Raeto data.
pub const API_ORIGIN: &str = "https://api.raeto.cc";

/// Raeto's reference verifier, read and pinned while building this crate. Its checks are the
/// ones [`record`] reports as `found`, `files`, `chain`, `anchors` and `corrections`.
pub const REFERENCE_VERIFIER_URL: &str = "https://raeto.cc/verify-account-statement.mjs";
pub const REFERENCE_VERIFIER_SHA256: &str =
    "4c23a8d81078842dbc6f416fb20cc270247e2e964cb4d6b920289544da480f43";
/// The specification page as it read when this crate was written.
pub const SPEC_URL: &str = "https://raeto.cc/account-history";
pub const SPEC_SHA256: &str = "71c1fb868f952080f50023349df95360ca8ba7a0c36d49b3116fc7261ea5bc06";
pub const SPEC_RETRIEVED: &str = "2026-12-12";

/// The result of one check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Status {
    Pass,
    Fail,
    /// It should have been checked, but a source could not be read.
    Unavailable,
    /// Outside what this check covers.
    NotChecked,
    /// Does not apply to this record.
    NotApplicable,
}

/// The verdict for the whole scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Overall {
    /// Every check in scope passed. Says nothing outside the scope.
    VerifiedForScope,
    /// At least one check failed.
    Invalid,
    /// Nothing failed, but at least one check could not be made.
    Incomplete,
    /// The registry holds no statement from Raeto's writers for this agent.
    NoRecord,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Check {
    pub status: Status,
    pub detail: String,
}

impl Check {
    pub fn new(status: Status, detail: impl Into<String>) -> Self {
        Self {
            status,
            detail: detail.into(),
        }
    }
}

/// Folds in-scope checks: any failure makes the result invalid, any unavailable source makes
/// it incomplete. `NOT_CHECKED` and `NOT_APPLICABLE` checks are not in scope.
pub fn overall<'a>(checks: impl IntoIterator<Item = &'a Check>) -> Overall {
    let mut incomplete = false;
    for c in checks {
        match c.status {
            Status::Fail => return Overall::Invalid,
            Status::Unavailable => incomplete = true,
            _ => {}
        }
    }
    if incomplete {
        Overall::Incomplete
    } else {
        Overall::VerifiedForScope
    }
}

/// Lower-case `0x` hex of a 20- or 32-byte value, as the RPC and Raeto's files write it in
/// either case.
pub fn lc(s: &str) -> String {
    s.to_ascii_lowercase()
}
