//! A Raeto Trust API answer (`GET /v1/trust/{agentId}`), checked independently.
//!
//! An answer carries readable fields and up to two EIP-712 payloads, `signed` (primary type
//! `AgentTrust`) and `signed_limit` (`AgentLimit`), each signed by Raeto's attester in the
//! domain `{ name: "Raeto Trust", version: "1", chainId: 4663 }` and valid for 24 hours.
//!
//! Checked here, per payload: the domain and types are exactly the pinned ones (a payload
//! under any other type is not verified at all), the signature is a canonical secp256k1
//! signature whose signer is the pinned attester, it names the agent asked about, and it is
//! valid at the time given. Then the readable fields are compared with the signed values,
//! and every readable field the signatures do not cover is listed as unsigned.
//!
//! Not done here: any judgement of the agent. The verdict, limits and reasons are Raeto's
//! rulebook; QLAYER reports whether Raeto signed them, never whether they are right.
use crate::{CHAIN_ID, Check, Status, TRUST_ATTESTER, lc, overall};
use alloy::primitives::{Address, B256, Signature, U256};
use alloy::sol;
use alloy::sol_types::{Eip712Domain, SolStruct};
use serde_json::{Map, Value, json};

sol! {
    struct AgentTrust {
        uint256 agentId;
        address wallet;
        uint8 rung;
        uint16 weeksOnRecord;
        uint256 income30d;
        uint16 payers30d;
        uint16 daysAtZero90d;
        uint32 refusals8w;
        uint32 flags;
        bool hasPriors;
        uint16 priorsScore;
        bytes32 latestStatement;
        uint64 issuedAt;
        uint64 expiresAt;
    }
    struct AgentLimit {
        uint256 agentId;
        uint256 limitUsd;
        uint8 rung;
        uint64 issuedAt;
        uint64 expiresAt;
    }
}

pub const REPORT_SCHEMA: &str = "qlayer-raeto-trust-verification/v1";
pub const DOMAIN_NAME: &str = "Raeto Trust";
pub const DOMAIN_VERSION: &str = "1";
/// The documented validity of an answer.
pub const TTL_SECONDS: u64 = 86_400;
/// Clock difference tolerated for `issuedAt` in the future.
pub const CLOCK_SKEW_SECONDS: u64 = 300;

const AGENT_TRUST_FIELDS: &[(&str, &str)] = &[
    ("agentId", "uint256"),
    ("wallet", "address"),
    ("rung", "uint8"),
    ("weeksOnRecord", "uint16"),
    ("income30d", "uint256"),
    ("payers30d", "uint16"),
    ("daysAtZero90d", "uint16"),
    ("refusals8w", "uint32"),
    ("flags", "uint32"),
    ("hasPriors", "bool"),
    ("priorsScore", "uint16"),
    ("latestStatement", "bytes32"),
    ("issuedAt", "uint64"),
    ("expiresAt", "uint64"),
];
const AGENT_LIMIT_FIELDS: &[(&str, &str)] = &[
    ("agentId", "uint256"),
    ("limitUsd", "uint256"),
    ("rung", "uint8"),
    ("issuedAt", "uint64"),
    ("expiresAt", "uint64"),
];
const DOMAIN_FIELDS: &[(&str, &str)] = &[
    ("name", "string"),
    ("version", "string"),
    ("chainId", "uint256"),
];

/// secp256k1 order / 2: a larger `s` is the malleable twin of a valid signature.
const HALF_N: U256 = U256::from_be_slice(&[
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
]);

pub fn domain() -> Eip712Domain {
    Eip712Domain::new(
        Some(DOMAIN_NAME.into()),
        Some(DOMAIN_VERSION.into()),
        Some(U256::from(CHAIN_ID)),
        None,
        None,
    )
}

fn type_json(fields: &[(&str, &str)]) -> Value {
    Value::Array(
        fields
            .iter()
            .map(|(n, t)| json!({"name": n, "type": t}))
            .collect(),
    )
}

fn domain_json() -> Value {
    json!({"name": DOMAIN_NAME, "version": DOMAIN_VERSION, "chainId": CHAIN_ID})
}

/// A uint of at most `bits` bits, as a JSON integer or a canonical decimal string.
fn uint(v: &Value, bits: usize) -> Option<U256> {
    let x = match v {
        Value::Number(n) => U256::from(n.as_u64()?),
        Value::String(s) => {
            if s.is_empty()
                || s.len() > 78
                || !s.bytes().all(|b| b.is_ascii_digit())
                || (s.len() > 1 && s.starts_with('0'))
            {
                return None;
            }
            s.parse().ok()?
        }
        _ => return None,
    };
    (bits == 256 || x < (U256::from(1) << bits)).then_some(x)
}

fn small<T: TryFrom<u64>>(v: &Value, bits: usize) -> Option<T> {
    T::try_from(uint(v, bits)?.try_into().ok()?).ok()
}

fn address(v: &Value) -> Option<Address> {
    let s = v.as_str()?;
    (s.len() == 42).then(|| s.parse().ok()).flatten()
}

fn bytes32(v: &Value) -> Option<B256> {
    let s = v.as_str()?;
    (s.len() == 66).then(|| s.parse().ok()).flatten()
}

fn exact_keys(m: &Map<String, Value>, fields: &[(&str, &str)]) -> bool {
    m.len() == fields.len() && fields.iter().all(|(n, _)| m.contains_key(*n))
}

fn parse_trust(m: &Value) -> Option<AgentTrust> {
    if !exact_keys(m.as_object()?, AGENT_TRUST_FIELDS) {
        return None;
    }
    Some(AgentTrust {
        agentId: uint(&m["agentId"], 256)?,
        wallet: address(&m["wallet"])?,
        rung: small(&m["rung"], 8)?,
        weeksOnRecord: small(&m["weeksOnRecord"], 16)?,
        income30d: uint(&m["income30d"], 256)?,
        payers30d: small(&m["payers30d"], 16)?,
        daysAtZero90d: small(&m["daysAtZero90d"], 16)?,
        refusals8w: small(&m["refusals8w"], 32)?,
        flags: small(&m["flags"], 32)?,
        hasPriors: m["hasPriors"].as_bool()?,
        priorsScore: small(&m["priorsScore"], 16)?,
        latestStatement: bytes32(&m["latestStatement"])?,
        issuedAt: small(&m["issuedAt"], 64)?,
        expiresAt: small(&m["expiresAt"], 64)?,
    })
}

fn parse_limit(m: &Value) -> Option<AgentLimit> {
    if !exact_keys(m.as_object()?, AGENT_LIMIT_FIELDS) {
        return None;
    }
    Some(AgentLimit {
        agentId: uint(&m["agentId"], 256)?,
        limitUsd: uint(&m["limitUsd"], 256)?,
        rung: small(&m["rung"], 8)?,
        issuedAt: small(&m["issuedAt"], 64)?,
        expiresAt: small(&m["expiresAt"], 64)?,
    })
}

/// Recovers the signer of a 65-byte `r || s || v` signature over `hash`, refusing a high `s`
/// or a `v` other than 27 or 28.
pub fn recover(sig_hex: &str, hash: B256) -> Result<Address, String> {
    let raw = sig_hex
        .strip_prefix("0x")
        .and_then(|h| hex::decode(h).ok())
        .filter(|b| b.len() == 65)
        .ok_or("the signature is not 65 bytes of hex")?;
    if raw[64] != 27 && raw[64] != 28 {
        return Err(format!("signature v is {}, not 27 or 28", raw[64]));
    }
    let sig = Signature::from_raw(&raw).map_err(|e| format!("signature: {e}"))?;
    if sig.s() > HALF_N {
        return Err("signature s is in the upper half of the curve order (malleable form)".into());
    }
    sig.recover_address_from_prehash(&hash)
        .map_err(|e| format!("no signer recovers: {e}"))
}

struct Payload {
    status: Status,
    checks: Value,
    message: Option<Value>,
    signer: Option<String>,
}

fn payload(p: &Value, primary: &str, fields: &[(&str, &str)], agent_id: &str, now: u64) -> Payload {
    let mut checks: Vec<(&str, Check)> = vec![];
    let mut put = |k: &'static str, c: Check| checks.push((k, c));
    let domain_ok = p["domain"] == domain_json();
    put(
        "domain",
        if domain_ok {
            Check::new(
                Status::Pass,
                "Raeto Trust, version 1, chain 4663, no verifying contract",
            )
        } else {
            Check::new(Status::Fail, format!("domain is {}", p["domain"]))
        },
    );
    let types_ok = p["primaryType"] == primary
        && p["types"].as_object().is_some_and(|t| {
            t.iter().all(|(k, v)| {
                (k == primary && *v == type_json(fields))
                    || (k == "EIP712Domain" && *v == type_json(DOMAIN_FIELDS))
            }) && t.contains_key(primary)
        });
    put(
        "types",
        if types_ok {
            Check::new(
                Status::Pass,
                format!("{primary} with the pinned field list"),
            )
        } else {
            Check::new(
                Status::Fail,
                format!(
                    "the types are not the pinned {primary}; the signature is not checked under unknown types"
                ),
            )
        },
    );
    let named = lc(p["attester"].as_str().unwrap_or_default());
    put(
        "attesterField",
        if named == TRUST_ATTESTER {
            Check::new(Status::Pass, "names the pinned attester")
        } else {
            Check::new(Status::Fail, format!("names attester {named}"))
        },
    );
    let message = &p["message"];
    let digest = match primary {
        "AgentTrust" => parse_trust(message).map(|m| {
            (
                m.eip712_signing_hash(&domain()),
                m.agentId,
                m.issuedAt,
                m.expiresAt,
            )
        }),
        _ => parse_limit(message).map(|m| {
            (
                m.eip712_signing_hash(&domain()),
                m.agentId,
                m.issuedAt,
                m.expiresAt,
            )
        }),
    };
    let mut signer = None;
    match (digest, domain_ok && types_ok) {
        (None, _) => {
            put(
                "message",
                Check::new(
                    Status::Fail,
                    format!("the message is not exactly the {primary} fields with in-range values"),
                ),
            );
            put(
                "signature",
                Check::new(Status::NotChecked, "the message did not parse"),
            );
        }
        (Some(_), false) => {
            put("message", Check::new(Status::Pass, "parses"));
            put(
                "signature",
                Check::new(
                    Status::NotChecked,
                    "domain or types are not the pinned ones",
                ),
            );
        }
        (Some((hash, id, issued, expires)), true) => {
            put("message", Check::new(Status::Pass, "parses"));
            put(
                "signature",
                match recover(p["signature"].as_str().unwrap_or_default(), hash) {
                    Ok(a) => {
                        let a = lc(&a.to_string());
                        signer = Some(a.clone());
                        if a == TRUST_ATTESTER {
                            Check::new(
                                Status::Pass,
                                format!("EIP-712 digest {hash} recovers the pinned attester"),
                            )
                        } else {
                            Check::new(
                                Status::Fail,
                                format!(
                                    "EIP-712 digest {hash} recovers {a}, not the pinned attester"
                                ),
                            )
                        }
                    }
                    Err(e) => Check::new(Status::Fail, e),
                },
            );
            put(
                "subject",
                if id.to_string() == agent_id {
                    Check::new(Status::Pass, format!("signed for agent {agent_id}"))
                } else {
                    Check::new(
                        Status::Fail,
                        format!("signed for agent {id}, not {agent_id}"),
                    )
                },
            );
            put(
                "validity",
                if issued > now + CLOCK_SKEW_SECONDS {
                    Check::new(
                        Status::Fail,
                        format!("issued at {issued}, after the time checked ({now})"),
                    )
                } else if expires <= now {
                    Check::new(
                        Status::Fail,
                        format!("expired at {expires}; checked at {now}"),
                    )
                } else if expires < issued || expires - issued > TTL_SECONDS {
                    Check::new(
                        Status::Fail,
                        format!(
                            "valid from {issued} to {expires}, longer than the documented 24 hours"
                        ),
                    )
                } else {
                    Check::new(
                        Status::Pass,
                        format!("valid from {issued} to {expires}; checked at {now}"),
                    )
                },
            );
        }
    }
    // Every check must pass; one that could not be made leaves the payload unverified.
    let status = if checks.iter().any(|(_, c)| c.status == Status::Fail) {
        Status::Fail
    } else if checks.iter().all(|(_, c)| c.status == Status::Pass) {
        Status::Pass
    } else {
        Status::Unavailable
    };
    let checks = Value::Object(
        checks
            .into_iter()
            .map(|(k, c)| (k.to_string(), serde_json::to_value(c).expect("serializes")))
            .collect(),
    );
    Payload {
        status,
        checks,
        message: message.is_object().then(|| message.clone()),
        signer,
    }
}

/// `YYYY-MM-DDTHH:MM:SS[.fff]Z` to unix seconds.
pub fn iso_seconds(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || *b.last()? != b'Z'
    {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    let (hh, mm, ss) = (n(11..13)?, n(14..16)?, n(17..19)?);
    let frac = &s[19..s.len() - 1];
    if !(frac.is_empty()
        || (frac.starts_with('.')
            && frac[1..].bytes().all(|c| c.is_ascii_digit())
            && frac.len() > 1))
    {
        return None;
    }
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + hh * 3600 + mm * 60 + ss).ok()
}

/// Readable fields the signatures cover, and how they map to signed values.
const COVERED: &[&str] = &[
    "agent_id",
    "wallet",
    "rung",
    "weeks_on_record",
    "payers_30d",
    "days_at_zero_90d",
    "refusals_8w",
    "latest_statement",
    "flags",
    "issued_at",
    "expires_at",
    "signed",
    "signed_limit",
    "object",
];

fn same_number(display: &Value, signed: &Value) -> bool {
    match (uint(display, 256), uint(signed, 256)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// The report for one answer. `attester_doc` is `GET /v1/trust/attester` if it was read.
pub fn verify(agent_id: &str, answer: &Value, attester_doc: Option<&Value>, now: u64) -> Value {
    let attester = match attester_doc {
        None => Check::new(
            Status::Unavailable,
            "the attester document could not be read; checked against the pinned attester only",
        ),
        Some(d) => {
            let mut bad = vec![];
            if lc(d["attester"].as_str().unwrap_or_default()) != TRUST_ATTESTER {
                bad.push(format!(
                    "Raeto now publishes attester {}; QLAYER keeps the pinned {TRUST_ATTESTER} until a release updates it",
                    d["attester"]
                ));
            }
            if d["domain"] != domain_json() {
                bad.push("the published domain differs from the pinned one".to_string());
            }
            if d["types"]["AgentTrust"] != type_json(AGENT_TRUST_FIELDS) {
                bad.push("the published AgentTrust type differs from the pinned one".to_string());
            }
            if bad.is_empty() {
                Check::new(
                    Status::Pass,
                    format!(
                        "Raeto publishes the pinned attester {TRUST_ATTESTER}, domain and AgentTrust type"
                    ),
                )
            } else {
                Check::new(Status::Fail, bad.join("; "))
            }
        }
    };
    let subject = if answer["agent_id"] == agent_id {
        Check::new(
            Status::Pass,
            format!("the answer is about agent {agent_id}"),
        )
    } else {
        Check::new(
            Status::Fail,
            format!("the answer is about agent {}", answer["agent_id"]),
        )
    };

    let signed = answer
        .get("signed")
        .filter(|v| v.is_object())
        .map(|p| payload(p, "AgentTrust", AGENT_TRUST_FIELDS, agent_id, now));
    let limit = answer
        .get("signed_limit")
        .filter(|v| v.is_object())
        .map(|p| payload(p, "AgentLimit", AGENT_LIMIT_FIELDS, agent_id, now));

    // Readable fields against signed values.
    let mut mismatch = vec![];
    let mut compared = vec![];
    if let Some(m) = signed
        .as_ref()
        .filter(|p| p.status == Status::Pass)
        .and_then(|p| p.message.as_ref())
    {
        let mut cmp = |name: &str, ok: bool| {
            compared.push(name.to_string());
            if !ok {
                mismatch.push(name.to_string());
            }
        };
        cmp(
            "wallet",
            lc(answer["wallet"].as_str().unwrap_or_default())
                == lc(m["wallet"].as_str().unwrap_or("-")),
        );
        cmp(
            "rung.level",
            same_number(&answer["rung"]["level"], &m["rung"]),
        );
        cmp(
            "weeks_on_record",
            same_number(&answer["weeks_on_record"], &m["weeksOnRecord"]),
        );
        cmp(
            "payers_30d",
            same_number(&answer["payers_30d"], &m["payers30d"]),
        );
        cmp(
            "days_at_zero_90d",
            same_number(&answer["days_at_zero_90d"], &m["daysAtZero90d"]),
        );
        cmp(
            "refusals_8w",
            same_number(&answer["refusals_8w"], &m["refusals8w"]),
        );
        cmp(
            "latest_statement.hash",
            lc(answer["latest_statement"]["hash"]
                .as_str()
                .unwrap_or_default())
                == lc(m["latestStatement"].as_str().unwrap_or("-")),
        );
        cmp(
            "issued_at",
            answer["issued_at"]
                .as_str()
                .and_then(iso_seconds)
                .map(U256::from)
                == uint(&m["issuedAt"], 64),
        );
        cmp(
            "expires_at",
            answer["expires_at"]
                .as_str()
                .and_then(iso_seconds)
                .map(U256::from)
                == uint(&m["expiresAt"], 64),
        );
        if let (Some(bits), Some(names)) = (
            attester_doc.map(|d| &d["flag_bits"]),
            answer["flags"].as_array(),
        ) {
            let mut mask = 0u64;
            let mut known = true;
            for n in names {
                match n.as_str().and_then(|n| bits[n].as_u64()) {
                    Some(b) => mask |= b,
                    None => known = false,
                }
            }
            cmp(
                "flags",
                known && uint(&m["flags"], 32) == Some(U256::from(mask)),
            );
        }
    }
    if let Some(m) = limit
        .as_ref()
        .filter(|p| p.status == Status::Pass)
        .and_then(|p| p.message.as_ref())
    {
        compared.push("verdict.limit_usd".into());
        if !same_number(&answer["verdict"]["limit_usd"], &m["limitUsd"]) {
            mismatch.push("verdict.limit_usd".into());
        }
    }
    let display = if !mismatch.is_empty() {
        Check::new(
            Status::Fail,
            format!(
                "readable fields differ from the signed values: {}",
                mismatch.join(", ")
            ),
        )
    } else if compared.is_empty() {
        Check::new(
            Status::NotChecked,
            "no signed payload verified, so nothing to compare",
        )
    } else {
        Check::new(
            Status::Pass,
            format!(
                "these readable fields equal the signed values: {}",
                compared.join(", ")
            ),
        )
    };
    let mut unsigned: Vec<String> = answer
        .as_object()
        .into_iter()
        .flat_map(|m| m.keys())
        .filter(|k| !COVERED.contains(&k.as_str()) && k.as_str() != "verdict")
        .cloned()
        .collect();
    if answer.get("verdict").is_some() {
        unsigned.push(
            if limit.as_ref().is_some_and(|p| p.status == Status::Pass) {
                "verdict (everything but limit_usd)".into()
            } else {
                "verdict".into()
            },
        );
    }
    unsigned.push("latest_statement (everything but hash)".into());

    let signed_check = match &signed {
        Some(p) => Check::new(p.status, "see payloads.signed"),
        None => Check::new(
            Status::Fail,
            "the answer carries no signed AgentTrust payload",
        ),
    };
    let limit_check = match &limit {
        Some(p) => Check::new(p.status, "see payloads.signedLimit"),
        None => Check::new(
            Status::NotApplicable,
            "the answer carries no signed AgentLimit payload",
        ),
    };
    let verdict = overall([&attester, &subject, &signed_check, &limit_check, &display]);
    let pl = |p: &Option<Payload>| {
        p.as_ref()
            .map(|p| json!({"status": p.status, "checks": p.checks, "signer": p.signer}))
    };
    json!({
        "schema": REPORT_SCHEMA,
        "agentId": agent_id,
        "checkedAt": now,
        "pinnedAttester": TRUST_ATTESTER,
        "checks": {
            "attester": attester,
            "subject": subject,
            "signed": signed_check,
            "signedLimit": limit_check,
            "readableFields": display,
        },
        "payloads": {"signed": pl(&signed), "signedLimit": pl(&limit)},
        "overall": verdict,
        "raetoSignedValues": {
            "label": "Raeto's signed statement about its own record, reproduced as signed. Not QLAYER's assessment.",
            "agentTrust": signed.as_ref().filter(|p| p.status == Status::Pass).and_then(|p| p.message.clone()),
            "agentLimit": limit.as_ref().filter(|p| p.status == Status::Pass).and_then(|p| p.message.clone()),
        },
        "notCoveredBySignature": unsigned,
        "limitations": [
            "A valid signature shows Raeto's attester signed these fields. It does not make them true, and QLAYER does not judge credit, limits or trust.",
            "Fields outside the signatures (verdict reasons, holdings, risk, prices and more) are Raeto's unsigned display; nothing here authenticates them.",
            "The attester signs with secp256k1 ECDSA: classical, not post-quantum.",
            "The attester is pinned from Raeto's API on 2026-12-12. A rotation needs a QLAYER release, and a current attester says nothing about earlier answers.",
            "An answer is valid for 24 hours; a QLAYER attestation over this report does not extend it.",
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso() {
        assert_eq!(iso_seconds("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(iso_seconds("2026-12-12T06:47:20.000Z"), Some(1_797_058_040));
        assert_eq!(iso_seconds("2026-02-30T00:00:00"), None);
        assert_eq!(iso_seconds("2026-13-01T00:00:00Z"), None);
    }

    #[test]
    fn uint_rules() {
        assert_eq!(uint(&json!("20515"), 256), Some(U256::from(20515)));
        assert_eq!(uint(&json!(255), 8), Some(U256::from(255)));
        assert_eq!(uint(&json!(256), 8), None);
        assert_eq!(uint(&json!("012"), 256), None);
        assert_eq!(uint(&json!("-1"), 256), None);
        assert_eq!(uint(&json!(1.5), 256), None);
    }
}
