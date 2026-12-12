//! Raeto Trust answers: the genuine answer for agent 20515 (fixtures/trust-20515.json, read
//! from https://api.raeto.cc/v1/trust/20515 on 2026-12-12) and changed copies of it.
use qlayer_raeto::trust::verify;
use serde_json::{Value, json};

const ANSWER: &str = include_str!("fixtures/trust-20515.json");
const ATTESTER: &str = include_str!("fixtures/trust-attester.json");
/// One hour after the answer was issued (issuedAt 1797058040).
const NOW: u64 = 1_797_061_640;

fn answer() -> Value {
    serde_json::from_str(ANSWER).unwrap()
}
fn attester() -> Value {
    serde_json::from_str(ATTESTER).unwrap()
}
fn status(r: &Value, path: &str) -> String {
    r.pointer(path)
        .and_then(Value::as_str)
        .unwrap_or("?")
        .to_string()
}

#[test]
fn tru_01_genuine_answer_verifies() {
    let r = verify("20515", &answer(), Some(&attester()), NOW);
    assert_eq!(r["overall"], "VERIFIED_FOR_SCOPE", "{r:#}");
    for p in ["/payloads/signed", "/payloads/signedLimit"] {
        assert_eq!(status(&r, &format!("{p}/checks/signature/status")), "PASS");
        assert_eq!(
            r.pointer(&format!("{p}/signer")).unwrap(),
            "0xe0243b26908e41f707f0a2f7b65d039cb876a2cc"
        );
    }
    assert_eq!(status(&r, "/checks/readableFields/status"), "PASS");
    // The verdict text is never echoed as a QLAYER result.
    let text = r.to_string();
    assert!(!text.contains("Small amounts") && !text.contains("reasons\":["));
    let unsigned = r["notCoveredBySignature"].to_string();
    for k in [
        "holdings",
        "income_30d_usd",
        "verdict (everything but limit_usd)",
    ] {
        assert!(unsigned.contains(k), "{k} should be listed as unsigned");
    }
}

#[test]
fn tru_02_changed_signed_field_wrong_domain_attester_or_expiry() {
    // A signed field changed: the signature recovers someone else.
    let mut a = answer();
    a["signed"]["message"]["income30d"] = json!("1000000");
    let r = verify("20515", &a, Some(&attester()), NOW);
    assert_eq!(r["overall"], "INVALID");
    assert_eq!(
        status(&r, "/payloads/signed/checks/signature/status"),
        "FAIL"
    );

    // Another chain in the domain: not verified under it.
    let mut a = answer();
    a["signed"]["domain"]["chainId"] = json!(1);
    let r = verify("20515", &a, Some(&attester()), NOW);
    assert_eq!(status(&r, "/payloads/signed/checks/domain/status"), "FAIL");
    assert_eq!(r["overall"], "INVALID");

    // A field added to the type list.
    let mut a = answer();
    a["signed"]["types"]["AgentTrust"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name": "extra", "type": "uint8"}));
    let r = verify("20515", &a, Some(&attester()), NOW);
    assert_eq!(status(&r, "/payloads/signed/checks/types/status"), "FAIL");

    // Asked about another agent.
    let r = verify("437", &answer(), Some(&attester()), NOW);
    assert_eq!(r["overall"], "INVALID");
    assert_eq!(status(&r, "/payloads/signed/checks/subject/status"), "FAIL");

    // Expired, and not yet valid.
    let r = verify("20515", &answer(), Some(&attester()), NOW + 86_400);
    assert_eq!(
        status(&r, "/payloads/signed/checks/validity/status"),
        "FAIL"
    );
    let r = verify("20515", &answer(), Some(&attester()), 1_797_000_000);
    assert_eq!(
        status(&r, "/payloads/signed/checks/validity/status"),
        "FAIL"
    );

    // A different published attester fails closed.
    let mut d = attester();
    d["attester"] = json!("0x0000000000000000000000000000000000000001");
    let r = verify("20515", &answer(), Some(&d), NOW);
    assert_eq!(status(&r, "/checks/attester/status"), "FAIL");

    // A malformed signature, and the high-s twin of the genuine one.
    let mut a = answer();
    a["signed"]["signature"] = json!("0x1234");
    let r = verify("20515", &a, Some(&attester()), NOW);
    assert_eq!(
        status(&r, "/payloads/signed/checks/signature/status"),
        "FAIL"
    );
    let mut a = answer();
    a["signed"]["signature"] = json!(high_s(a["signed"]["signature"].as_str().unwrap()));
    let r = verify("20515", &a, Some(&attester()), NOW);
    assert_eq!(
        status(&r, "/payloads/signed/checks/signature/status"),
        "FAIL"
    );
}

/// The malleable twin: s' = n - s, v flipped.
fn high_s(sig: &str) -> String {
    use alloy::primitives::U256;
    let b = hex::decode(&sig[2..]).unwrap();
    let n = U256::from_str_radix(
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
        16,
    )
    .unwrap();
    let s = n - U256::from_be_slice(&b[32..64]);
    let mut out = b[..32].to_vec();
    out.extend(s.to_be_bytes::<32>());
    out.push(if b[64] == 27 { 28 } else { 27 });
    format!("0x{}", hex::encode(out))
}

#[test]
fn tru_03_unsigned_display_tampering_is_caught_or_listed() {
    // A readable field the signature covers, changed: caught.
    let mut a = answer();
    a["wallet"] = json!("0x0000000000000000000000000000000000000002");
    let r = verify("20515", &a, Some(&attester()), NOW);
    assert_eq!(status(&r, "/checks/readableFields/status"), "FAIL");
    let mut a = answer();
    a["verdict"]["limit_usd"] = json!(25000);
    let r = verify("20515", &a, Some(&attester()), NOW);
    assert_eq!(status(&r, "/checks/readableFields/status"), "FAIL");

    // A field no signature covers, changed: still verifies, and it is listed as unsigned.
    let mut a = answer();
    a["holdings"]["usd"] = json!(1_000_000);
    let r = verify("20515", &a, Some(&attester()), NOW);
    assert_eq!(r["overall"], "VERIFIED_FOR_SCOPE");
    assert!(r["notCoveredBySignature"].to_string().contains("holdings"));
}

#[test]
fn no_attester_document_is_incomplete_not_pass() {
    let r = verify("20515", &answer(), None, NOW);
    assert_eq!(r["overall"], "INCOMPLETE");
}
