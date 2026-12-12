//! Live, read-only tests against Robinhood Chain testnet 46630 (no transactions).
//! They run only with QLAYER_LIVE=1; otherwise each prints NOT RUN and is reported as
//! such, never as a pass.
mod common;
use common::*;
use serde_json::json;

const QID: &str = "0x56700ec134ca6abb1e02a811faf527d2128fd0c6248bb8eb0087ac993401faa9";
const CONTROLLER: &str = "0x0e1ce3cfde080bb4c616ed2820939404b700c0d3";
const COMMITMENT: &str = "0x56bdd9fc3c3241c75d65ddd7203e29f8c3e4029016a688675ade33b027cbe693";
const PROOF_REGISTRY: &str = "0x278e5e1869da081659f0c24eee7ca7a5adc8341a";

fn live() -> Option<Mcp> {
    if std::env::var("QLAYER_LIVE").as_deref() != Ok("1") {
        eprintln!("NOT RUN: set QLAYER_LIVE=1 for the testnet read tests");
        return None;
    }
    let dir = tmp("live");
    Some(Mcp::start(&write_policy(&dir, &policy_value(&dir))))
}

/// C01, C05, I01 (QID part), T05 evidence read: the QEXP-003 proof, anchored on testnet by
/// its controller's wallet, verified by a fresh process from public files only.
#[test]
fn live_qexp003_proof_full_verification() {
    let Some(mut m) = live() else { return };
    let exp = fixtures().join("qexp-003");
    let proof = std::fs::read(exp.join("proof.json")).unwrap();
    let payload = std::fs::read(exp.join("payload.txt")).unwrap();
    let (v, err) = m.call("qlayer_verify_proof", json!({"proof": {"base64": b64(&proof)}, "payload": {"base64": b64(&payload)}, "chain": true}));
    assert!(!err, "{v}");
    eprintln!("{}", serde_json::to_string_pretty(&v).unwrap());
    assert_eq!(v["overall"], "pass", "{v}");
    for d in [
        "format",
        "payloadIntegrity",
        "signature",
        "identityBinding",
        "commitment",
        "keyStatus",
    ] {
        assert_eq!(v["checks"][d]["status"], "valid", "{d}");
    }
    assert_eq!(v["commitmentHash"], COMMITMENT);
    assert_eq!(v["chain"]["chainId"], 46630);
}

#[test]
fn live_identity_history_anchor() {
    let Some(mut m) = live() else { return };
    let (v, err) = m.call("qlayer_identity_get", json!({"chainId": 46630, "qid": QID}));
    assert!(!err, "{v}");
    assert_eq!(v["exists"], true);
    assert_eq!(
        v["identity"]["controller"].as_str().unwrap().to_lowercase(),
        CONTROLLER
    );
    let (v, err) = m.call("qlayer_key_history", json!({"chainId": 46630, "qid": QID}));
    assert!(!err, "{v}");
    assert!(v["keyCount"].as_u64().unwrap() >= 1);
    let (v, err) = m.call(
        "qlayer_proof_status",
        json!({"chainId": 46630, "commitment": COMMITMENT}),
    );
    assert!(!err, "{v}");
    assert_eq!(v["anchored"], true);
    assert_eq!(v["anchor"]["qid"], QID);
    let (v, _) = m.call(
        "qlayer_proof_status",
        json!({"chainId": 46630, "commitment": format!("0x{}", "00".repeat(32))}),
    );
    assert_eq!(v["anchored"], false);
    let (v, _) = m.call(
        "qlayer_identity_get",
        json!({"chainId": 46630, "qid": format!("0x{}", "00".repeat(32))}),
    );
    assert_eq!(v["exists"], false);
}

/// O06 / QWATCH: observed exposure on testnet, and an Oak-format report cross-checked.
#[test]
fn live_exposure_observation() {
    let Some(mut m) = live() else { return };
    let (v, err) = m.call(
        "qlayer_quantum_assess",
        json!({"chainId": 46630, "address": CONTROLLER}),
    );
    assert!(!err, "{v}");
    eprintln!("{}", serde_json::to_string_pretty(&v).unwrap());
    assert_eq!(v["status"], "key_visible");
    let mut raw = [0u8; 20];
    getrandom::fill(&mut raw).unwrap();
    let fresh = format!("0x{}", hex::encode(raw));
    let (v, _) = m.call(
        "qlayer_quantum_assess",
        json!({"chainId": 46630, "address": fresh}),
    );
    assert_eq!(v["status"], "no_signature_seen");
    assert!(v["notChecked"].as_array().unwrap().len() >= 3);
    // Mainnet 4663 is read the same way (Oak users' wallets live there); reads only.
    let (v, err) = m.call(
        "qlayer_quantum_assess",
        json!({"chainId": 4663, "address": fresh}),
    );
    assert!(!err, "{v}");
    assert_eq!(v["status"], "no_signature_seen");
    assert_eq!(v["context"]["chainId"], 4663);
    let (v, _) = m.call(
        "qlayer_quantum_assess",
        json!({"chainId": 46630, "address": PROOF_REGISTRY}),
    );
    assert_eq!(v["status"], "unknown");
    // A report in Oak's documented shape (SYNTHETIC: written here, not produced by Oak).
    let report = r#"{"status":"no_signature_seen","checked":["tx count"],"notChecked":[],"advice":[],"_synthetic":"written by the test"}"#.to_string();
    let (v, err) = m.call("qlayer_inspect_quantum_report", json!({"report": {"base64": b64(report.as_bytes())}, "crossCheck": {"chainId": 46630, "address": CONTROLLER}}));
    assert!(!err, "{v}");
    assert_eq!(
        v["crossCheck"]["agreement"], "disagree",
        "QLAYER observed key_visible"
    );
    // Oak's output names no address: the binding is the caller's statement, and says so.
    let binding = v["crossCheck"]["addressBinding"]
        .as_str()
        .unwrap_or_default();
    assert!(
        binding.contains("caller's statement")
            && binding.to_lowercase().contains(&CONTROLLER.to_lowercase()),
        "{v}"
    );
}

/// RecordGuard REC-01 live, through MCP: agent 20515's Raeto record on Robinhood Chain
/// mainnet verifies for its scope, and its genesis is the one Raeto documents.
#[test]
fn live_raeto_record_20515() {
    let Some(mut m) = live() else { return };
    let (r, err) = m.call("qlayer_raeto_record_verify", json!({"agentId": "20515"}));
    assert!(!err, "{r}");
    let rep = &r["report"];
    eprintln!("{}", serde_json::to_string_pretty(&rep["checks"]).unwrap());
    assert_eq!(rep["overall"], "VERIFIED_FOR_SCOPE", "{rep}");
    assert_eq!(
        rep["statements"][0]["feedbackHash"],
        "0xe08f51e2796370debf398865e242f2128ebcfd7b32fca79374906ae21e82c0b7"
    );
    assert_eq!(rep["checks"]["figures"]["status"], "NOT_CHECKED");
    assert!(r["reportSha256"].as_str().unwrap().starts_with("0x"));
}

/// RecordGuard TRU-01 live, through MCP: the current trust answer for 20515 carries
/// signatures that recover Raeto's pinned attester, and its signed latestStatement is a
/// statement of the record QLAYER verified itself.
#[test]
fn live_raeto_trust_20515() {
    let Some(mut m) = live() else { return };
    let (r, err) = m.call(
        "qlayer_raeto_trust_verify",
        json!({"agentId": "20515", "crossCheckRecord": true}),
    );
    assert!(!err, "{r}");
    eprintln!("{}", serde_json::to_string_pretty(&r["checks"]).unwrap());
    assert_eq!(r["overall"], "VERIFIED_FOR_SCOPE", "{r}");
    assert_eq!(
        r["payloads"]["signed"]["checks"]["signature"]["status"],
        "PASS"
    );
    assert_eq!(
        r["recordCrossCheck"]["status"], "PASS",
        "{}",
        r["recordCrossCheck"]
    );
    assert!(r.get("verdict").is_none());
}
