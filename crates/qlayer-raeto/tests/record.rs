//! Raeto account records: the genuine record of agent 20515 as Robinhood Chain mainnet
//! returned it on 2026-12-12 (fixtures/record-20515.snapshot.json, every RPC answer kept as
//! read), and changed copies of it. A changed copy is synthetic by construction.
use alloy::primitives::{B256, keccak256};
use alloy::sol_types::SolEvent;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use qlayer_raeto::canonical::{DATA_URI_BASE64, DATA_URI_UTF8, canonical, decode_feedback_uri};
use qlayer_raeto::record::{NewFeedback, Read, Snapshot, verify};
use serde_json::{Value, json};

const SNAPSHOT: &str = include_str!("fixtures/record-20515.snapshot.json");
/// Documented by Raeto at https://raeto.cc/account-history §13.1.
const GENESIS_TX: &str = "0x140168157401994f2e5e2a28a8bc2bf9cc3182325f620181758aadc9d2366ccf";
const GENESIS_HASH: &str = "0xe08f51e2796370debf398865e242f2128ebcfd7b32fca79374906ae21e82c0b7";

fn snap() -> Snapshot {
    serde_json::from_str(SNAPSHOT).unwrap()
}

fn logs(s: &mut Snapshot) -> &mut Vec<Value> {
    match &mut s.writers[0].logs {
        Read::Ok(l) => l,
        Read::Error(_) => panic!("fixture has logs"),
    }
}

fn decode(log: &Value) -> NewFeedback {
    let topics: Vec<B256> = log["topics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap().parse().unwrap())
        .collect();
    let data = hex::decode(&log["data"].as_str().unwrap()[2..]).unwrap();
    NewFeedback::decode_raw_log(topics, &data).unwrap()
}

fn encode(log: &mut Value, ev: &NewFeedback) {
    log["data"] = json!(format!("0x{}", hex::encode(ev.encode_data())));
    log["topics"][3] = json!(keccak256(ev.tag1.as_bytes()).to_string());
}

/// Changes entry `i` of the registry log.
fn edit_entry(s: &mut Snapshot, i: usize, f: impl FnOnce(&mut NewFeedback)) {
    let log = &mut logs(s)[i];
    let mut ev = decode(log);
    f(&mut ev);
    encode(log, &ev);
}

/// Changes the statement file of entry `i` and, unless told otherwise, re-hashes it so the
/// entry's feedbackHash matches the changed file.
fn edit_file(s: &mut Snapshot, i: usize, rehash: bool, f: impl FnOnce(&mut Value)) {
    edit_entry(s, i, |ev| {
        let mut file = decode_feedback_uri(&ev.feedbackURI).unwrap().file;
        f(&mut file);
        let text = canonical(&file).unwrap();
        ev.feedbackURI = if ev.feedbackURI.starts_with(DATA_URI_UTF8) {
            format!("{DATA_URI_UTF8}{text}")
        } else {
            format!("{DATA_URI_BASE64}{}", STANDARD.encode(&text))
        };
        if rehash {
            ev.feedbackHash = keccak256(text.as_bytes());
        }
    });
}

fn check(r: &Value, name: &str) -> String {
    r["checks"][name]["status"].as_str().unwrap().to_string()
}

#[test]
fn rec_01_genuine_record_verifies_for_scope() {
    let r = verify(&snap(), "test");
    assert_eq!(r["overall"], "VERIFIED_FOR_SCOPE", "{r:#}");
    for c in [
        "found",
        "files",
        "profile",
        "chain",
        "anchors",
        "corrections",
        "sourceFinality",
    ] {
        assert_eq!(check(&r, c), "PASS", "{c}: {}", r["checks"][c]);
    }
    // The genesis is the one Raeto documents, and its totals stay an unanchored claim.
    let g = &r["statements"][0];
    assert_eq!(
        (g["seq"].as_u64(), g["kind"].as_str()),
        (Some(1), Some("genesis"))
    );
    assert_eq!(g["tx"], GENESIS_TX);
    assert_eq!(g["feedbackHash"], GENESIS_HASH);
    assert_eq!(g["block"], 104_531_419);
    assert_eq!(check(&r, "genesisTotals"), "NOT_CHECKED");
    for c in ["figures", "receiptInclusion", "receiptCompleteness"] {
        assert_eq!(check(&r, c), "NOT_CHECKED");
    }
    // The report is canonical JSON: deterministic bytes for signing.
    assert_eq!(
        canonical(&r).unwrap(),
        canonical(&verify(&snap(), "test")).unwrap()
    );
}

#[test]
fn rec_02_altered_bytes_hash_registry_writer_chain_tags_decimals() {
    // A file byte changed, feedbackHash left alone.
    let mut s = snap();
    edit_file(&mut s, 0, false, |f| {
        f["account"]["genesis"]["spent"] = json!("999")
    });
    let r = verify(&s, "test");
    assert_eq!(check(&r, "files"), "FAIL");
    assert_eq!(r["overall"], "INVALID");

    // feedbackHash changed.
    let mut s = snap();
    edit_entry(&mut s, 0, |ev| ev.feedbackHash = B256::repeat_byte(7));
    assert_eq!(check(&verify(&s, "test"), "files"), "FAIL");

    // A consistent rewrite of statement 2 (file and hash) breaks the chain at statement 3.
    let mut s = snap();
    edit_file(&mut s, 1, true, |f| {
        f["account"]["posted"]["reason"] = json!("weekly")
    });
    let r = verify(&s, "test");
    assert_eq!(check(&r, "files"), "PASS");
    assert_eq!(check(&r, "chain"), "FAIL", "{}", r["checks"]["chain"]);

    // Another chain in agentRegistry; another agent; the writer misnamed.
    for (field, value) in [
        (
            "agentRegistry",
            json!("eip155:1:0x8004A169FB4a3325136EB29fA0ceB6D2e539a432"),
        ),
        ("agentId", json!("437")),
        (
            "clientAddress",
            json!("eip155:4663:0x0000000000000000000000000000000000000001"),
        ),
    ] {
        let mut s = snap();
        edit_file(&mut s, 0, true, |f| f[field] = value.clone());
        assert_eq!(check(&verify(&s, "test"), "files"), "FAIL", "{field}");
    }

    // The identity registry address changed but the chain kept: the reference verifier's
    // rule passes it, the profile does not.
    let mut s = snap();
    edit_file(&mut s, 0, true, |f| {
        f["agentRegistry"] = json!("eip155:4663:0x0000000000000000000000000000000000000002")
    });
    let r = verify(&s, "test");
    assert_eq!(check(&r, "files"), "PASS");
    assert_eq!(check(&r, "profile"), "FAIL");

    // Tags differ between entry and file.
    let mut s = snap();
    edit_entry(&mut s, 0, |ev| ev.tag2 = "period".into());
    assert_eq!(check(&verify(&s, "test"), "files"), "FAIL");

    // Decimals other than 6.
    let mut s = snap();
    edit_entry(&mut s, 0, |ev| ev.valueDecimals = 18);
    assert_eq!(check(&verify(&s, "test"), "profile"), "FAIL");

    // A log from another contract, or for another writer: the RPC's answer is not trusted.
    let mut s = snap();
    logs(&mut s)[0]["address"] = json!("0x0000000000000000000000000000000000000003");
    assert_eq!(check(&verify(&s, "test"), "found"), "UNAVAILABLE");
    let mut s = snap();
    logs(&mut s)[0]["topics"][2] =
        json!("0x0000000000000000000000000000000000000000000000000000000000000004");
    assert_eq!(check(&verify(&s, "test"), "found"), "UNAVAILABLE");
}

#[test]
fn rec_03_malformed_files_are_not_statements() {
    for uri in [
        format!("{DATA_URI_BASE64}not base64!"),
        format!("{DATA_URI_BASE64}{}", STANDARD.encode([0xff, 0xfe, 0xfd])),
        format!(
            "{DATA_URI_BASE64}{}",
            STANDARD.encode(r#"{"a":"1","a":"2"}"#)
        ),
        format!("{DATA_URI_UTF8}{{\"a\": 1}}"),
        "https://example.com/statement.json".to_string(),
    ] {
        let mut s = snap();
        edit_entry(&mut s, 0, |ev| ev.feedbackURI = uri.clone());
        assert_eq!(check(&verify(&s, "test"), "files"), "FAIL", "{uri}");
    }
    // Over 8,192 bytes.
    let mut s = snap();
    edit_file(&mut s, 0, true, |f| {
        f["account"]["pad"] = json!("x".repeat(9000))
    });
    let r = verify(&s, "test");
    assert_eq!(check(&r, "files"), "FAIL");
    assert_eq!(check(&r, "profile"), "FAIL");
}

#[test]
fn rec_04_gaps_prev_windows_corrections_closed() {
    // Statement 2 missing while the registry says 2 entries: no false continuity.
    let mut s = snap();
    logs(&mut s).remove(1);
    s.writers[0].last_index = Read::Ok(2);
    let r = verify(&s, "test");
    assert_eq!(check(&r, "found"), "PASS");
    assert_eq!(check(&r, "chain"), "FAIL");

    // Overlapping window.
    let mut s = snap();
    edit_file(&mut s, 2, true, |f| {
        f["account"]["window"]["from"] = json!(1_793_700_000)
    });
    assert_eq!(check(&verify(&s, "test"), "chain"), "FAIL");

    // A statement after a closed one.
    let mut s = snap();
    edit_entry(&mut s, 1, |ev| ev.tag2 = "closed".into());
    edit_file(&mut s, 1, true, |f| {
        f["tag2"] = json!("closed");
        f["account"]["kind"] = json!("closed");
    });
    assert_eq!(check(&verify(&s, "test"), "chain"), "FAIL");

    // A correction naming a statement that is not in the record, then one that is.
    let mut s = snap();
    let mut corr = logs(&mut s)[2].clone();
    corr["logIndex"] = json!("0x7f");
    logs(&mut s).push(corr);
    s.writers[0].last_index = Read::Ok(4);
    edit_entry(&mut s, 3, |ev| ev.tag1 = "account.correction".into());
    edit_file(&mut s, 3, true, |f| {
        f["tag1"] = json!("account.correction");
        f["account"]["corrects"] = json!({"seq": 9, "hash": GENESIS_HASH});
    });
    assert_eq!(check(&verify(&s, "test"), "corrections"), "FAIL");
    edit_file(&mut s, 3, true, |f| {
        f["account"]["corrects"] = json!({"seq": 1, "hash": GENESIS_HASH})
    });
    let r = verify(&s, "test");
    assert_eq!(
        check(&r, "corrections"),
        "PASS",
        "{}",
        r["checks"]["corrections"]
    );
    assert_eq!(r["corrections"].as_array().unwrap().len(), 1);
}

#[test]
fn rec_05_partial_history_is_not_complete() {
    // The registry counts more entries than were read back.
    let mut s = snap();
    s.writers[0].last_index = Read::Ok(4);
    let r = verify(&s, "test");
    assert_eq!(check(&r, "found"), "FAIL");
    assert_eq!(r["overall"], "INVALID");

    // No statements at all, and the registry agrees: no record, not invalid.
    let mut s = snap();
    logs(&mut s).clear();
    s.writers[0].last_index = Read::Ok(0);
    s.writers[0].count_block = None;
    s.writers[0].newer_logs = None;
    s.anchors.clear();
    assert_eq!(verify(&s, "test")["overall"], "NO_RECORD");
}

#[test]
fn rec_06_outage_reorg_and_anchor_faults_never_pass() {
    // RPC outage while reading entries.
    let mut s = snap();
    s.writers[0].logs = Read::Error("eth_getLogs timed out".into());
    let r = verify(&s, "test");
    assert_eq!(check(&r, "found"), "UNAVAILABLE");
    assert_eq!(r["overall"], "INCOMPLETE");

    // The head block changed while reading.
    let mut s = snap();
    s.head_recheck = Read::Ok(B256::repeat_byte(1).to_string());
    let r = verify(&s, "test");
    assert_eq!(check(&r, "sourceFinality"), "FAIL");
    assert_eq!(r["overall"], "INVALID");

    // Only a latest block: not final.
    let mut s = snap();
    s.head.tag = "latest".into();
    assert_eq!(verify(&s, "test")["overall"], "INCOMPLETE");

    // Anchors: unreadable, missing, failed, from another wallet, another hour.
    let tx = s.anchors.keys().next().unwrap().clone();
    let base = snap();
    let mut s = base.clone();
    s.anchors.insert(tx.clone(), Read::Error("timeout".into()));
    assert_eq!(check(&verify(&s, "test"), "anchors"), "UNAVAILABLE");
    let mut s = base.clone();
    s.anchors.remove(&tx);
    assert_eq!(check(&verify(&s, "test"), "anchors"), "UNAVAILABLE");
    let edit = |f: &dyn Fn(&mut Value, &mut Value)| {
        let mut s = base.clone();
        if let Some(Read::Ok(a)) = s.anchors.get_mut(&tx) {
            let (t, r) = (a.tx.as_mut().unwrap(), a.receipt.as_mut().unwrap());
            f(t, r);
        }
        check(&verify(&s, "test"), "anchors")
    };
    assert_eq!(edit(&|_, r| r["status"] = json!("0x0")), "FAIL");
    assert_eq!(
        edit(&|t, _| t["from"] = json!("0x0000000000000000000000000000000000000005")),
        "FAIL"
    );
    assert_eq!(
        edit(&|t, _| {
            let mut input = t["input"].as_str().unwrap().to_string();
            input.replace_range(40..42, "ff");
            t["input"] = json!(input);
        }),
        "FAIL"
    );
    let mut s = base.clone();
    if let Some(Read::Ok(a)) = s.anchors.get_mut(&tx) {
        a.tx = None;
    }
    assert_eq!(check(&verify(&s, "test"), "anchors"), "FAIL");
}

#[test]
fn snapshot_round_trips_and_refuses_unknown_fields() {
    let s = snap();
    let again: Snapshot = serde_json::from_value(serde_json::to_value(&s).unwrap()).unwrap();
    assert_eq!(s, again);
    let mut v: Value = serde_json::from_str(SNAPSHOT).unwrap();
    v["extra"] = json!(1);
    assert!(serde_json::from_value::<Snapshot>(v).is_err());
}
