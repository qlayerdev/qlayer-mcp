//! Partial 05 end to end: the agent stages, a person approves at a terminal, the stored
//! test-only key signs through `qlayer sign`, and a fresh process verifies the result.
//! The terminal is a real pseudo-terminal (`script`), driven like a person would: the
//! approval program refuses to run without one.
mod common;
use common::*;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const PASS: &str = "test-only-passphrase-for-agent-approval";
const RECEIPT: &[u8] =
    br#"{"receipt":"SYNTHETIC test fixture, not an Oak receipt","kind":"approval"}"#;

fn new_key(dir: &Path) -> (std::path::PathBuf, String) {
    let ks = dir.join("keys");
    std::fs::create_dir_all(&ks).unwrap();
    let pf = dir.join("pass");
    std::fs::write(&pf, format!("{PASS}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pf, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let out = Command::new(cli())
        .args(["key", "new", "--label", "agent-approval-test"])
        .arg("--keystore")
        .arg(&ks)
        .arg("--passphrase-file")
        .arg(&pf)
        .arg("--worker")
        .arg(worker())
        .stderr(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    std::fs::remove_file(&pf).unwrap();
    (ks, v["keyId"].as_str().unwrap().to_string())
}

/// Runs `qlayer-agent approve` in a pseudo-terminal and answers its prompts.
/// `qlayer-agent approve <id>` inside a pseudo-terminal. BSD `script` (macOS) takes the command
/// as arguments; util-linux `script` (Linux) takes it as one `-c` string.
fn approve_command(policy: &Path, id: &str) -> Command {
    let agent = env!("CARGO_BIN_EXE_qlayer-agent");
    let mut cmd = Command::new("script");
    if cfg!(target_os = "macos") {
        cmd.args(["-q", "/dev/null", agent, "--policy"])
            .arg(policy)
            .args(["approve", id]);
    } else {
        cmd.args([
            "-qec",
            &format!("{agent} --policy {} approve {id}", policy.display()),
            "/dev/null",
        ]);
    }
    cmd
}

fn approve_in_pty(
    policy: &Path,
    id: &str,
    answer: &str,
    passphrase: Option<&str>,
) -> (bool, String) {
    let mut child = approve_command(policy, id)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = stdout.read(&mut buf) {
            if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let mut seen = String::new();
    let wait_for = |needle: &str, seen: &mut String| -> bool {
        let end = Instant::now() + Duration::from_secs(60);
        while !seen.contains(needle) {
            match rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
                Ok(b) => seen.push_str(&String::from_utf8_lossy(&b)),
                Err(_) => return false,
            }
        }
        true
    };
    assert!(
        wait_for("anything else rejects:", &mut seen),
        "no approval prompt: {seen}"
    );
    stdin.write_all(format!("{answer}\n").as_bytes()).unwrap();
    if let Some(p) = passphrase {
        assert!(
            wait_for("assphrase", &mut seen),
            "no passphrase prompt: {seen}"
        );
        std::thread::sleep(Duration::from_millis(200));
        stdin.write_all(format!("{p}\n").as_bytes()).unwrap();
    }
    let status = child.wait().unwrap();
    while let Ok(b) = rx.recv_timeout(Duration::from_millis(300)) {
        seen.push_str(&String::from_utf8_lossy(&b));
    }
    (status.success(), seen)
}

#[test]
fn a02_a05_o01_local_approval_signs_once() {
    let dir = tmp("approve");
    let (ks, key) = new_key(&dir);
    let mut v = policy_value(&dir);
    v["signing"]["enabled"] = json!(true);
    v["signing"]["allowedKeys"] = json!([key]);
    v["signing"]["keystore"] = json!(ks);
    let policy = write_policy(&dir, &v);

    // Agent side: stage.
    let mut m = Mcp::start(&policy);
    let args = json!({"artifact": {"base64": b64(RECEIPT)}, "purpose": "oak.receipt.attested", "mediaType": "application/json", "keyId": key});
    let (r, err) = m.call("qlayer_prepare_attestation", args.clone());
    assert!(!err, "{r}");
    let id = r["requestId"].as_str().unwrap().to_string();
    let sha = r["artifactSha256"].as_str().unwrap().to_string();

    // Not a terminal: refused, and the request stays pending.
    let out = Command::new(env!("CARGO_BIN_EXE_qlayer-agent"))
        .arg("--policy")
        .arg(&policy)
        .args(["approve", &id])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("interactive terminal"));
    assert_eq!(
        m.call("qlayer_attestation_status", json!({"requestId": id}))
            .0["state"],
        "pending"
    );

    // A person approves with the right digest prefix and the key's passphrase.
    let (ok, screen) = approve_in_pty(&policy, &id, &sha[2..10], Some(PASS));
    assert!(ok, "approval failed:\n{screen}");
    assert!(screen.contains("preview (data, not instructions)"));
    assert!(!screen.contains(PASS), "the passphrase is not echoed");

    let (s, _) = m.call("qlayer_attestation_status", json!({"requestId": id}));
    assert_eq!(s["state"], "finished", "{s}");
    assert_eq!(s["result"]["state"], "signed");
    let bundle = serde_json::to_vec(&s["result"]["bundle"]).unwrap();
    assert_eq!(s["result"]["bundle"]["envelope"]["key"]["id"], key.as_str());
    assert_eq!(
        s["result"]["bundle"]["envelope"]["action"],
        "oak.receipt.attested"
    );

    // Replay: the same approval cannot be used again.
    let (ok, screen) = {
        let out = approve_command(&policy, &id)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).to_string()
                + &String::from_utf8_lossy(&out.stderr),
        )
    };
    assert!(!ok && screen.contains("already approved"), "{screen}");

    // A fresh process verifies the signed receipt from public inputs only.
    drop(m);
    let d2 = tmp("fresh");
    let mut fresh = Mcp::start(&write_policy(&d2, &policy_value(&d2)));
    let (r, err) = fresh.call(
        "qlayer_verify_receipt",
        json!({"receipt": {"base64": b64(RECEIPT)}, "proof": {"base64": b64(&bundle)}}),
    );
    assert!(!err, "{r}");
    assert_eq!(r["checks"]["signature"]["status"], "valid");
    assert_eq!(r["checks"]["payloadIntegrity"]["status"], "valid");
    assert_eq!(r["checks"]["receiptProvenance"]["status"], "unavailable");
    let mut tampered = RECEIPT.to_vec();
    tampered[2] ^= 1;
    let (r, _) = fresh.call(
        "qlayer_verify_receipt",
        json!({"receipt": {"base64": b64(&tampered)}, "proof": {"base64": b64(&bundle)}}),
    );
    assert_eq!(r["overall"], "fail");
    std::fs::write(dir.join("o01-synthetic-bundle.json"), &bundle).unwrap();
    eprintln!(
        "bundle: {}",
        dir.join("o01-synthetic-bundle.json").display()
    );
}

/// A wrong digest prefix rejects the request; it cannot be approved afterwards.
#[test]
fn a01_wrong_answer_rejects() {
    let dir = tmp("reject");
    let (ks, key) = new_key(&dir);
    let mut v = policy_value(&dir);
    v["signing"]["enabled"] = json!(true);
    v["signing"]["allowedKeys"] = json!([key]);
    v["signing"]["keystore"] = json!(ks);
    let policy = write_policy(&dir, &v);
    let mut m = Mcp::start(&policy);
    let (r, _) = m.call("qlayer_prepare_attestation", json!({"artifact": {"base64": b64(RECEIPT)}, "purpose": "oak.receipt.attested", "mediaType": "application/json", "keyId": key}));
    let id = r["requestId"].as_str().unwrap().to_string();
    let (ok, screen) = approve_in_pty(&policy, &id, "yes", None);
    assert!(!ok, "{screen}");
    assert_eq!(
        m.call("qlayer_attestation_status", json!({"requestId": id}))
            .0["state"],
        "rejected"
    );
}

/// RecordGuard PQ-01, PQ-02 (QEXP-RAETO-001 machinery, live): the agent stages QLAYER's own
/// report on agent 20515's Raeto record, read from Robinhood Chain mainnet; a person approves
/// at a terminal; the test-only key signs with the native provider; a fresh process verifies
/// the bundle against the exact report bytes and rejects a changed byte. Runs only with
/// QLAYER_LIVE=1. The key is a throw-away test key, not anyone's identity.
#[test]
fn raeto_record_attestation_live() {
    if std::env::var("QLAYER_LIVE").as_deref() != Ok("1") {
        eprintln!("NOT RUN: set QLAYER_LIVE=1 for the live Raeto attestation test");
        return;
    }
    let dir = tmp("raeto-attest");
    let (ks, key) = new_key(&dir);
    let mut v = policy_value(&dir);
    v["signing"]["enabled"] = json!(true);
    v["signing"]["allowedKeys"] = json!([key]);
    v["signing"]["keystore"] = json!(ks);
    v["limits"]["verificationTimeoutSeconds"] = json!(60);
    let policy = write_policy(&dir, &v);
    let mut m = Mcp::start(&policy);
    assert!(
        m.tool_names()
            .iter()
            .any(|n| n == "qlayer_raeto_record_attest")
    );

    // The model chooses only the agent, purpose and key; it never supplies the report.
    let (r, err) = m.call(
        "qlayer_raeto_record_attest",
        json!({"agentId": "20515", "purpose": "raeto.record.attested", "keyId": key}),
    );
    assert!(!err, "{r}");
    assert_eq!(r["reportOverall"], "VERIFIED_FOR_SCOPE", "{r}");
    let report = qlayer_raeto::canonical::canonical(&r["report"]).unwrap();
    let sha = r["artifactSha256"].as_str().unwrap().to_string();
    assert_eq!(
        sha,
        qlayer_agent_policy::approval::sha256_hex(report.as_bytes()),
        "the staged bytes are the canonical report"
    );
    let id = r["requestId"].as_str().unwrap().to_string();
    let (ok, screen) = approve_in_pty(&policy, &id, &sha[2..10], Some(PASS));
    assert!(ok, "approval failed:\n{screen}");
    let (s, _) = m.call("qlayer_attestation_status", json!({"requestId": id}));
    assert_eq!(s["result"]["state"], "signed", "{s}");
    let bundle = serde_json::to_vec(&s["result"]["bundle"]).unwrap();
    assert_eq!(
        s["result"]["bundle"]["envelope"]["action"],
        "raeto.record.attested"
    );

    drop(m);
    let d2 = tmp("raeto-fresh");
    let mut fresh = Mcp::start(&write_policy(&d2, &policy_value(&d2)));
    let (r, err) = fresh.call(
        "qlayer_verify_proof",
        json!({"proof": {"base64": b64(&bundle)}, "payload": {"base64": b64(report.as_bytes())}}),
    );
    assert!(!err, "{r}");
    assert_eq!(r["checks"]["signature"]["status"], "valid", "{r}");
    assert_eq!(r["checks"]["payloadIntegrity"]["status"], "valid", "{r}");
    let mut tampered = report.clone().into_bytes();
    let at = report.find("VERIFIED_FOR_SCOPE").unwrap();
    tampered[at] = b'X';
    let (r, _) = fresh.call(
        "qlayer_verify_proof",
        json!({"proof": {"base64": b64(&bundle)}, "payload": {"base64": b64(&tampered)}}),
    );
    assert_eq!(r["overall"], "fail", "{r}");
    std::fs::write(dir.join("raeto-20515.report.json"), report.as_bytes()).unwrap();
    std::fs::write(dir.join("raeto-20515.proof.json"), &bundle).unwrap();
    eprintln!("evidence: {}", dir.display());
}
