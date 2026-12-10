//! Zero-configuration start (as an MCP host launches `npx qlayer-mcp`) and `qlayer-agent init`.
//! Each process gets an empty HOME and a cleared environment.
mod common;
use common::*;
use serde_json::json;
use std::path::Path;
use std::process::Command;

fn clean(bin: &str, home: &Path) -> Command {
    let mut c = Command::new(bin);
    c.env_clear()
        .env("HOME", home)
        .env("QLAYER_CRYPTO_WORKER", worker());
    c
}

#[test]
fn no_policy_file_uses_the_builtin_read_only_policy() {
    let home = tmp("home-builtin");
    let mut m = Mcp::from_command(clean(env!("CARGO_BIN_EXE_qlayer-mcp"), &home));
    let (s, err) = m.call("qlayer_status", json!({}));
    assert!(!err, "{s}");
    assert_eq!(
        s["provider"]["status"], "available",
        "worker found through $QLAYER_CRYPTO_WORKER"
    );
    assert_eq!(s["networks"][0]["chainId"], 46630);
    assert_eq!(s["networks"][0]["registries"], "built-in testnet record");
    // Mainnet is there for reads only: no QLAYER registry, no writes.
    assert_eq!(s["networks"][1]["chainId"], 4663);
    assert_eq!(s["networks"][1]["registries"], "none");
    assert_eq!(s["imports"], "not configured");
    assert_eq!(s["signing"], "disabled");
    assert_eq!(s["registryWrites"], "disabled");
    assert_eq!(m.tool_names().len(), 11, "the read tools only");
    // Artifacts can still be passed inline, and verification is real.
    let dir = tmp("builtin-sign");
    let bundle = sign(&dir, b"zero-config", "falcon");
    let (v, _) = m.call(
        "qlayer_verify_proof",
        json!({"proof": {"base64": b64(&bundle)}, "payload": {"base64": b64(b"zero-config")}}),
    );
    assert_eq!(v["checks"]["signature"]["status"], "valid", "{v}");
    // No import folder: an import id is refused, not looked up anywhere.
    let (v, err) = m.call(
        "qlayer_verify_proof",
        json!({"proof": {"importId": "x.json"}}),
    );
    assert!(err, "{v}");
}

#[test]
fn init_writes_a_private_policy_once_and_the_server_picks_it_up() {
    use std::os::unix::fs::PermissionsExt;
    let home = tmp("home-init");
    let agent = env!("CARGO_BIN_EXE_qlayer-agent");
    let st = clean(agent, &home).arg("init").output().unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let dir = home.join(".qlayer-agent");
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir.join("policy.json")), 0o600);
    assert_eq!(mode(&dir.join("imports")), 0o700);
    assert_eq!(mode(&dir.join("approvals")), 0o700);
    // Never overwrites.
    let again = clean(agent, &home).arg("init").output().unwrap();
    assert!(!again.status.success());
    let check = clean(agent, &home).arg("policy-check").output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(v["source"], json!(dir.join("policy.json")));
    assert_eq!(v["signing"], false);
    let mut m = Mcp::from_command(clean(env!("CARGO_BIN_EXE_qlayer-mcp"), &home));
    let (s, _) = m.call("qlayer_status", json!({}));
    assert_eq!(s["imports"], "configured");
}

#[test]
fn a_broken_policy_file_is_an_error_not_a_fallback() {
    use std::os::unix::fs::PermissionsExt;
    let home = tmp("home-broken");
    let dir = home.join(".qlayer-agent");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("policy.json");
    std::fs::write(&p, br#"{"schema":"qlayer-agent-policy/v1"}"#).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    let out = clean(env!("CARGO_BIN_EXE_qlayer-mcp"), &home)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty(), "nothing on the MCP channel");
    // Group-writable is refused too.
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o620)).unwrap();
    let out = clean(env!("CARGO_BIN_EXE_qlayer-mcp"), &home)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}
