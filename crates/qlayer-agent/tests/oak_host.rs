//! `qlayer-agent oak-host`: the Claude Code profile that runs Oak's MCP server next to
//! QLAYER, and its two hooks, run exactly as the profile's settings.json names them.
//! Oak itself is not needed here: a placeholder file stands in for the `oak` command, and
//! the hook events are the JSON a host sends.
mod common;
use common::*;
use serde_json::{Value, json};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn clean(bin: &str, home: &Path) -> Command {
    let mut c = Command::new(bin);
    c.env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .env("QLAYER_CRYPTO_WORKER", worker());
    c
}

/// Runs a hook command line from settings.json with `event` on stdin.
fn run_hook(command: &str, home: &Path, event: &Value) -> (i32, String, String) {
    let mut c = clean("/bin/sh", home)
        .args(["-c", command])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin
        .take()
        .unwrap()
        .write_all(event.to_string().as_bytes())
        .unwrap();
    let o = c.wait_with_output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into(),
        String::from_utf8_lossy(&o.stderr).into(),
    )
}

#[test]
fn oak_host_profile_and_hooks() {
    use std::os::unix::fs::PermissionsExt;
    let home = tmp("home-oak-host");
    let agent = env!("CARGO_BIN_EXE_qlayer-agent");
    let oak = home.join("bin/oak");
    std::fs::create_dir_all(oak.parent().unwrap()).unwrap();
    std::fs::write(&oak, "#!/bin/sh\nexit 1\n").unwrap();

    // Without a policy file there is no import folder, so no profile.
    let o = clean(agent, &home)
        .args(["oak-host", "--oak"])
        .arg(&oak)
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("init"));

    assert!(clean(agent, &home).arg("init").status().unwrap().success());
    let o = clean(agent, &home)
        .args(["oak-host", "--oak"])
        .arg(&oak)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let dir = home.join(".qlayer-agent/oak-host");
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&dir.join("mcp.json")), 0o600);
    assert_eq!(mode(&dir.join("start")), 0o700);

    let mcp: Value = serde_json::from_slice(&std::fs::read(dir.join("mcp.json")).unwrap()).unwrap();
    assert_eq!(mcp["mcpServers"]["oak"]["command"], json!(oak));
    assert_eq!(mcp["mcpServers"]["oak"]["args"], json!(["mcp"]));
    let policy = home.join(".qlayer-agent/policy.json");
    assert_eq!(
        mcp["mcpServers"]["qlayer"]["args"],
        json!(["--policy", policy])
    );
    let start = std::fs::read_to_string(dir.join("start")).unwrap();
    for flag in [
        "--strict-mcp-config",
        "--tools ''",
        "--disallowedTools mcp__oak__run_tool",
        "mcp__oak__oak_execute",
        "mcp__oak__send",
    ] {
        assert!(start.contains(flag), "{flag} missing from start:\n{start}");
    }
    assert!(!start.contains("--allowedTools mcp__oak__run_tool"));

    let settings: Value =
        serde_json::from_slice(&std::fs::read(dir.join("settings.json")).unwrap()).unwrap();
    let guard = settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    let import = settings["hooks"]["PostToolUse"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    assert_eq!(settings["hooks"]["PreToolUse"][0]["matcher"], ".*");

    // The guard: only oak_quantum_check passes; the reason reaches the model on stderr.
    let call = |name: &str, args: Value| {
        json!({"hook_event_name": "PreToolUse", "tool_name": "mcp__oak__run_read_tool",
               "tool_input": {"name": name, "arguments": args}})
    };
    let wallet = "0x0e1ce3cfde080bb4c616ed2820939404b700c0d3";
    assert_eq!(
        run_hook(
            guard,
            &home,
            &call("oak_quantum_check", json!({"wallet": wallet}))
        )
        .0,
        0
    );
    let (code, _, err) = run_hook(guard, &home, &call("balances", json!({})));
    assert_eq!(code, 2);
    assert!(err.contains("not allowed"), "{err}");
    let send = json!({"tool_name": "mcp__oak__send", "tool_input": {"token": "ETH", "amount": "1", "to": wallet}});
    assert_eq!(run_hook(guard, &home, &send).0, 2);
    let (code, _, _) = {
        let mut c = clean("/bin/sh", &home)
            .args(["-c", guard])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(b"not json").unwrap();
        let o = c.wait_with_output().unwrap();
        (o.status.code().unwrap(), (), ())
    };
    assert_eq!(code, 2, "an unreadable event is blocked");

    // The import hook copies Oak's exact text into the import folder.
    let report = r#"{"status":"key_visible","checked":["outgoing transaction count on Robinhood Chain testnet (5)"],"notChecked":[],"advice":"SYNTHETIC: written by this test, not by Oak"}"#;
    let event = json!({"hook_event_name": "PostToolUse", "tool_name": "mcp__oak__run_read_tool",
        "tool_input": {"name": "oak_quantum_check", "arguments": {"wallet": wallet}},
        "tool_response": report});
    let (code, out, err) = run_hook(import, &home, &event);
    assert_eq!(code, 0, "{err}");
    let answer: Value = serde_json::from_str(&out).unwrap();
    let ctx = answer["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(ctx.contains(wallet), "{ctx}");
    let id = ctx
        .split("importId ")
        .nth(1)
        .unwrap()
        .split(' ')
        .next()
        .unwrap();
    let imports = home.join(".qlayer-agent/imports");
    assert_eq!(std::fs::read(imports.join(id)).unwrap(), report.as_bytes());

    // QLAYER reads it by import id; the same text passed inline hashes the same.
    let mut m = Mcp::from_command(clean(env!("CARGO_BIN_EXE_qlayer-mcp"), &home));
    let (a, err) = m.call(
        "qlayer_inspect_quantum_report",
        json!({"report": {"importId": id}}),
    );
    assert!(!err, "{a}");
    assert_eq!(a["reported"]["status"], "key_visible");
    let (b, err) = m.call(
        "qlayer_inspect_quantum_report",
        json!({"report": {"text": report}}),
    );
    assert!(!err, "{b}");
    assert_eq!(a["reportSha256"], b["reportSha256"]);
    assert_eq!(b["artifactSource"], "inline-text");
    // Two ways at once is refused.
    let (_, err) = m.call(
        "qlayer_inspect_quantum_report",
        json!({"report": {"text": report, "importId": id}}),
    );
    assert!(err);
}
