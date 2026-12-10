//! Host-side pieces for running QLAYER next to Oak's own MCP server in one MCP host.
//!
//! The two servers never talk to each other. The host does two small jobs, as hooks:
//!
//! - **guard** (before every tool call): of Oak's tools, only the read-only
//!   `oak_quantum_check` may run. Oak lists it behind its generic `run_read_tool`, so a
//!   tool-name allowlist alone would admit every Oak read; the guard checks the arguments.
//! - **import** (after `oak_quantum_check`): the host copies Oak's output, byte for byte,
//!   into QLAYER's import folder and tells the model its import id, so the model never
//!   retypes the report.
//!
//! The expected server names are `oak` and `qlayer`, as written by `qlayer-agent oak-host`.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::Path;

pub const OAK_READ_TOOL: &str = "mcp__oak__run_read_tool";
pub const OAK_QUANTUM_CHECK: &str = "oak_quantum_check";
pub const QLAYER_PREFIX: &str = "mcp__qlayer__";

/// Tools the host profile allows. Everything else is not offered to the model, and the
/// guard refuses it anyway.
pub const ALLOWED_TOOLS: &[&str] = &[
    OAK_READ_TOOL,
    "mcp__qlayer__qlayer_status",
    "mcp__qlayer__qlayer_algorithms",
    "mcp__qlayer__qlayer_inspect_quantum_report",
    "mcp__qlayer__qlayer_quantum_assess",
    "mcp__qlayer__qlayer_verify_proof",
    "mcp__qlayer__qlayer_verify_receipt",
    "mcp__qlayer__qlayer_identity_get",
    "mcp__qlayer__qlayer_key_history",
    "mcp__qlayer__qlayer_proof_status",
    "mcp__qlayer__qlayer_crypto_benchmark",
    "mcp__qlayer__qlayer_attestation_status",
];

/// Every other tool Oak 0.5.2 lists, so the host does not offer them to the model: the
/// ones that act, sign, spend or change settings first, then the reads this profile does
/// not use. A tool a later Oak adds is still refused by the guard.
pub const OAK_HIDDEN_TOOLS: &[&str] = &[
    "mcp__oak__run_tool",
    "mcp__oak__oak_prepare",
    "mcp__oak__oak_execute",
    "mcp__oak__oak_spending_limit",
    "mcp__oak__oak_cleanup_allowances",
    "mcp__oak__send",
    "mcp__oak__swap",
    "mcp__oak__find_tool",
    "mcp__oak__find_token",
    "mcp__oak__balances",
    "mcp__oak__price",
    "mcp__oak__quote",
    "mcp__oak__history",
    "mcp__oak__positions",
    "mcp__oak__account",
    "mcp__oak__oak_receipts",
    "mcp__oak__oak_playbook",
];

fn is_address(s: &str) -> bool {
    s.len() == 42 && s.starts_with("0x") && s[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

/// The guard's decision for one PreToolUse event: `Ok` lets the call run.
pub fn guard(event: &Value) -> Result<(), String> {
    let tool = event["tool_name"].as_str().unwrap_or_default();
    let input = &event["tool_input"];
    if tool.starts_with(QLAYER_PREFIX) {
        // QLAYER enforces its own policy; its signing and chain writes are off by default.
        return Ok(());
    }
    if tool == OAK_READ_TOOL && input["name"] == OAK_QUANTUM_CHECK {
        let args = &input["arguments"];
        let ok = match args {
            Value::Null => true,
            Value::Object(m) => m
                .iter()
                .all(|(k, v)| k == "wallet" && v.as_str().is_some_and(is_address)),
            _ => false,
        };
        let others = input
            .as_object()
            .is_some_and(|m| m.keys().all(|k| k == "name" || k == "arguments"));
        if ok && others {
            return Ok(());
        }
        return Err(format!(
            "{OAK_QUANTUM_CHECK} may take only an optional wallet address"
        ));
    }
    let what = if tool == OAK_READ_TOOL {
        format!("{tool} {}", input["name"])
    } else {
        tool.to_string()
    };
    Err(format!(
        "{what} is not allowed in this host profile; the only Oak call allowed is \
         {OAK_READ_TOOL} with name {OAK_QUANTUM_CHECK}"
    ))
}

/// The text of an MCP tool result as a host passes it to a hook.
fn response_text(resp: &Value) -> Option<String> {
    match resp {
        Value::String(s) => Some(s.clone()),
        Value::Array(items) => items.iter().find_map(|i| match i {
            Value::String(s) => Some(s.clone()),
            Value::Object(_) if i["type"] == "text" => i["text"].as_str().map(String::from),
            _ => None,
        }),
        Value::Object(_) if resp.get("content").is_some() => response_text(&resp["content"]),
        _ => None,
    }
}

/// Handles one PostToolUse event. Returns the hook's JSON answer, or `None` when the event
/// is not an `oak_quantum_check` result.
pub fn import(event: &Value, root: &Path, max: usize) -> Result<Option<Value>, String> {
    let input = &event["tool_input"];
    if event["tool_name"] != OAK_READ_TOOL || input["name"] != OAK_QUANTUM_CHECK {
        return Ok(None);
    }
    let text = response_text(&event["tool_response"])
        .ok_or("the oak_quantum_check result has no text content")?;
    let bytes = text.into_bytes();
    if bytes.len() > max {
        return Err(format!("the result exceeds {max} bytes"));
    }
    let digest = hex::encode(Sha256::digest(&bytes));
    let id = format!("oak-quantum-{}.json", &digest[..16]);
    write_private(root, &id, &bytes)?;
    let subject = match input["arguments"]["wallet"].as_str() {
        Some(w) => format!(
            "It was requested for wallet {w}; the report itself names no address, so pass {w} \
             as crossCheck.address."
        ),
        None => "It was requested for Oak's own wallet (no wallet argument); the report itself \
                 names no address, so ask the person for that wallet's address before a \
                 crossCheck."
            .to_string(),
    };
    Ok(Some(json!({
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": format!(
                "Host import boundary: this exact {OAK_QUANTUM_CHECK} output was saved for \
                 QLAYER as importId {id} (sha256 {digest}). {subject}"
            )
        }
    })))
}

/// Writes a 0600 file inside `root` without following links: a temporary name, then a
/// rename over the final name.
fn write_private(root: &Path, id: &str, bytes: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let meta = std::fs::symlink_metadata(root).map_err(|e| format!("{}: {e}", root.display()))?;
    if !meta.is_dir() {
        return Err(format!("{} is not a folder", root.display()));
    }
    let tmp = root.join(format!(".{id}.{}.tmp", std::process::id()));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc_nofollow())
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    let done = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = done.and_then(|()| std::fs::rename(&tmp, root.join(id))) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.to_string());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn libc_nofollow() -> i32 {
    0x0100
}

#[cfg(target_os = "linux")]
fn libc_nofollow() -> i32 {
    0o400000
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn libc_nofollow() -> i32 {
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(tool: &str, input: Value) -> Value {
        json!({"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": input})
    }

    #[test]
    fn guard_admits_only_the_quantum_check() {
        let w = "0x0e1ce3cfde080bb4c616ed2820939404b700c0d3";
        for ok in [
            ev(
                OAK_READ_TOOL,
                json!({"name": "oak_quantum_check", "arguments": {}}),
            ),
            ev(OAK_READ_TOOL, json!({"name": "oak_quantum_check"})),
            ev(
                OAK_READ_TOOL,
                json!({"name": "oak_quantum_check", "arguments": {"wallet": w}}),
            ),
            ev("mcp__qlayer__qlayer_inspect_quantum_report", json!({})),
        ] {
            assert!(guard(&ok).is_ok(), "{ok}");
        }
        for bad in [
            ev(OAK_READ_TOOL, json!({"name": "balances", "arguments": {}})),
            ev(
                OAK_READ_TOOL,
                json!({"name": "oak_quantum_check", "arguments": {"wallet": "me"}}),
            ),
            ev(
                OAK_READ_TOOL,
                json!({"name": "oak_quantum_check", "arguments": {"wallet": w, "x": 1}}),
            ),
            ev(
                OAK_READ_TOOL,
                json!({"name": "oak_quantum_check", "arguments": [w]}),
            ),
            ev(
                OAK_READ_TOOL,
                json!({"name": "oak_quantum_check", "arguments": {}, "extra": 1}),
            ),
            ev("mcp__oak__run_tool", json!({"name": "oak_quantum_check"})),
            ev("mcp__oak__oak_execute", json!({"actionId": "oa_"})),
            ev("mcp__oak__send", json!({})),
            ev("mcp__oak__balances", json!({})),
            ev("Bash", json!({"command": "oak export"})),
            ev("mcp__qlayerx__anything", json!({})),
            json!({}),
        ] {
            assert!(guard(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn import_copies_the_exact_text() {
        let dir = std::env::temp_dir().join(format!("qlayer-host-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let text = r#"{"status":"key_visible","checked":[],"notChecked":[],"advice":"x"}"#;
        for resp in [
            json!(text),
            json!([{"type": "text", "text": text}]),
            json!({"content": [{"type": "text", "text": text}]}),
        ] {
            let e = json!({"tool_name": OAK_READ_TOOL,
                "tool_input": {"name": "oak_quantum_check", "arguments": {"wallet": "0x0e1ce3cfde080bb4c616ed2820939404b700c0d3"}},
                "tool_response": resp});
            let out = import(&e, &dir, 1 << 20).unwrap().unwrap();
            let ctx = out["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .unwrap();
            let id = ctx
                .split("importId ")
                .nth(1)
                .unwrap()
                .split(' ')
                .next()
                .unwrap();
            assert_eq!(std::fs::read(dir.join(id)).unwrap(), text.as_bytes());
            assert!(ctx.contains("crossCheck.address"));
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(dir.join(id))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        let other = json!({"tool_name": OAK_READ_TOOL, "tool_input": {"name": "balances"}, "tool_response": "{}"});
        assert!(import(&other, &dir, 1 << 20).unwrap().is_none());
        let big = json!({"tool_name": OAK_READ_TOOL, "tool_input": {"name": "oak_quantum_check"}, "tool_response": "x".repeat(100)});
        assert!(import(&big, &dir, 10).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
