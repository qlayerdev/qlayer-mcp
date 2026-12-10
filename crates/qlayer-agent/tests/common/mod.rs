//! Test harness: a real `qlayer-mcp` process, the real worker, real QLP-001 bundles made by
//! the real `qlayer sign`. Nothing here simulates cryptography. If the worker or the CLI
//! is missing the tests fail; they are never skipped silently.
#![allow(dead_code)]
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

/// Repository root.
pub fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

pub fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn required(var: &str, default: PathBuf) -> PathBuf {
    let p = std::env::var_os(var).map(PathBuf::from).unwrap_or(default);
    assert!(
        p.is_file(),
        "{} not found at {} (run scripts/fetch-qlayer.sh, or set {var} to an absolute path)",
        var,
        p.display()
    );
    p
}

pub fn worker() -> PathBuf {
    required(
        "QLAYER_WORKER",
        root().join(".qlayer-bin/qlayer-crypto-worker"),
    )
}

pub fn cli() -> PathBuf {
    required("QLAYER_CLI", root().join(".qlayer-bin/qlayer"))
}

pub fn tmp(name: &str) -> PathBuf {
    let mut raw = [0u8; 8];
    getrandom::fill(&mut raw).unwrap();
    let d = std::env::temp_dir().join(format!("qlayer-agent-it-{name}-{}", hex::encode(raw)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

pub fn policy_value(dir: &Path) -> Value {
    let mut v: Value =
        serde_json::from_str(include_str!("../../../../config/policy.example.json")).unwrap();
    v["worker"] = json!(worker());
    v["imports"] = json!(dir.join("imports"));
    v["auditLog"] = json!(dir.join("audit.jsonl"));
    v["signing"]["stateDir"] = json!(dir.join("approvals"));
    v["signing"]["qlayerCli"] = json!(cli());
    std::fs::create_dir_all(dir.join("imports")).unwrap();
    v
}

pub fn write_policy(dir: &Path, v: &Value) -> PathBuf {
    let p = dir.join("policy.json");
    std::fs::write(&p, serde_json::to_vec_pretty(v).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    p
}

/// Signs `payload` with a one-time key through the real CLI; returns the bundle bytes.
pub fn sign(dir: &Path, payload: &[u8], algorithm: &str) -> Vec<u8> {
    let p = dir.join(format!("payload-{algorithm}"));
    let out = dir.join(format!("bundle-{algorithm}.json"));
    std::fs::write(&p, payload).unwrap();
    let st = Command::new(cli())
        .args([
            "sign",
            "--algorithm",
            algorithm,
            "--media-type",
            "application/json",
            "--action",
            "oak.receipt.attested",
        ])
        .arg("--payload")
        .arg(&p)
        .arg("--out")
        .arg(&out)
        .arg("--worker")
        .arg(worker())
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(st.success(), "qlayer sign failed");
    std::fs::read(out).unwrap()
}

pub fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub struct Mcp {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next: u64,
    pub transcript: Vec<String>,
}

impl Mcp {
    pub fn start(policy: &Path) -> Self {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_qlayer-mcp"));
        cmd.arg("--policy").arg(policy);
        Self::from_command(cmd)
    }

    /// Starts `cmd` (a `qlayer-mcp` command line) and completes the MCP handshake.
    pub fn from_command(mut cmd: Command) -> Self {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut m = Self {
            child,
            stdin,
            stdout,
            next: 1,
            transcript: vec![],
        };
        let r = m.request("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}));
        assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
        m.send_raw(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        m
    }

    pub fn send_raw(&mut self, line: &[u8]) {
        self.stdin.write_all(line).unwrap();
        self.stdin.write_all(b"\n").unwrap();
        self.stdin.flush().unwrap();
    }

    pub fn read(&mut self) -> Value {
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        assert!(!line.is_empty(), "server closed stdout");
        self.transcript.push(line.clone());
        serde_json::from_str(&line).expect("stdout carries only JSON-RPC")
    }

    pub fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next;
        self.next += 1;
        let msg = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        self.send_raw(serde_json::to_string(&msg).unwrap().as_bytes());
        let r = self.read();
        assert_eq!(r["id"], id);
        r
    }

    /// Calls a tool; returns (structuredContent, isError).
    pub fn call(&mut self, name: &str, args: Value) -> (Value, bool) {
        let r = self.request("tools/call", json!({"name": name, "arguments": args}));
        let res = &r["result"];
        assert!(res.is_object(), "no result: {r}");
        // The text content is the same JSON as structuredContent.
        let text: Value =
            serde_json::from_str(res["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(text, res["structuredContent"]);
        (
            res["structuredContent"].clone(),
            res["isError"].as_bool().unwrap(),
        )
    }

    pub fn tool_names(&mut self) -> Vec<String> {
        let r = self.request("tools/list", json!({}));
        r["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect()
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn code(v: &Value) -> &str {
    v["error"]["code"].as_str().unwrap_or("")
}
