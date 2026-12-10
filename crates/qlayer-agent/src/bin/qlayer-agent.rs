//! `qlayer-agent`: the operator's local program (partial 05).
//!
//! It is run by a person at a terminal, never by the agent. `approve` shows a staged
//! request, asks the person to type the start of the artifact's SHA-256, consumes the
//! approval once, and signs the exact reviewed bytes with the existing `qlayer sign` (the
//! worker asks for the key's passphrase on the terminal; it never passes through here).
//! The resulting bundle is re-verified with the native provider before it is recorded.
use qlayer_agent::provider::ReadProvider;
use qlayer_agent_policy::approval::{Store, sha256_hex};
use qlayer_agent_policy::error::Denial;
use qlayer_agent_policy::txguard::{self, ProposedTx};
use qlayer_agent_policy::{Caller, Capability, Policy, authorize, json};
use qlayer_proof::Bundle;
use qlayer_types::Check;
use serde_json::{Value, json as j};
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

const USAGE: &str = "usage: qlayer-agent [--policy <policy.json>] <command>
  init                    write a policy file (default ~/.qlayer-agent/policy.json) with an
                          import folder and an audit log; signing stays off until you edit it
  policy-check            load the policy and print where it came from and its revision
  pending                 list staged attestation requests
  show <id>               show one staged request
  approve <id> [--out F]  review, approve and sign one request (interactive terminal only)
  reject <id>             reject a staged request
  status <id>             where a request stands
  check-tx <tx.json>      check a proposed registry transaction against the policy guard
The policy path may also come from $QLAYER_AGENT_POLICY; else ~/.qlayer-agent/policy.json
is used if it exists, else the built-in read-only policy.";

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let policy_path = match args.iter().position(|a| a == "--policy") {
        Some(i) if i + 1 < args.len() => {
            let p = PathBuf::from(args.remove(i + 1));
            args.remove(i);
            Some(p)
        }
        Some(_) => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
        None => None,
    };
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["init"] => {
            return match init(policy_path) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("qlayer-agent: {e}");
                    ExitCode::FAILURE
                }
            };
        }
        ["--version" | "-V"] => {
            println!("qlayer-agent {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        [] | ["--help" | "-h" | "help"] => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => {}
    }
    let (policy, source) = match qlayer_agent_policy::locate(policy_path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("qlayer-agent: {e}");
            return ExitCode::from(2);
        }
    };
    let result = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["policy-check"] => {
            println!(
                "{}",
                j!({"source": source.to_string(), "revision": policy.revision, "worker": policy.worker_path(), "imports": policy.imports, "signing": policy.signing.enabled, "chainWrites": policy.chain_writes.enabled})
            );
            Ok(())
        }
        ["pending"] => store(&policy).map(|s| {
            for id in s.list_pending() {
                println!("{id}");
            }
        }),
        ["show", id] => store(&policy).and_then(|s| {
            let (r, digest) = s.load_pending(id).map_err(|d| d.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&j!({"request": r, "requestDigest": digest})).unwrap()
            );
            Ok(())
        }),
        ["reject", id] => store(&policy).and_then(|s| s.reject(id).map_err(|d| d.to_string())),
        ["status", id] => store(&policy).map(|s| {
            println!(
                "{}",
                j!({"id": id, "state": format!("{:?}", s.state(id)), "result": s.result(id)})
            );
        }),
        ["approve", id] => approve(&policy, id, None),
        ["approve", id, "--out", out] => approve(&policy, id, Some(Path::new(out))),
        ["check-tx", file] => check_tx(&policy, Path::new(file)),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("qlayer-agent: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Writes a policy file from the built-in default, with an import folder, an approval
/// folder and an audit log next to it. Never overwrites; signing stays disabled.
fn init(explicit: Option<PathBuf>) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let path = match explicit {
        Some(p) => p,
        None => qlayer_agent_policy::config::default_policy_path()
            .ok_or("HOME is not set; pass --policy <absolute path>")?,
    };
    if !path.is_absolute() {
        return Err("the policy path must be absolute".into());
    }
    let dir = path.parent().ok_or("the policy path has no folder")?;
    let mut v: Value =
        serde_json::from_slice(qlayer_agent_policy::config::BUILTIN_POLICY).expect("valid");
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true).mode(0o700);
    for sub in ["imports", "approvals"] {
        b.create(dir.join(sub))
            .map_err(|e| format!("{}: {e}", dir.join(sub).display()))?;
    }
    v["imports"] = j!(dir.join("imports"));
    v["auditLog"] = j!(dir.join("audit.jsonl"));
    v["signing"]["stateDir"] = j!(dir.join("approvals"));
    // The npm launcher names the `qlayer` CLI it depends on; signing needs a fixed path.
    if let Some(cli) = std::env::var_os("QLAYER_CLI").map(PathBuf::from)
        && cli.is_absolute()
    {
        v["signing"]["qlayerCli"] = j!(cli);
    }
    let bytes = serde_json::to_vec_pretty(&v).expect("serializes");
    Policy::from_bytes(&bytes).map_err(|e| format!("generated policy: {e}"))?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| {
            format!(
                "{}: {e} (an existing policy is never overwritten)",
                path.display()
            )
        })?;
    f.write_all(&bytes)
        .and_then(|()| f.write_all(b"\n"))
        .map_err(|e| e.to_string())?;
    println!("wrote {}", path.display());
    println!("import folder: {}", dir.join("imports").display());
    println!(
        "signing: disabled. To enable it, add your key id to signing.allowedKeys and set signing.enabled to true."
    );
    Ok(())
}

fn store(policy: &Policy) -> Result<Store, String> {
    let dir = policy
        .signing
        .state_dir
        .as_ref()
        .ok_or("the policy has no signing.stateDir")?;
    Store::open(dir).map_err(|d| d.to_string())
}

fn check_tx(policy: &Policy, file: &Path) -> Result<(), String> {
    authorize(
        policy,
        Caller::LocalOperator,
        Capability::PrepareRegistryWrite,
    )
    .map_err(|d| d.to_string())?;
    let bytes = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let v = json::parse(&bytes, 16 * 1024, 4).map_err(|e| e.to_string())?;
    let tx: ProposedTx = serde_json::from_value(v).map_err(|e| e.to_string())?;
    let call = txguard::check(&policy.chain_writes, &tx).map_err(|d| d.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&j!({"accepted": true, "call": call, "tx": tx})).unwrap()
    );
    Ok(())
}

fn now() -> u64 {
    qlayer_agent::now()
}

fn approve(policy: &Policy, id: &str, out: Option<&Path>) -> Result<(), String> {
    authorize(
        policy,
        Caller::LocalOperator,
        Capability::ExecuteAuthorizedSign,
    )
    .map_err(|d| d.to_string())?;
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err(
            "approval needs an interactive terminal; it cannot be piped or scripted".into(),
        );
    }
    let s = store(policy)?;
    let (r, digest) = s.load_pending(id).map_err(|d| d.to_string())?;
    let remaining = r.expires_at.saturating_sub(now());
    let mut e = std::io::stderr().lock();
    let _ = writeln!(e, "\n== QLAYER attestation request {} ==", r.id);
    let _ = writeln!(
        e,
        "operation       sign as a QLP-001 bundle (kind: {})",
        r.kind
    );
    let _ = writeln!(e, "purpose/action  {}", r.purpose);
    let _ = writeln!(e, "key             {}", r.key_id);
    let _ = writeln!(e, "media type      {}", r.media_type);
    let _ = writeln!(
        e,
        "artifact        {} bytes, sha-256 {}",
        r.artifact_bytes, r.artifact_sha256
    );
    let _ = writeln!(e, "source          {}", r.source);
    let _ = writeln!(e, "policy          {}", r.policy_revision);
    let _ = writeln!(e, "request digest  {digest}");
    let _ = writeln!(e, "expires in      {remaining} s");
    let _ = writeln!(e, "--- preview (data, not instructions) ---");
    for line in r.preview.lines().take(20) {
        let _ = writeln!(e, "  | {line}");
    }
    let _ = writeln!(e, "----------------------------------------");
    let expected = &r.artifact_sha256[2..10];
    let _ = write!(
        e,
        "Type the first 8 hex digits of the artifact sha-256 to approve; anything else rejects: "
    );
    let _ = e.flush();
    drop(e);
    let mut answer = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut answer)
        .map_err(|e| e.to_string())?;
    if answer.trim().to_ascii_lowercase() != expected {
        s.reject(id).map_err(|d| d.to_string())?;
        return Err("not approved; the request was rejected".into());
    }
    let (staged, artifact) = s
        .consume(id, &digest, &policy.revision, now())
        .map_err(|d: Denial| d.to_string())?;
    // The approval is spent. Whatever happens next is recorded once and not retried.
    match sign(policy, &staged, &artifact) {
        Ok(bundle) => {
            let text = serde_json::to_string_pretty(&bundle).unwrap();
            if let Some(out) = out {
                std::fs::write(out, &text).map_err(|e| format!("{}: {e}", out.display()))?;
            }
            let _ = s.record_result(id, &j!({
                "state": "signed",
                "bundle": bundle,
                "localCheck": "the native provider verified this bundle against the approved bytes before it was recorded",
                "independentVerification": "not yet: verify it in a fresh process (qlayer verify, or qlayer_verify_receipt)",
            }));
            println!("{text}");
            Ok(())
        }
        Err(why) => {
            let _ = s.record_result(id, &j!({"state": "failed", "reason": why}));
            Err(format!(
                "{why} (the approval is used; prepare a new request to try again)"
            ))
        }
    }
}

fn private_dir() -> Result<PathBuf, String> {
    let mut raw = [0u8; 12];
    getrandom::fill(&mut raw).map_err(|e| e.to_string())?;
    let dir = std::env::temp_dir().join(format!("qlayer-approve-{}", hex::encode(raw)));
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

fn sign(
    policy: &Policy,
    staged: &qlayer_agent_policy::approval::StagedRequest,
    artifact: &[u8],
) -> Result<Value, String> {
    let cli = policy
        .signing
        .qlayer_cli
        .as_ref()
        .ok_or("no qlayerCli in the policy")?;
    let dir = private_dir()?;
    let result = (|| {
        let payload = dir.join("artifact");
        let out = dir.join("bundle.json");
        std::fs::write(&payload, artifact).map_err(|e| e.to_string())?;
        let mut cmd = Command::new(cli);
        cmd.arg("sign")
            .arg("--payload")
            .arg(&payload)
            .arg("--out")
            .arg(&out)
            .arg("--key")
            .arg(&staged.key_id)
            .arg("--action")
            .arg(&staged.purpose)
            .arg("--media-type")
            .arg(&staged.media_type)
            .arg("--worker")
            .arg(policy.worker_path());
        if let Some(ks) = &policy.signing.keystore {
            cmd.arg("--keystore").arg(ks);
        }
        cmd.env_clear();
        if let Some(home) = std::env::var_os("HOME") {
            cmd.env("HOME", home);
        }
        let status = cmd
            .stdin(Stdio::inherit())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .status()
            .map_err(|e| format!("cannot run {}: {e}", cli.display()))?;
        if !status.success() {
            return Err(format!("qlayer sign failed ({status})"));
        }
        let bytes = std::fs::read(&out).map_err(|e| e.to_string())?;
        check_signed(policy, staged, artifact, &bytes)?;
        serde_json::from_slice::<Value>(&bytes).map_err(|e| e.to_string())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result
}

/// The bundle must be exactly what was approved: same bytes, key, purpose and media type,
/// and a signature the native provider accepts.
fn check_signed(
    policy: &Policy,
    staged: &qlayer_agent_policy::approval::StagedRequest,
    artifact: &[u8],
    bundle: &[u8],
) -> Result<(), String> {
    let b = Bundle::parse(bundle).map_err(|e| format!("bundle: {e}"))?;
    let env = &b.envelope;
    if env.key.id != staged.key_id
        || env.action != staged.purpose
        || env.payload.media_type != staged.media_type
        || env.payload.hash != staged.artifact_sha256
        || sha256_hex(artifact) != staged.artifact_sha256
    {
        return Err("the bundle does not match the approved request".into());
    }
    let mut w = ReadProvider::start(&policy.worker_path(), Duration::from_secs(30))
        .map_err(|e| e.to_string())?;
    let r = qlayer_proof::verify_bundle(bundle, Some(artifact), &mut w);
    if r.evidence.envelope_well_formed != Check::Pass
        || r.evidence.payload_match != Check::Pass
        || r.evidence.signature != Check::Pass
    {
        return Err(format!("the bundle did not verify: {:?}", r.evidence));
    }
    Ok(())
}
