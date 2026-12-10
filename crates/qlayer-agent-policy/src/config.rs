//! The operator-owned policy file, loaded once at start-up.
//!
//! The agent has no tool that writes it and keeps no reference to the file after loading.
//! Fields that would weaken the design (default allow, self-modification, generic or
//! financial Oak execution, approval-free signing, native value, mainnet writes) are not
//! settings: the loader refuses any file that asks for them.
use crate::capability::{Capability, Level};
use crate::json;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "qlayer-agent-policy/v1";
pub const MAX_POLICY_BYTES: usize = 64 * 1024;
/// Robinhood Chain mainnet. Never writable in this release.
pub const MAINNET_CHAIN_ID: u64 = 4663;
/// The policy used when no policy file is given or found (`config/policy.default.json`).
pub const BUILTIN_POLICY: &[u8] = include_bytes!("../../../config/policy.default.json");

/// Where a loaded policy came from.
#[derive(Clone, Debug)]
pub enum PolicySource {
    File(PathBuf),
    BuiltIn,
}

impl std::fmt::Display for PolicySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File(p) => write!(f, "{}", p.display()),
            Self::BuiltIn => f.write_str("built-in read-only default"),
        }
    }
}

/// The default policy file: `$HOME/.qlayer-agent/policy.json`.
pub fn default_policy_path() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|h| h.is_absolute())
        .map(|h| h.join(".qlayer-agent").join("policy.json"))
}

/// Finds the policy: `--policy`, else `$QLAYER_AGENT_POLICY`, else the default file if it
/// exists, else the built-in read-only policy. A file that is named or found but fails its
/// checks is an error, never a silent fallback.
pub fn locate(explicit: Option<PathBuf>) -> Result<(Policy, PolicySource), ConfigError> {
    let named = explicit.or_else(|| std::env::var_os("QLAYER_AGENT_POLICY").map(PathBuf::from));
    let path = match named {
        Some(p) => Some(p),
        None => default_policy_path().filter(|p| p.exists()),
    };
    match path {
        Some(p) => Ok((Policy::load(&p)?, PolicySource::File(p))),
        None => Ok((Policy::builtin(), PolicySource::BuiltIn)),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Policy {
    pub schema: String,
    pub agent: AgentSection,
    pub read: ReadSection,
    pub oak: OakSection,
    #[serde(default)]
    pub networks: Vec<Network>,
    /// Root of the import directory: the only place selected artifacts are read from.
    pub imports: Option<PathBuf>,
    /// Fixed path of `qlayer-crypto-worker`. Absent: see [`Policy::worker_path`].
    #[serde(default)]
    pub worker: Option<PathBuf>,
    pub signing: SigningSection,
    pub chain_writes: ChainWritesSection,
    pub limits: Limits,
    /// Append-only audit log (decisions, codes and digests; never payloads).
    pub audit_log: Option<PathBuf>,
    pub security: SecuritySection,
    /// SHA-256 of the exact file bytes; bound into every approval.
    #[serde(skip_deserializing, default)]
    pub revision: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AgentSection {
    pub name: String,
    pub domain: String,
    pub default_policy: String,
    pub allow_self_modification: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ReadSection {
    /// Tool names of the L0/L1 capabilities that are switched on. Empty means none.
    pub allow: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct OakSection {
    pub mode: String,
    pub allow_generic_execution: bool,
    pub allow_financial_execution: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Network {
    pub chain_id: u64,
    pub rpc_url: String,
    /// Deployment record of the QLAYER registries on this chain. Absent on Robinhood Chain
    /// testnet (46630): the record built into the program is used.
    #[serde(default)]
    pub deployment: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SigningSection {
    pub enabled: bool,
    pub require_trusted_local_approval: bool,
    /// Staging area for requests awaiting local approval.
    pub state_dir: Option<PathBuf>,
    /// Fixed path of the `qlayer` CLI that produces QLP-001 bundles.
    pub qlayer_cli: Option<PathBuf>,
    pub keystore: Option<PathBuf>,
    /// Key ids (0x + 64 hex) the operator allows for attestations.
    #[serde(default)]
    pub allowed_keys: Vec<String>,
    /// QLP-001 `action` values an attestation may carry.
    #[serde(default)]
    pub purposes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ChainWritesSection {
    pub enabled: bool,
    #[serde(default)]
    pub allowed_chain_ids: Vec<u64>,
    /// Lowercase 0x addresses.
    #[serde(default)]
    pub allowed_contracts: Vec<String>,
    /// Solidity signatures, e.g. `anchorProof(bytes32,bytes32,uint64)`.
    #[serde(default)]
    pub allowed_functions: Vec<String>,
    pub allow_native_value: bool,
    #[serde(default)]
    pub max_gas: u64,
    #[serde(default)]
    pub max_fee_per_gas_wei: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Limits {
    pub max_import_bytes: usize,
    pub max_request_bytes: usize,
    pub max_json_depth: usize,
    pub max_concurrent_verifications: usize,
    pub verification_timeout_seconds: u64,
    pub approval_ttl_seconds: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SecuritySection {
    pub fail_closed: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("policy file: {0}")]
    Io(String),
    #[error("policy file must not be writable by group or others ({0:o})")]
    Permissions(u32),
    #[error("policy file: {0}")]
    Parse(String),
    #[error("policy refused: {0}")]
    Refused(String),
}

fn refuse<T>(m: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError::Refused(m.into()))
}

fn is_hex(s: &str, bytes: usize) -> bool {
    s.len() == 2 + 2 * bytes
        && s.starts_with("0x")
        && s[2..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_action(a: &str) -> bool {
    !a.is_empty()
        && a.len() <= 64
        && a.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c))
}

pub fn check_rpc_url(url: &str, chain_id: u64) -> Result<(), String> {
    if url.contains('@') || url.chars().any(|c| c.is_whitespace()) {
        return Err("credentials or spaces in an RPC URL are not accepted".into());
    }
    let local = url.starts_with("http://127.0.0.1:") || url.starts_with("http://localhost:");
    if url.starts_with("https://") || (local && chain_id == 31337) {
        Ok(())
    } else {
        Err(format!(
            "RPC URL for chain {chain_id} must be https (http only for a local dev chain)"
        ))
    }
}

impl Policy {
    /// Reads, checks and freezes the policy. Fails closed on any doubt.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let meta = std::fs::metadata(path).map_err(|e| ConfigError::Io(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode();
            if mode & 0o022 != 0 {
                return Err(ConfigError::Permissions(mode & 0o777));
            }
        }
        if meta.len() > MAX_POLICY_BYTES as u64 {
            return Err(ConfigError::Parse("larger than 64 KiB".into()));
        }
        let bytes = std::fs::read(path).map_err(|e| ConfigError::Io(e.to_string()))?;
        Self::from_bytes(&bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ConfigError> {
        let value = json::parse(bytes, MAX_POLICY_BYTES, 8)
            .map_err(|e| ConfigError::Parse(e.to_string()))?;
        let mut p: Policy =
            serde_json::from_value(value).map_err(|e| ConfigError::Parse(e.to_string()))?;
        p.revision = hex::encode(Sha256::digest(bytes));
        p.check()?;
        Ok(p)
    }

    fn check(&self) -> Result<(), ConfigError> {
        if self.schema != SCHEMA {
            return refuse(format!("schema must be {SCHEMA}"));
        }
        let a = &self.agent;
        if a.domain != "post_quantum_cryptography" {
            return refuse("agent.domain must be post_quantum_cryptography");
        }
        if a.default_policy != "deny" || a.allow_self_modification {
            return refuse("defaultPolicy must be deny and allowSelfModification false");
        }
        let o = &self.oak;
        if o.mode != "read_only" || o.allow_generic_execution || o.allow_financial_execution {
            return refuse("oak must be read_only with no generic or financial execution");
        }
        if !self.security.fail_closed {
            return refuse("security.failClosed must be true");
        }
        for name in &self.read.allow {
            match Capability::from_tool_name(name) {
                Some(c) if matches!(c.level(), Level::L0 | Level::L1) => {}
                Some(_) => return refuse(format!("{name} is not a read capability")),
                None => return refuse(format!("unknown capability {name:?} in read.allow")),
            }
        }
        for n in &self.networks {
            check_rpc_url(&n.rpc_url, n.chain_id).map_err(ConfigError::Refused)?;
            if self
                .networks
                .iter()
                .filter(|m| m.chain_id == n.chain_id)
                .count()
                > 1
            {
                return refuse(format!("chain {} listed twice", n.chain_id));
            }
        }
        let mut paths: Vec<&PathBuf> = self.worker.iter().collect();
        paths.extend(self.imports.iter());
        paths.extend(self.audit_log.iter());
        paths.extend(self.networks.iter().filter_map(|n| n.deployment.as_ref()));
        let s = &self.signing;
        paths.extend(s.state_dir.iter().chain(&s.qlayer_cli).chain(&s.keystore));
        if let Some(p) = paths.iter().find(|p| !p.is_absolute()) {
            return refuse(format!("{} must be an absolute path", p.display()));
        }
        if !s.require_trusted_local_approval {
            return refuse("signing.requireTrustedLocalApproval must be true");
        }
        if s.enabled {
            if s.state_dir.is_none() || s.qlayer_cli.is_none() {
                return refuse("signing needs stateDir and qlayerCli");
            }
            if s.allowed_keys.is_empty() || s.purposes.is_empty() {
                return refuse("signing needs at least one allowed key and one purpose");
            }
        }
        if let Some(k) = s.allowed_keys.iter().find(|k| !is_hex(k, 32)) {
            return refuse(format!("allowed key {k:?} must be 0x + 64 lowercase hex"));
        }
        if let Some(p) = s.purposes.iter().find(|p| !is_action(p)) {
            return refuse(format!("purpose {p:?} must be 1-64 chars of [a-z0-9._-]"));
        }
        let w = &self.chain_writes;
        if w.allow_native_value {
            return refuse("chainWrites.allowNativeValue must be false");
        }
        if w.allowed_chain_ids.contains(&MAINNET_CHAIN_ID) {
            return refuse("no mainnet writes in this release");
        }
        if let Some(c) = w.allowed_contracts.iter().find(|c| !is_hex(c, 20)) {
            return refuse(format!("contract {c:?} must be a lowercase 0x address"));
        }
        for f in &w.allowed_functions {
            if crate::txguard::KnownFunction::parse(f).is_none() {
                return refuse(format!(
                    "{f:?} is not a registry function the guard can decode"
                ));
            }
        }
        if w.enabled
            && (w.allowed_chain_ids.is_empty()
                || w.allowed_contracts.is_empty()
                || w.allowed_functions.is_empty()
                || w.max_gas == 0
                || w.max_fee_per_gas_wei == 0)
        {
            return refuse("registry writes need chain, contract, function and fee allowlists");
        }
        let l = &self.limits;
        let bad = l.max_import_bytes == 0
            || l.max_import_bytes > 4 * 1024 * 1024
            || l.max_request_bytes < 1024
            || l.max_request_bytes > 8 * 1024 * 1024
            || l.max_json_depth == 0
            || l.max_json_depth > 64
            || l.max_concurrent_verifications == 0
            || l.max_concurrent_verifications > 16
            || l.verification_timeout_seconds == 0
            || l.verification_timeout_seconds > 300
            || l.approval_ttl_seconds == 0
            || l.approval_ttl_seconds > 600;
        if bad {
            return refuse("a limit is zero or above its hard ceiling");
        }
        Ok(())
    }

    /// The built-in policy: read tools only, Robinhood Chain testnet, no import folder, no
    /// signing, no writes, no audit file. Used when no policy file is found.
    pub fn builtin() -> Self {
        Self::from_bytes(BUILTIN_POLICY).expect("the built-in policy is valid")
    }

    /// Where `qlayer-crypto-worker` is: the policy's fixed path; else `$QLAYER_CRYPTO_WORKER`
    /// if it is absolute (the npm launcher sets it to the worker of the `qlayer` package it
    /// depends on); else the file next to this program. Never a `PATH` lookup.
    pub fn worker_path(&self) -> PathBuf {
        if let Some(w) = &self.worker {
            return w.clone();
        }
        if let Some(w) = std::env::var_os("QLAYER_CRYPTO_WORKER").map(PathBuf::from)
            && w.is_absolute()
        {
            return w;
        }
        std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(|d| d.join("qlayer-crypto-worker")))
            .unwrap_or_else(|| PathBuf::from("/nonexistent/qlayer-crypto-worker"))
    }

    pub fn read_allows(&self, c: Capability) -> bool {
        matches!(c.level(), Level::L0 | Level::L1)
            && c.tool_name()
                .is_some_and(|n| self.read.allow.iter().any(|a| a == n))
    }

    pub fn network(&self, chain_id: u64) -> Option<&Network> {
        self.networks.iter().find(|n| n.chain_id == chain_id)
    }
}
