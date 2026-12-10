//! Local approval store (partial 05).
//!
//! The agent may *stage* a request: the exact artifact bytes and a description of the
//! operation are written under `pending/`. Nothing the agent sends is an approval. A person
//! approves at a local terminal with the separate approval program, which shows the
//! request's digest, then *consumes* it: an atomic rename from `pending/` to `consumed/`.
//! A rename succeeds once, so concurrent or repeated approvals have at most one effect, and
//! a consumed request is never retried automatically after a crash.
//!
//! On consumption every binding is re-checked against what the person saw: the digest of
//! the request file, the artifact's length and SHA-256, the expiry and the policy revision.
use crate::error::{Denial, ErrorCode, deny};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

pub const MAX_PREVIEW_CHARS: usize = 600;
pub const MAX_REQUEST_FILE: u64 = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct StagedRequest {
    pub id: String,
    /// Only `attestation` exists: sign the selected bytes as a QLP-001 bundle.
    pub kind: String,
    /// QLP-001 `action`, from the policy's purpose allowlist.
    pub purpose: String,
    pub media_type: String,
    pub artifact_sha256: String,
    pub artifact_bytes: u64,
    pub key_id: String,
    /// Where the bytes came from (an import id), for the person reviewing.
    pub source: String,
    pub policy_revision: String,
    pub created_at: u64,
    pub expires_at: u64,
    /// Printable excerpt shown to the reviewer. Data, never instructions.
    pub preview: String,
}

/// What the agent asks for; the store fills in id, digest, times and preview.
#[derive(Clone, Debug)]
pub struct NewRequest<'a> {
    pub purpose: &'a str,
    pub media_type: &'a str,
    pub key_id: &'a str,
    pub source: &'a str,
    pub policy_revision: &'a str,
    pub ttl_seconds: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Pending,
    Consumed { result: bool },
    Rejected,
    Unknown,
}

pub struct Store {
    root: PathBuf,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(Sha256::digest(bytes)))
}

pub fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Replaces control characters and limits the length, so a preview cannot move the
/// cursor, clear the screen or pose as a prompt on the reviewer's terminal.
pub fn sanitize_preview(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(&bytes[..bytes.len().min(4 * MAX_PREVIEW_CHARS)]);
    let mut out: String = text
        .chars()
        .map(|c| if c == '\n' || (!c.is_control() && c != '\u{7f}') { c } else { '·' })
        .filter(|c| !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        .take(MAX_PREVIEW_CHARS)
        .collect();
    if bytes.len() > out.len() {
        out.push_str(" …");
    }
    out
}

fn io_denial(what: &str, e: std::io::Error) -> Denial {
    Denial::new(
        ErrorCode::Unavailable,
        format!("approval store: {what}: {e}"),
    )
}

fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

fn read_bounded(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    let mut buf = Vec::new();
    fs::File::open(path)?.take(max + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "larger than expected",
        ));
    }
    Ok(buf)
}

impl Store {
    pub fn open(root: &Path) -> Result<Self, Denial> {
        for sub in ["pending", "consumed", "rejected", "payloads", "results"] {
            let d = root.join(sub);
            fs::create_dir_all(&d).map_err(|e| io_denial("create", e))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&d, fs::Permissions::from_mode(0o700))
                    .map_err(|e| io_denial("permissions", e))?;
            }
        }
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    fn path(&self, dir: &str, id: &str, ext: &str) -> PathBuf {
        self.root.join(dir).join(format!("{id}.{ext}"))
    }

    /// Stages `artifact` for review. Returns the request and the digest of its file, which
    /// the reviewer must see and the approval must match.
    pub fn prepare(
        &self,
        req: &NewRequest<'_>,
        artifact: &[u8],
        now: u64,
    ) -> Result<(StagedRequest, String), Denial> {
        let mut raw = [0u8; 16];
        getrandom::fill(&mut raw).map_err(|e| {
            Denial::new(
                ErrorCode::Unavailable,
                format!("no randomness for the request id: {e}"),
            )
        })?;
        let id = hex::encode(raw);
        let staged = StagedRequest {
            id: id.clone(),
            kind: "attestation".into(),
            purpose: req.purpose.into(),
            media_type: req.media_type.into(),
            artifact_sha256: sha256_hex(artifact),
            artifact_bytes: artifact.len() as u64,
            key_id: req.key_id.into(),
            source: req.source.chars().take(80).collect(),
            policy_revision: req.policy_revision.into(),
            created_at: now,
            expires_at: now + req.ttl_seconds,
            preview: sanitize_preview(artifact),
        };
        let file = serde_json::to_vec_pretty(&staged).expect("serializes");
        write_new(&self.path("payloads", &id, "bin"), artifact)
            .map_err(|e| io_denial("stage artifact", e))?;
        write_new(&self.path("pending", &id, "json"), &file)
            .map_err(|e| io_denial("stage request", e))?;
        Ok((staged, sha256_hex(&file)))
    }

    /// Reads a pending request for review: the request and the digest of its file.
    pub fn load_pending(&self, id: &str) -> Result<(StagedRequest, String), Denial> {
        if !valid_id(id) {
            return deny(ErrorCode::InvalidInput, "request id must be 32 hex digits");
        }
        let bytes = read_bounded(&self.path("pending", id, "json"), MAX_REQUEST_FILE).map_err(
            |e| match e.kind() {
                ErrorKind::NotFound => {
                    Denial::new(ErrorCode::AuthRequired, self.why_not_pending(id))
                }
                _ => io_denial("read request", e),
            },
        )?;
        let staged: StagedRequest = serde_json::from_slice(&bytes)
            .map_err(|e| Denial::new(ErrorCode::AuthMismatch, format!("request file: {e}")))?;
        if staged.id != id {
            return deny(ErrorCode::AuthMismatch, "request file names another id");
        }
        Ok((staged, sha256_hex(&bytes)))
    }

    fn why_not_pending(&self, id: &str) -> String {
        match self.state(id) {
            State::Consumed { .. } => "the request was already approved and used".into(),
            State::Rejected => "the request was rejected".into(),
            _ => "no such pending request".into(),
        }
    }

    pub fn state(&self, id: &str) -> State {
        if !valid_id(id) {
            return State::Unknown;
        }
        if self.path("pending", id, "json").exists() {
            State::Pending
        } else if self.path("consumed", id, "json").exists() {
            State::Consumed {
                result: self.path("results", id, "json").exists(),
            }
        } else if self.path("rejected", id, "json").exists() {
            State::Rejected
        } else {
            State::Unknown
        }
    }

    pub fn list_pending(&self) -> Vec<String> {
        let mut ids: Vec<String> = fs::read_dir(self.root.join("pending"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                e.file_name()
                    .to_str()?
                    .strip_suffix(".json")
                    .map(String::from)
            })
            .filter(|id| valid_id(id))
            .collect();
        ids.sort();
        ids
    }

    pub fn reject(&self, id: &str) -> Result<(), Denial> {
        if !valid_id(id) {
            return deny(ErrorCode::InvalidInput, "request id must be 32 hex digits");
        }
        fs::rename(
            self.path("pending", id, "json"),
            self.path("rejected", id, "json"),
        )
        .map_err(|_| Denial::new(ErrorCode::AuthRequired, self.why_not_pending(id)))
    }

    /// Uses the approval: at most once, and only for exactly what was reviewed.
    /// `reviewed_digest` is the digest shown to the person; `policy_revision` is the
    /// revision loaded by the approving process now.
    pub fn consume(
        &self,
        id: &str,
        reviewed_digest: &str,
        policy_revision: &str,
        now: u64,
    ) -> Result<(StagedRequest, Vec<u8>), Denial> {
        if !valid_id(id) {
            return deny(ErrorCode::InvalidInput, "request id must be 32 hex digits");
        }
        let consumed = self.path("consumed", id, "json");
        match fs::rename(self.path("pending", id, "json"), &consumed) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return match self.state(id) {
                    State::Consumed { .. } => deny(ErrorCode::AuthReplay, "approval already used"),
                    State::Rejected => deny(ErrorCode::AuthRequired, "the request was rejected"),
                    _ => deny(ErrorCode::AuthRequired, "no such pending request"),
                };
            }
            Err(e) => return Err(io_denial("consume", e)),
        }
        // From here the approval is spent, whatever happens next: a mismatch below leaves
        // it consumed, and nothing is signed.
        let bytes = read_bounded(&consumed, MAX_REQUEST_FILE).map_err(|e| io_denial("read", e))?;
        if sha256_hex(&bytes) != reviewed_digest {
            return deny(
                ErrorCode::AuthMismatch,
                "the request changed after it was reviewed",
            );
        }
        let staged: StagedRequest = serde_json::from_slice(&bytes)
            .map_err(|e| Denial::new(ErrorCode::AuthMismatch, format!("request file: {e}")))?;
        if staged.id != id {
            return deny(ErrorCode::AuthMismatch, "request file names another id");
        }
        if now > staged.expires_at {
            return deny(
                ErrorCode::AuthExpired,
                "the request expired before it was approved",
            );
        }
        if staged.policy_revision != policy_revision {
            return deny(
                ErrorCode::AuthMismatch,
                "the operator policy changed since the request was prepared",
            );
        }
        let artifact = read_bounded(&self.path("payloads", id, "bin"), staged.artifact_bytes)
            .map_err(|e| Denial::new(ErrorCode::AuthMismatch, format!("staged artifact: {e}")))?;
        if artifact.len() as u64 != staged.artifact_bytes
            || sha256_hex(&artifact) != staged.artifact_sha256
        {
            return deny(
                ErrorCode::AuthMismatch,
                "the staged artifact changed after review",
            );
        }
        Ok((staged, artifact))
    }

    /// Records the outcome of a consumed request (written once).
    pub fn record_result(&self, id: &str, result: &serde_json::Value) -> Result<(), Denial> {
        let bytes = serde_json::to_vec_pretty(result).expect("serializes");
        write_new(&self.path("results", id, "json"), &bytes).map_err(|e| io_denial("result", e))
    }

    pub fn result(&self, id: &str) -> Option<serde_json::Value> {
        if !valid_id(id) {
            return None;
        }
        let b = read_bounded(&self.path("results", id, "json"), 512 * 1024).ok()?;
        serde_json::from_slice(&b).ok()
    }
}
