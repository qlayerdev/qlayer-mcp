//! Append-only audit records: who asked for what, the decision, its code, the policy
//! revision and a digest of the request. Never payloads, keys, passphrases or tool output.
use serde::Serialize;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Record<'a> {
    pub at: u64,
    pub action_id: &'a str,
    pub caller: &'a str,
    /// The requested name, cut to 64 characters; it is data from the caller.
    pub requested: String,
    pub decision: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<&'a str>,
    pub policy_revision: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<&'a str>,
}

pub struct AuditLog {
    path: Option<PathBuf>,
    lock: Mutex<()>,
}

pub fn truncate(name: &str) -> String {
    name.chars().filter(|c| !c.is_control()).take(64).collect()
}

impl AuditLog {
    pub fn new(path: Option<PathBuf>) -> Self {
        Self {
            path,
            lock: Mutex::new(()),
        }
    }

    /// Writes one line. A log that cannot be written is reported on stderr; it does not
    /// turn a denial into an allowance or the reverse.
    pub fn write(&self, record: &Record<'_>) {
        let Some(path) = &self.path else { return };
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut line = serde_json::to_vec(record).expect("serializes");
        line.push(b'\n');
        let mut o = OpenOptions::new();
        o.append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        if let Err(e) = o.open(path).and_then(|mut f| f.write_all(&line)) {
            eprintln!("qlayer-agent: audit log {}: {e}", path.display());
        }
    }
}
