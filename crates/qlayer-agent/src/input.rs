//! Typed, bounded tool arguments. Unknown fields are refused, so an agent cannot slip in
//! an `approved: true`, a path or a URL that some handler might later read.
use crate::imports::ImportRoot;
use base64::Engine;
use qlayer_agent_policy::error::{Denial, ErrorCode, deny};
use serde_json::{Map, Value};

pub struct Args<'a> {
    map: &'a Map<String, Value>,
}

fn invalid<T>(m: impl Into<String>) -> Result<T, Denial> {
    deny(ErrorCode::InvalidInput, m)
}

impl<'a> Args<'a> {
    /// `allowed` lists every accepted field; anything else is an error.
    pub fn new(v: &'a Value, allowed: &[&str]) -> Result<Self, Denial> {
        let empty: &'static Map<String, Value> = {
            static EMPTY: std::sync::OnceLock<Map<String, Value>> = std::sync::OnceLock::new();
            EMPTY.get_or_init(Map::new)
        };
        let map = match v {
            Value::Object(m) => m,
            Value::Null => empty,
            _ => return invalid("arguments must be an object"),
        };
        if let Some(k) = map.keys().find(|k| !allowed.contains(&k.as_str())) {
            let shown: String = k.chars().take(40).collect();
            return invalid(format!("unknown argument {shown:?}"));
        }
        Ok(Self { map })
    }

    pub fn opt(&self, k: &str) -> Option<&'a Value> {
        self.map.get(k).filter(|v| !v.is_null())
    }

    pub fn req(&self, k: &str) -> Result<&'a Value, Denial> {
        self.opt(k)
            .ok_or_else(|| Denial::new(ErrorCode::InvalidInput, format!("missing argument {k:?}")))
    }

    pub fn str(&self, k: &str, max: usize) -> Result<&'a str, Denial> {
        match self.req(k)? {
            Value::String(s) if s.len() <= max => Ok(s),
            Value::String(_) => deny(
                ErrorCode::LimitExceeded,
                format!("{k} is longer than {max}"),
            ),
            _ => invalid(format!("{k} must be a string")),
        }
    }

    pub fn opt_bool(&self, k: &str) -> Result<bool, Denial> {
        match self.opt(k) {
            None => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => invalid(format!("{k} must be a boolean")),
        }
    }

    pub fn u64(&self, k: &str) -> Result<u64, Denial> {
        self.req(k)?.as_u64().ok_or_else(|| {
            Denial::new(
                ErrorCode::InvalidInput,
                format!("{k} must be an unsigned integer"),
            )
        })
    }

    /// A 32-byte word as lowercase 0x hex.
    pub fn word(&self, k: &str) -> Result<String, Denial> {
        let s = self.str(k, 66)?.to_ascii_lowercase();
        if s.len() == 66 && s.starts_with("0x") && s[2..].bytes().all(|b| b.is_ascii_hexdigit()) {
            Ok(s)
        } else {
            invalid(format!("{k} must be 0x + 64 hex digits"))
        }
    }

    /// A 20-byte address as lowercase 0x hex.
    pub fn address(&self, k: &str) -> Result<String, Denial> {
        let s = self.str(k, 42)?.to_ascii_lowercase();
        if s.len() == 42 && s.starts_with("0x") && s[2..].bytes().all(|b| b.is_ascii_hexdigit()) {
            Ok(s)
        } else {
            invalid(format!("{k} must be a 0x address"))
        }
    }

    /// An artifact: `{"importId": "..."}` or `{"base64": "..."}`.
    pub fn artifact(
        &self,
        k: &str,
        imports: Option<&ImportRoot>,
        max: usize,
    ) -> Result<(Vec<u8>, String), Denial> {
        artifact(self.req(k)?, k, imports, max)
    }

    pub fn opt_artifact(
        &self,
        k: &str,
        imports: Option<&ImportRoot>,
        max: usize,
    ) -> Result<Option<(Vec<u8>, String)>, Denial> {
        self.opt(k)
            .map(|v| artifact(v, k, imports, max))
            .transpose()
    }
}

/// Returns the bytes and a short description of their source.
pub fn artifact(
    v: &Value,
    k: &str,
    imports: Option<&ImportRoot>,
    max: usize,
) -> Result<(Vec<u8>, String), Denial> {
    let a = Args::new(v, &["importId", "base64", "text"])?;
    match (a.opt("importId"), a.opt("base64"), a.opt("text")) {
        (Some(Value::String(id)), None, None) => {
            let Some(root) = imports else {
                return deny(ErrorCode::PolicyDenied, "no import directory is configured");
            };
            Ok((root.read(id, max)?, format!("import:{id}")))
        }
        (None, Some(Value::String(b)), None) => {
            if b.len() > max.div_ceil(3) * 4 + 4 {
                return deny(ErrorCode::LimitExceeded, format!("{k} exceeds {max} bytes"));
            }
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b)
                .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b))
                .map_err(|_| {
                    Denial::new(ErrorCode::InvalidInput, format!("{k}.base64 is not base64"))
                })?;
            if bytes.len() > max {
                return deny(ErrorCode::LimitExceeded, format!("{k} exceeds {max} bytes"));
            }
            Ok((bytes, "inline".into()))
        }
        // For hosts that cannot hand over files: the text as the host passed it, UTF-8. The
        // source says so, because a model may have retyped it.
        (None, None, Some(Value::String(t))) => {
            if t.len() > max {
                return deny(ErrorCode::LimitExceeded, format!("{k} exceeds {max} bytes"));
            }
            Ok((t.clone().into_bytes(), "inline-text".into()))
        }
        _ => invalid(format!(
            "{k} must be one of {{\"importId\": string}}, {{\"base64\": string}} or {{\"text\": string}}"
        )),
    }
}
