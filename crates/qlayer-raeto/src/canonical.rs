//! Raeto's canonical JSON and the `feedbackURI` that carries a statement file.
//!
//! From the profile (§2): object keys sorted, no whitespace, numbers only as non-negative
//! safe integers, strings escaped as JSON. A `feedbackURI` is the file as
//! `data:application/json;utf8,` + printable ASCII without `#` or `%`, or as
//! `data:application/json;base64,` + canonical base64. Readers decode strictly: the exact
//! prefix, canonical base64, and text that re-encodes to the same canonical JSON. A file is
//! at most 8,192 bytes, and its `feedbackHash` is keccak256 of the decoded bytes.
use alloy::primitives::{B256, keccak256};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

pub const DATA_URI_BASE64: &str = "data:application/json;base64,";
pub const DATA_URI_UTF8: &str = "data:application/json;utf8,";
/// The profile's limit on one file.
pub const MAX_FILE_BYTES: usize = 8192;
/// Largest integer JavaScript represents exactly; the profile allows no larger number.
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
/// Nesting limit while parsing a file (Raeto's files are four levels deep).
pub const MAX_DEPTH: usize = 16;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DecodeError {
    #[error("not a data:application/json URI with the utf8 or base64 form")]
    Prefix,
    #[error("the utf8 form holds a character other than printable ASCII, or a # or %")]
    Utf8Form,
    #[error("the base64 is not canonical")]
    Base64,
    #[error("the file is {0} bytes; the profile allows at most 8192")]
    TooLarge(usize),
    #[error("the file is not UTF-8")]
    NotUtf8,
    #[error("the file is not JSON: {0}")]
    NotJson(String),
    #[error("the file is not in canonical form")]
    NotCanonical,
    #[error("{0}")]
    Canonical(#[from] CanonicalError),
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CanonicalError {
    #[error("a number that is not a non-negative safe integer")]
    Number,
}

/// A statement file, decoded and checked to be canonical.
#[derive(Clone, Debug)]
pub struct Decoded {
    pub bytes: Vec<u8>,
    pub file: Value,
    /// keccak256 of `bytes`.
    pub hash: B256,
}

/// Canonical JSON text of a value, as Raeto writes it.
pub fn canonical(v: &Value) -> Result<String, CanonicalError> {
    let mut out = String::new();
    write(v, &mut out)?;
    Ok(out)
}

fn write(v: &Value, out: &mut String) -> Result<(), CanonicalError> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => match n.as_u64() {
            Some(x) if x <= MAX_SAFE_INTEGER => out.push_str(&x.to_string()),
            _ => return Err(CanonicalError::Number),
        },
        Value::String(s) => out.push_str(&serde_json::to_string(s).expect("a string serializes")),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            // JavaScript sorts keys by UTF-16 code units; for ASCII keys that is byte order.
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).expect("a string serializes"));
                out.push(':');
                write(&map[k], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Decodes a `feedbackURI` strictly. Anything this refuses is not a statement.
pub fn decode_feedback_uri(uri: &str) -> Result<Decoded, DecodeError> {
    let bytes = if let Some(text) = uri.strip_prefix(DATA_URI_UTF8) {
        if !text.bytes().all(|b| (0x20..=0x7e).contains(&b)) || text.contains(['#', '%']) {
            return Err(DecodeError::Utf8Form);
        }
        text.as_bytes().to_vec()
    } else if let Some(b64) = uri.strip_prefix(DATA_URI_BASE64) {
        // Bound the work before decoding: 8192 bytes are at most 10924 base64 characters.
        if b64.len() > MAX_FILE_BYTES.div_ceil(3) * 4 {
            return Err(DecodeError::TooLarge(b64.len() / 4 * 3));
        }
        let bytes = STANDARD.decode(b64).map_err(|_| DecodeError::Base64)?;
        if STANDARD.encode(&bytes) != b64 {
            return Err(DecodeError::Base64);
        }
        bytes
    } else {
        return Err(DecodeError::Prefix);
    };
    if bytes.len() > MAX_FILE_BYTES {
        return Err(DecodeError::TooLarge(bytes.len()));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| DecodeError::NotUtf8)?;
    // Duplicate keys are refused while parsing, so two readers can never see two files.
    let file = qlayer_agent_policy::json::parse(&bytes, MAX_FILE_BYTES, MAX_DEPTH)
        .map_err(|e| DecodeError::NotJson(e.to_string()))?;
    if canonical(&file)? != text {
        return Err(DecodeError::NotCanonical);
    }
    let hash = keccak256(&bytes);
    Ok(Decoded { bytes, file, hash })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_form() {
        let v = json!({"b": 1, "a": [true, null, "x\"y"], "c": {"z": "4.18", "y": 0}});
        assert_eq!(
            canonical(&v).unwrap(),
            r#"{"a":[true,null,"x\"y"],"b":1,"c":{"y":0,"z":"4.18"}}"#
        );
        assert_eq!(canonical(&json!(-1)), Err(CanonicalError::Number));
        assert_eq!(canonical(&json!(1.5)), Err(CanonicalError::Number));
        assert_eq!(
            canonical(&json!(MAX_SAFE_INTEGER + 1)),
            Err(CanonicalError::Number)
        );
        // Control characters are escaped the way JSON.stringify escapes them.
        assert_eq!(canonical(&json!("\u{1}\n")).unwrap(), r#""\u0001\n""#);
    }

    fn b64(s: &str) -> String {
        format!("{DATA_URI_BASE64}{}", STANDARD.encode(s))
    }

    #[test]
    fn strict_decoding() {
        let text = r#"{"a":"1","b":2}"#;
        let d = decode_feedback_uri(&b64(text)).unwrap();
        assert_eq!(d.bytes, text.as_bytes());
        assert_eq!(d.hash, keccak256(text));
        assert!(decode_feedback_uri(&format!("{DATA_URI_UTF8}{text}")).is_ok());

        // Not canonical: whitespace, key order, a float, an escaped letter.
        for t in [
            r#"{"a":"1", "b":2}"#,
            r#"{"b":2,"a":"1"}"#,
            r#"{"a":"1","b":2.0}"#,
            r#"{"a":"\u0031","b":2}"#,
        ] {
            assert!(decode_feedback_uri(&b64(t)).is_err(), "{t}");
        }
        // Duplicate keys.
        assert!(matches!(
            decode_feedback_uri(&b64(r#"{"a":"1","a":"2"}"#)),
            Err(DecodeError::NotJson(_))
        ));
        // Wrong prefixes, non-canonical base64, bytes that are not UTF-8.
        assert_eq!(
            decode_feedback_uri(&format!("data:text/plain;base64,{}", STANDARD.encode(text))).err(),
            Some(DecodeError::Prefix)
        );
        let unpadded = STANDARD
            .encode(r#"{"a":"12"}"#)
            .trim_end_matches('=')
            .to_string();
        assert_eq!(
            decode_feedback_uri(&format!("{DATA_URI_BASE64}{unpadded}")).err(),
            Some(DecodeError::Base64)
        );
        assert_eq!(
            decode_feedback_uri(&format!(
                "{DATA_URI_BASE64}{}",
                STANDARD.encode([0xff, 0xfe])
            ))
            .err(),
            Some(DecodeError::NotUtf8)
        );
        // The utf8 form refuses # and % and non-ASCII.
        assert_eq!(
            decode_feedback_uri(&format!("{DATA_URI_UTF8}{{\"a\":\"#\"}}")).err(),
            Some(DecodeError::Utf8Form)
        );
        assert_eq!(
            decode_feedback_uri(&format!("{DATA_URI_UTF8}{{\"a\":\"é\"}}")).err(),
            Some(DecodeError::Utf8Form)
        );
        // Over 8192 bytes.
        let big = format!(r#"{{"a":"{}"}}"#, "x".repeat(MAX_FILE_BYTES));
        assert!(matches!(
            decode_feedback_uri(&b64(&big)),
            Err(DecodeError::TooLarge(_))
        ));
    }
}
