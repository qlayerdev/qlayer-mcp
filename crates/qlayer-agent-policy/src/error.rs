//! Typed refusals. A refusal names its code, a short reason and, where one exists, an
//! in-domain alternative. It never carries a payload, a key or a secret.
use serde::Serialize;
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    /// Outside post-quantum cryptography: trading, transfers, general tasks.
    OutOfScope,
    /// Not one of the closed set of capabilities (including aliases and generic tools).
    UnknownCapability,
    /// The operation needs a trusted local approval that has not been given.
    AuthRequired,
    AuthExpired,
    /// The approval does not match the request, the bytes, the key or the policy revision.
    AuthMismatch,
    /// The approval was already used.
    AuthReplay,
    /// Known capability, switched off or not allowed for this caller by the policy.
    PolicyDenied,
    LimitExceeded,
    /// A required provider, network or record could not be reached.
    Unavailable,
    /// The input is malformed: bad JSON, unknown field, wrong type or encoding.
    InvalidInput,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OutOfScope => "OUT_OF_SCOPE",
            Self::UnknownCapability => "UNKNOWN_CAPABILITY",
            Self::AuthRequired => "AUTH_REQUIRED",
            Self::AuthExpired => "AUTH_EXPIRED",
            Self::AuthMismatch => "AUTH_MISMATCH",
            Self::AuthReplay => "AUTH_REPLAY",
            Self::PolicyDenied => "POLICY_DENIED",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
            Self::Unavailable => "UNAVAILABLE",
            Self::InvalidInput => "INVALID_INPUT",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Denial {
    pub code: ErrorCode,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alternative: Option<String>,
}

impl Denial {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            alternative: None,
        }
    }
    pub fn with_alternative(mut self, alternative: impl Into<String>) -> Self {
        self.alternative = Some(alternative.into());
        self
    }
}

impl fmt::Display for Denial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for Denial {}

pub fn deny<T>(code: ErrorCode, message: impl Into<String>) -> Result<T, Denial> {
    Err(Denial::new(code, message))
}
