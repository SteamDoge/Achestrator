//! The one error shape every host command returns to the webview: a stable machine code the UI
//! translates, plus the original message for diagnostics.

use ache_client::ApiError;
use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HostError {
    /// Coordinator `ErrorCode` (`forbidden`, `not_found`, ...) or a host code:
    /// `unreachable`, `protocol`, `local`, `not_enrolled`, `ache_d_missing`, `ache_d`,
    /// `incompatible_version`, `invalid_request`, `cancelled`.
    pub code: String,
    pub message: String,
}

impl HostError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
        }
    }

    pub fn local(message: impl std::fmt::Display) -> Self {
        Self::new("local", message.to_string())
    }
}

impl std::fmt::Display for HostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} [{}]", self.message, self.code)
    }
}

impl std::error::Error for HostError {}

impl From<ApiError> for HostError {
    fn from(e: ApiError) -> Self {
        let code = match &e {
            ApiError::Api { code, .. } => code.as_str().to_string(),
            ApiError::Unreachable(_) => "unreachable".into(),
            ApiError::Protocol(_) => "protocol".into(),
            ApiError::Local(_) => "local".into(),
        };
        let message = match e {
            ApiError::Api { message, .. } => message,
            other => other.to_string(),
        };
        Self { code, message }
    }
}

impl From<anyhow::Error> for HostError {
    fn from(e: anyhow::Error) -> Self {
        Self::local(format!("{e:#}"))
    }
}

impl From<std::io::Error> for HostError {
    fn from(e: std::io::Error) -> Self {
        Self::local(e)
    }
}

pub type HostResult<T> = Result<T, HostError>;
