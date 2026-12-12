//! Stable error codes. HTTP status, retryability and the machine code are defined together so
//! server, CLI and UI never disagree. Messages are human text and may change; codes may not.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidRequest,
    InvalidTemplate,
    Unauthenticated,
    Forbidden,
    NotFound,
    Conflict,
    IdempotencyConflict,
    LeaseStale,
    InviteInvalid,
    EnrollmentPending,
    CursorExpired,
    PayloadTooLarge,
    QuotaExceeded,
    DigestMismatch,
    RateLimited,
    Unavailable,
    IncompatibleVersion,
    Internal,
}

impl ErrorCode {
    pub fn http_status(self) -> u16 {
        use ErrorCode::*;
        match self {
            InvalidRequest | DigestMismatch => 400,
            InvalidTemplate => 422,
            Unauthenticated => 401,
            Forbidden | InviteInvalid => 403,
            NotFound => 404,
            Conflict | IdempotencyConflict | LeaseStale | EnrollmentPending => 409,
            CursorExpired => 410,
            PayloadTooLarge | QuotaExceeded => 413,
            RateLimited => 429,
            Unavailable => 503,
            IncompatibleVersion => 400,
            Internal => 500,
        }
    }

    pub fn retryable(self) -> bool {
        matches!(
            self,
            ErrorCode::RateLimited | ErrorCode::Unavailable | ErrorCode::Internal
        )
    }

    pub fn as_str(self) -> &'static str {
        use ErrorCode::*;
        match self {
            InvalidRequest => "invalid_request",
            InvalidTemplate => "invalid_template",
            Unauthenticated => "unauthenticated",
            Forbidden => "forbidden",
            NotFound => "not_found",
            Conflict => "conflict",
            IdempotencyConflict => "idempotency_conflict",
            LeaseStale => "lease_stale",
            InviteInvalid => "invite_invalid",
            EnrollmentPending => "enrollment_pending",
            CursorExpired => "cursor_expired",
            PayloadTooLarge => "payload_too_large",
            QuotaExceeded => "quota_exceeded",
            DigestMismatch => "digest_mismatch",
            RateLimited => "rate_limited",
            Unavailable => "unavailable",
            IncompatibleVersion => "incompatible_version",
            Internal => "internal",
        }
    }
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `{"error": {...}}` envelope returned for every non-2xx response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorBody {
    pub error: ErrorDetail,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorDetail {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}
