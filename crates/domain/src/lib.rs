//! Pure domain model shared by the daemon, the client library and the desktop host.
//!
//! Nothing in this crate performs I/O. Wire DTOs derive serde so the same types are used on
//! both sides of the HTTP boundary; validation of untrusted input lives here so every entry
//! point (HTTP, CLI, desktop) applies identical rules.

pub mod api;
pub mod error;
pub mod job;
pub mod limits;
pub mod role;
pub mod template;

pub use error::{ErrorBody, ErrorCode, ErrorDetail};
pub use job::{JobState, Placement, ShardState};
pub use role::{Role, Roles};

/// Major version of the HTTP API (`/v1`). A client must refuse to write when the server
/// reports a different major version.
pub const API_MAJOR: u8 = 1;
/// Minor version; bumped for backwards compatible additions.
pub const API_MINOR: u8 = 1;

/// Optional protocol features advertised by `GET /v1/info`.
pub const FEATURES: &[&str] = &["input_names", "events.long_poll", "leases.v1"];

/// Validates an identifier used in paths and placement lists: `^[A-Za-z0-9_-]{1,64}$`.
pub fn is_valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Validates a lowercase hex SHA-256 digest.
pub fn is_valid_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validates a human-facing device name: 1..=64 chars, no control characters.
pub fn is_valid_display_name(s: &str) -> bool {
    let trimmed = s.trim();
    !trimmed.is_empty()
        && trimmed == s
        && s.chars().count() <= 64
        && !s.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_digests() {
        assert!(is_valid_id("d-abc_DEF-09"));
        assert!(!is_valid_id(""));
        assert!(!is_valid_id("a/b"));
        assert!(!is_valid_id(&"a".repeat(65)));
        assert!(is_valid_digest(&"a".repeat(64)));
        assert!(!is_valid_digest(&"A".repeat(64)));
        assert!(!is_valid_digest(&"a".repeat(63)));
        assert!(is_valid_display_name("家庭台式机"));
        assert!(!is_valid_display_name(" padded"));
        assert!(!is_valid_display_name("line\nbreak"));
    }
}
