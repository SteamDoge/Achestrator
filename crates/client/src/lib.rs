//! Client side of the Achestrator private API.
//!
//! Used by the `ache-d` CLI and worker and by the desktop host. It owns:
//! - the on-disk device identity (`<home>/device`),
//! - key/CSR generation and certificate fingerprints,
//! - rustls client configuration that pins the workspace CA and verifies the coordinator
//!   against the fixed workspace service name (see ADR 0004),
//! - a typed HTTP client for `/v1`.

pub mod api;
pub mod identity;
pub mod invite;
pub mod paths;
pub mod pki;
pub mod tls;

pub use api::{ApiClient, ApiError};
pub use identity::DeviceIdentity;

/// Version of this build, reported in heartbeats and `/v1/info`.
pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Hex-encode cryptographically secure random bytes.
pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).expect("OS random source unavailable");
    hex::encode(buf)
}

/// Random identifier with a type prefix, e.g. `j-3f9c…` (96 bits).
pub fn random_id(prefix: &str) -> String {
    format!("{prefix}-{}", random_hex(12))
}

/// Lowercase hex SHA-256 of bytes.
pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(data))
}

/// The DNS name every coordinator certificate carries and every client verifies, independent
/// of the address used to reach it (LAN IP, VPN IP, public name).
pub fn coordinator_server_name(workspace_id: &str) -> String {
    format!("coordinator.{workspace_id}.invalid")
}
