//! Default limits. Values are engineering defaults pending measurement,
//! not guarantees. Byte, millisecond and count units are spelled out in names.

/// Maximum unique inputs per job.
pub const MAX_INPUTS_PER_JOB: usize = 256;
/// Maximum nodes in a `pool` placement.
pub const MAX_POOL_NODES: usize = 20;
/// Maximum single artifact size in bytes (256 MiB).
pub const MAX_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum total input bytes per job (1 GiB).
pub const MAX_JOB_INPUT_BYTES: u64 = 1024 * 1024 * 1024;
/// Default coordinator workspace storage quota in bytes (10 GiB).
pub const DEFAULT_WORKSPACE_QUOTA_BYTES: u64 = 10 * 1024 * 1024 * 1024;
/// Free disk space the coordinator always keeps (1 GiB).
pub const DEFAULT_DISK_RESERVE_BYTES: u64 = 1024 * 1024 * 1024;

/// Total attempts per shard, including the first.
pub const MAX_ATTEMPTS: u32 = 3;
/// Lease time-to-live granted on claim and on each renewal.
pub const LEASE_TTL_MS: i64 = 45_000;
/// Worker renewal interval.
pub const LEASE_RENEW_INTERVAL_MS: i64 = 15_000;
/// Transfer budget added to run_timeout to bound one attempt's whole lifetime.
pub const TRANSFER_BUDGET_MS: i64 = 5 * 60 * 1000;
/// Heartbeat interval and the silence after which a node is considered lost.
pub const HEARTBEAT_INTERVAL_MS: i64 = 15_000;
pub const NODE_LOST_AFTER_MS: i64 = 45_000;
/// Long-poll wait for claims and events.
pub const LONG_POLL_MS: i64 = 20_000;

/// Invite validity bounds.
pub const INVITE_DEFAULT_TTL_S: i64 = 600;
pub const INVITE_MAX_TTL_S: i64 = 24 * 3600;
/// Device certificate validity and renewal window.
pub const DEVICE_CERT_VALIDITY_DAYS: i64 = 30;
pub const DEVICE_CERT_RENEW_BEFORE_DAYS: i64 = 7;
/// How long an approved-but-uncollected or pending enrollment stays retrievable.
pub const ENROLLMENT_TTL_S: i64 = 24 * 3600;

/// Queue TTL / run timeout bounds accepted in a job submission (seconds).
pub const MAX_QUEUE_TTL_S: u64 = 86_400;
pub const MAX_RUN_TIMEOUT_S: u64 = 3_600;

/// Event retention; cursors older than the oldest retained event return 410.
pub const EVENT_RETENTION_MS: i64 = 7 * 24 * 3600 * 1000;
/// Max length of an optional display name attached to an input.
pub const MAX_INPUT_NAME_CHARS: usize = 255;
