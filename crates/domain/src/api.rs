//! HTTP `/v1` request and response bodies. Times are UTC RFC 3339 strings; sizes are bytes;
//! durations carry their unit in the field name.

use serde::{Deserialize, Serialize};

use crate::job::{JobState, Placement, ShardCounts, ShardState};
use crate::role::Roles;

// ---------------------------------------------------------------------------------------------
// Workspace / identity
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InfoResponse {
    pub workspace_id: String,
    pub workspace_name: String,
    pub workspace_epoch: String,
    pub api_major: u8,
    pub api_minor: u8,
    pub features: Vec<String>,
    pub server_time: String,
    pub server_version: String,
    pub principal: PrincipalView,
    pub limits: LimitsView,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LimitsView {
    pub max_inputs_per_job: u32,
    pub max_artifact_bytes: u64,
    pub max_job_input_bytes: u64,
    pub workspace_quota_bytes: u64,
    pub workspace_used_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    Device,
    App,
}

impl PrincipalKind {
    pub fn as_str(self) -> &'static str {
        match self {
            PrincipalKind::Device => "device",
            PrincipalKind::App => "app",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "device" => Some(PrincipalKind::Device),
            "app" => Some(PrincipalKind::App),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrincipalView {
    pub id: String,
    pub kind: PrincipalKind,
    pub name: String,
    pub roles: Roles,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    /// Expiry of the newest certificate issued to this principal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_not_after: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrincipalList {
    pub principals: Vec<PrincipalView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateInviteRequest {
    /// Maximum roles the owner may grant on approval.
    pub roles: Roles,
    #[serde(default)]
    pub ttl_s: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateInviteResponse {
    /// Opaque invite code to pass to the joining device over a trusted channel.
    pub invite: String,
    pub expires_at: String,
    pub roles: Roles,
    /// Addresses embedded in the invite.
    pub addresses: Vec<String>,
    /// SHA-256 of the workspace CA certificate (DER), lowercase hex.
    pub ca_fingerprint: String,
}

/// Decoded content of an invite code. The secret is never stored by the coordinator, only its
/// SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitePayload {
    pub v: u8,
    /// Workspace id.
    pub w: String,
    /// Coordinator addresses (`host:port`), tried in order.
    pub a: Vec<String>,
    /// CA certificate fingerprint.
    pub f: String,
    /// Invite secret (hex, 128 bits).
    pub s: String,
    /// Expiry as unix seconds (informational; the coordinator is authoritative).
    pub e: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollRequest {
    pub workspace_id: String,
    pub invite_secret: String,
    pub device_name: String,
    pub csr_pem: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrollmentState {
    Pending,
    Approved,
    Rejected,
    Expired,
}

impl EnrollmentState {
    pub fn as_str(self) -> &'static str {
        match self {
            EnrollmentState::Pending => "pending",
            EnrollmentState::Approved => "approved",
            EnrollmentState::Rejected => "rejected",
            EnrollmentState::Expired => "expired",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pending" => EnrollmentState::Pending,
            "approved" => EnrollmentState::Approved,
            "rejected" => EnrollmentState::Rejected,
            "expired" => EnrollmentState::Expired,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollmentView {
    pub enrollment_id: String,
    pub state: EnrollmentState,
    pub device_name: String,
    /// SHA-256 of the joining device's public key (SPKI DER); compare out of band.
    pub key_fingerprint: String,
    pub max_roles: Roles,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roles: Option<Roles>,
    /// Present once approved. A certificate is public data; it is useless without the private
    /// key that never left the joining device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollmentList {
    pub enrollments: Vec<EnrollmentView>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveRequest {
    /// Roles to grant; must be a subset of the invite's roles. Defaults to the invite's roles.
    #[serde(default)]
    pub roles: Option<Roles>,
}

/// Owner registers a third-party application identity. The application's key pair is
/// generated where the application runs; only the CSR is sent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateAppRequest {
    pub name: String,
    pub csr_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateAppResponse {
    pub principal: PrincipalView,
    pub cert_pem: String,
    pub ca_pem: String,
    pub workspace_id: String,
    /// DNS name the coordinator certificate carries for every address.
    pub server_name: String,
    pub addresses: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewCertRequest {
    pub csr_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenewCertResponse {
    pub cert_pem: String,
    pub not_after: String,
}

// ---------------------------------------------------------------------------------------------
// Nodes
// ---------------------------------------------------------------------------------------------

/// Resource report. Every measured field is optional: `None` means "not provided".
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Capabilities {
    pub os: String,
    pub arch: String,
    pub agent_version: String,
    #[serde(default)]
    pub cpu_logical: Option<u32>,
    #[serde(default)]
    pub memory_total_bytes: Option<u64>,
    #[serde(default)]
    pub memory_available_bytes: Option<u64>,
    #[serde(default)]
    pub scratch_available_bytes: Option<u64>,
    pub templates: Vec<String>,
    /// Isolation level of the executor: `process` (same OS user, separate process tree).
    pub isolation: String,
    /// Whether the executor can enforce a hard memory limit.
    #[serde(default)]
    pub hard_memory_limit: bool,
    pub sampled_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatRequest {
    pub boot_id: String,
    pub seq: u64,
    pub accepting: bool,
    pub slots: u32,
    pub active: u32,
    pub capabilities: Capabilities,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatResponse {
    pub server_time: String,
    /// False when the heartbeat was ignored as stale (older seq for the same boot).
    pub applied: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeView {
    pub id: String,
    pub name: String,
    pub roles: Roles,
    pub online: bool,
    pub accepting: bool,
    pub slots: u32,
    pub active_leases: u32,
    #[serde(default)]
    pub last_seen: Option<String>,
    #[serde(default)]
    pub capabilities: Option<Capabilities>,
    /// Why this node would not receive new work right now (empty when ready).
    pub not_ready: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeList {
    pub nodes: Vec<NodeView>,
    pub server_time: String,
}

// ---------------------------------------------------------------------------------------------
// Blobs
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobReceipt {
    pub digest: String,
    pub size: u64,
    /// True when this request stored new bytes; false when the content already existed.
    pub created: bool,
}

// ---------------------------------------------------------------------------------------------
// Jobs
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitJobRequest {
    pub template: String,
    pub inputs: Vec<String>,
    /// Optional display names (same length as `inputs`), feature `input_names`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_names: Option<Vec<String>>,
    pub placement: Placement,
    pub queue_ttl_s: u64,
    pub run_timeout_s: u64,
}

impl SubmitJobRequest {
    /// Structural validation shared by server and clients. Authorization and existence checks
    /// happen on the coordinator.
    pub fn validate(&self) -> Result<(), String> {
        if crate::template::lookup(&self.template).is_none() {
            return Err(format!("template `{}` is not registered", self.template));
        }
        if self.inputs.is_empty() || self.inputs.len() > crate::limits::MAX_INPUTS_PER_JOB {
            return Err(format!(
                "inputs must contain 1..={} digests",
                crate::limits::MAX_INPUTS_PER_JOB
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for d in &self.inputs {
            if !crate::is_valid_digest(d) {
                return Err("inputs must be lowercase hex SHA-256 digests".into());
            }
            if !seen.insert(d) {
                return Err("inputs must be unique".into());
            }
        }
        if let Some(names) = &self.input_names {
            if names.len() != self.inputs.len() {
                return Err("input_names must have the same length as inputs".into());
            }
            if names.iter().any(|n| {
                n.chars().count() > crate::limits::MAX_INPUT_NAME_CHARS
                    || n.chars().any(char::is_control)
            }) {
                return Err("input_names entries must be <=255 chars without control chars".into());
            }
        }
        self.placement.validate()?;
        if self.queue_ttl_s == 0 || self.queue_ttl_s > crate::limits::MAX_QUEUE_TTL_S {
            return Err("queue_ttl_s must be in 1..=86400".into());
        }
        if self.run_timeout_s == 0 || self.run_timeout_s > crate::limits::MAX_RUN_TIMEOUT_S {
            return Err("run_timeout_s must be in 1..=3600".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitJobResponse {
    pub job_id: String,
    pub state: JobState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobSummary {
    pub job_id: String,
    pub owner: String,
    pub template: String,
    pub placement: Placement,
    pub state: JobState,
    pub revision: i64,
    pub created_at: String,
    #[serde(default)]
    pub finished_at: Option<String>,
    pub counts: ShardCounts,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShardError {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShardView {
    pub ordinal: u32,
    pub input_digest: String,
    #[serde(default)]
    pub input_name: Option<String>,
    pub input_bytes: u64,
    pub state: ShardState,
    pub attempts: u32,
    pub generation: u32,
    /// Node of the current or last attempt.
    #[serde(default)]
    pub node: Option<String>,
    #[serde(default)]
    pub result_digest: Option<String>,
    #[serde(default)]
    pub result_bytes: Option<u64>,
    #[serde(default)]
    pub error: Option<ShardError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobDetail {
    #[serde(flatten)]
    pub summary: JobSummary,
    pub queue_deadline: String,
    pub run_timeout_s: u64,
    pub cancel_requested: bool,
    pub shards: Vec<ShardView>,
    /// Why queued shards are not being picked up (safe to disclose to the job's viewers).
    pub waiting_reasons: Vec<String>,
    /// Event watermark read in the same transaction as this snapshot.
    pub event_cursor: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobList {
    pub jobs: Vec<JobSummary>,
    #[serde(default)]
    pub next_cursor: Option<String>,
    pub event_cursor: i64,
    pub workspace_epoch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CancelResponse {
    pub job_id: String,
    pub state: JobState,
}

// ---------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventView {
    pub id: i64,
    pub kind: String,
    #[serde(default)]
    pub job_id: Option<String>,
    #[serde(default)]
    pub revision: Option<i64>,
    #[serde(default)]
    pub state: Option<String>,
    pub at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventPage {
    pub events: Vec<EventView>,
    pub next_cursor: i64,
    pub workspace_epoch: String,
}

// ---------------------------------------------------------------------------------------------
// Leases (worker side)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRequest {
    /// Unique per claim; replaying the same id returns the same live lease.
    pub request_id: String,
    pub templates: Vec<String>,
    #[serde(default)]
    pub wait_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Lease {
    pub workspace_epoch: String,
    pub job_id: String,
    pub shard_id: String,
    pub ordinal: u32,
    pub generation: u32,
    pub attempt_id: String,
    pub lease_id: String,
    pub ttl_ms: i64,
    pub run_timeout_s: u64,
    pub template: String,
    pub input_digest: String,
    pub input_bytes: u64,
}

/// Fields every lease mutation must echo back.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseProof {
    pub workspace_epoch: String,
    pub shard_id: String,
    pub generation: u32,
    pub lease_id: String,
}

impl Lease {
    pub fn proof(&self) -> LeaseProof {
        LeaseProof {
            workspace_epoch: self.workspace_epoch.clone(),
            shard_id: self.shard_id.clone(),
            generation: self.generation,
            lease_id: self.lease_id.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewRequest {
    pub proof: LeaseProof,
    /// True once the runner process has started.
    pub running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenewResponse {
    pub ttl_ms: i64,
    /// The job was cancelled: stop the runner and report `cancelled`.
    pub cancel: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompleteRequest {
    pub proof: LeaseProof,
    pub result_digest: String,
    pub result_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompleteResponse {
    pub shard_state: ShardState,
    pub job_state: JobState,
    /// True when this was a retry of an already committed completion.
    pub duplicate: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailRequest {
    pub proof: LeaseProof,
    pub code: String,
    pub message: String,
    pub retryable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailResponse {
    pub shard_state: ShardState,
}
