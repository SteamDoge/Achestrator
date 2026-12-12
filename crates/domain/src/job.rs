//! Job and shard state machine. The coordinator persists shard states; the job state is always
//! derived from shard counts plus the cancel flag, so it can never drift from its shards.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShardState {
    Queued,
    Leased,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

impl ShardState {
    pub fn as_str(self) -> &'static str {
        match self {
            ShardState::Queued => "queued",
            ShardState::Leased => "leased",
            ShardState::Running => "running",
            ShardState::Succeeded => "succeeded",
            ShardState::Failed => "failed",
            ShardState::Cancelled => "cancelled",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "queued" => ShardState::Queued,
            "leased" => ShardState::Leased,
            "running" => ShardState::Running,
            "succeeded" => ShardState::Succeeded,
            "failed" => ShardState::Failed,
            "cancelled" => ShardState::Cancelled,
            _ => return None,
        })
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            ShardState::Succeeded | ShardState::Failed | ShardState::Cancelled
        )
    }

    pub fn is_active(self) -> bool {
        matches!(self, ShardState::Leased | ShardState::Running)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Queued,
    Running,
    Cancelling,
    Succeeded,
    Failed,
    Cancelled,
}

impl JobState {
    pub fn as_str(self) -> &'static str {
        match self {
            JobState::Queued => "queued",
            JobState::Running => "running",
            JobState::Cancelling => "cancelling",
            JobState::Succeeded => "succeeded",
            JobState::Failed => "failed",
            JobState::Cancelled => "cancelled",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "queued" => JobState::Queued,
            "running" => JobState::Running,
            "cancelling" => JobState::Cancelling,
            "succeeded" => JobState::Succeeded,
            "failed" => JobState::Failed,
            "cancelled" => JobState::Cancelled,
            _ => return None,
        })
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            JobState::Succeeded | JobState::Failed | JobState::Cancelled
        )
    }
}

/// Per-state shard counts used to derive the job state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardCounts {
    pub queued: u32,
    pub active: u32,
    pub succeeded: u32,
    pub failed: u32,
    pub cancelled: u32,
}

impl ShardCounts {
    pub fn add(&mut self, state: ShardState) {
        match state {
            ShardState::Queued => self.queued += 1,
            ShardState::Leased | ShardState::Running => self.active += 1,
            ShardState::Succeeded => self.succeeded += 1,
            ShardState::Failed => self.failed += 1,
            ShardState::Cancelled => self.cancelled += 1,
        }
    }

    pub fn total(&self) -> u32 {
        self.queued + self.active + self.succeeded + self.failed + self.cancelled
    }
}

/// Derives the job state. Rules:
/// - cancel requested: `cancelling` while any shard is still active, then `cancelled`;
///   already-succeeded shards keep their results.
/// - all shards succeeded: `succeeded`.
/// - every shard terminal and at least one failed: `failed`.
/// - any shard active or already finished: `running`; otherwise `queued`.
pub fn derive_job_state(counts: ShardCounts, cancel_requested: bool) -> JobState {
    let total = counts.total();
    if total > 0 && counts.succeeded == total {
        return JobState::Succeeded;
    }
    if cancel_requested {
        return if counts.active > 0 {
            JobState::Cancelling
        } else {
            JobState::Cancelled
        };
    }
    if counts.queued == 0 && counts.active == 0 {
        if counts.failed > 0 {
            return JobState::Failed;
        }
        if counts.cancelled > 0 {
            return JobState::Cancelled;
        }
    }
    if counts.active > 0 || counts.succeeded > 0 || counts.failed > 0 {
        JobState::Running
    } else {
        JobState::Queued
    }
}

/// Where a job's shards may run.
///
/// Deserialization goes through [`RawPlacement`] because serde's `deny_unknown_fields` does not
/// reject extra keys on unit variants of internally tagged enums (`{"mode":"auto","node":"x"}`
/// would otherwise be accepted although the JSON Schema forbids it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", try_from = "RawPlacement")]
pub enum Placement {
    /// Any eligible compute node in the workspace.
    Auto,
    /// Exactly this node; never drifts to another node.
    Pinned { node: String },
    /// Any node from this set.
    Pool { nodes: Vec<String> },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPlacement {
    mode: String,
    node: Option<String>,
    nodes: Option<Vec<String>>,
}

impl TryFrom<RawPlacement> for Placement {
    type Error = String;

    fn try_from(r: RawPlacement) -> Result<Self, String> {
        match (r.mode.as_str(), r.node, r.nodes) {
            ("auto", None, None) => Ok(Placement::Auto),
            ("pinned", Some(node), None) => Ok(Placement::Pinned { node }),
            ("pool", None, Some(nodes)) => Ok(Placement::Pool { nodes }),
            ("auto" | "pinned" | "pool", _, _) => Err(format!(
                "placement mode `{}` has missing or unexpected fields",
                r.mode
            )),
            (m, _, _) => Err(format!("unknown placement mode `{m}`")),
        }
    }
}

impl Placement {
    pub fn mode(&self) -> &'static str {
        match self {
            Placement::Auto => "auto",
            Placement::Pinned { .. } => "pinned",
            Placement::Pool { .. } => "pool",
        }
    }

    /// Explicit target nodes (empty for `auto`).
    pub fn targets(&self) -> Vec<String> {
        match self {
            Placement::Auto => Vec::new(),
            Placement::Pinned { node } => vec![node.clone()],
            Placement::Pool { nodes } => nodes.clone(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        match self {
            Placement::Auto => Ok(()),
            Placement::Pinned { node } => {
                if crate::is_valid_id(node) {
                    Ok(())
                } else {
                    Err("placement.node is not a valid node id".into())
                }
            }
            Placement::Pool { nodes } => {
                if nodes.is_empty() || nodes.len() > crate::limits::MAX_POOL_NODES {
                    return Err(format!(
                        "placement.nodes must contain 1..={} nodes",
                        crate::limits::MAX_POOL_NODES
                    ));
                }
                let mut seen = std::collections::HashSet::new();
                for n in nodes {
                    if !crate::is_valid_id(n) {
                        return Err("placement.nodes contains an invalid node id".into());
                    }
                    if !seen.insert(n) {
                        return Err("placement.nodes contains duplicates".into());
                    }
                }
                Ok(())
            }
        }
    }
}

/// Retry decision after an attempt ends without success.
pub fn should_retry(retryable: bool, attempts_so_far: u32) -> bool {
    retryable && attempts_so_far < crate::limits::MAX_ATTEMPTS
}

/// Exponential backoff with full jitter, in milliseconds. `jitter` must be in `[0, 1)`.
pub fn retry_backoff_ms(attempts_so_far: u32, jitter: f64) -> i64 {
    let base: i64 = 2_000;
    let cap: i64 = 60_000;
    let exp = base.saturating_mul(1i64 << attempts_so_far.min(10));
    let ceiling = exp.min(cap);
    ceiling / 2 + ((ceiling / 2) as f64 * jitter.clamp(0.0, 0.999)) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts(q: u32, a: u32, s: u32, f: u32, c: u32) -> ShardCounts {
        ShardCounts {
            queued: q,
            active: a,
            succeeded: s,
            failed: f,
            cancelled: c,
        }
    }

    #[test]
    fn job_state_derivation() {
        assert_eq!(
            derive_job_state(counts(2, 0, 0, 0, 0), false),
            JobState::Queued
        );
        assert_eq!(
            derive_job_state(counts(1, 1, 0, 0, 0), false),
            JobState::Running
        );
        assert_eq!(
            derive_job_state(counts(1, 0, 1, 0, 0), false),
            JobState::Running
        );
        assert_eq!(
            derive_job_state(counts(0, 0, 2, 0, 0), false),
            JobState::Succeeded
        );
        assert_eq!(
            derive_job_state(counts(0, 0, 1, 1, 0), false),
            JobState::Failed
        );
        assert_eq!(
            derive_job_state(counts(0, 1, 1, 0, 0), true),
            JobState::Cancelling
        );
        assert_eq!(
            derive_job_state(counts(0, 0, 1, 0, 1), true),
            JobState::Cancelled
        );
        // Completion that committed before the cancel keeps the job succeeded.
        assert_eq!(
            derive_job_state(counts(0, 0, 2, 0, 0), true),
            JobState::Succeeded
        );
    }

    #[test]
    fn placement_serde_and_validation() {
        let p: Placement = serde_json::from_str(r#"{"mode":"pool","nodes":["a","b"]}"#).unwrap();
        assert_eq!(p.targets(), vec!["a", "b"]);
        assert!(p.validate().is_ok());
        assert!(serde_json::from_str::<Placement>(r#"{"mode":"auto","node":"a"}"#).is_err());
        assert!(serde_json::from_str::<Placement>(r#"{"mode":"pinned","nodes":["a"]}"#).is_err());
        assert!(serde_json::from_str::<Placement>(r#"{"mode":"pinned"}"#).is_err());
        assert!(serde_json::from_str::<Placement>(r#"{"mode":"pool","x":1}"#).is_err());
        assert!(serde_json::from_str::<Placement>(r#"{"mode":"best"}"#).is_err());
        assert_eq!(
            serde_json::from_str::<Placement>(r#"{"mode":"auto"}"#).unwrap(),
            Placement::Auto
        );
        assert_eq!(
            serde_json::from_str::<Placement>(r#"{"mode":"pinned","node":"n"}"#).unwrap(),
            Placement::Pinned { node: "n".into() }
        );
        // Serialization keeps the tagged wire format.
        assert_eq!(
            serde_json::to_string(&Placement::Pinned { node: "n".into() }).unwrap(),
            r#"{"mode":"pinned","node":"n"}"#
        );
        let dup = Placement::Pool {
            nodes: vec!["a".into(), "a".into()],
        };
        assert!(dup.validate().is_err());
        let empty = Placement::Pool { nodes: vec![] };
        assert!(empty.validate().is_err());
    }

    #[test]
    fn retry_budget_and_backoff() {
        assert!(should_retry(true, 1));
        assert!(should_retry(true, 2));
        assert!(!should_retry(true, 3));
        assert!(!should_retry(false, 1));
        let b = retry_backoff_ms(1, 0.5);
        assert!((2_000..=4_000).contains(&b));
        assert!(retry_backoff_ms(20, 0.99) <= 60_000);
    }
}
