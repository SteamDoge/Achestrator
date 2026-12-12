//! Jobs, shards, leases, events and the sweeper. Every state change of a shard goes through
//! [`end_attempt`] or `claim`, and every one bumps the job revision and appends an event in the
//! same transaction.

use ache_domain::api::*;
use ache_domain::job::{derive_job_state, retry_backoff_ms, should_retry, ShardCounts};
use ache_domain::{ErrorCode, JobState, Placement, Role, ShardState};
use rusqlite::{params, OptionalExtension, Transaction};

use super::{add_ref, Principal, Store};
use crate::clock::rfc3339;
use crate::coordinator::error::{AppError, AppResult};

/// How an attempt ended.
#[derive(Debug, Clone)]
pub enum AttemptEnd {
    Succeeded {
        digest: String,
        bytes: u64,
    },
    Failed {
        code: String,
        message: String,
        retryable: bool,
    },
    /// Lease expired, worker restarted, node revoked or coordinator restarted.
    Lost {
        code: String,
    },
    Cancelled,
}

struct AttemptRow {
    id: String,
    shard_id: String,
    job_id: String,
    generation: u32,
    node: String,
    lease_id: String,
    state: String,
    expires_at: i64,
    hard_deadline: i64,
    output_digest: Option<String>,
    output_bytes: Option<i64>,
    shard_generation: u32,
    shard_state: String,
    cancel_requested: bool,
}

fn load_attempt(tx: &Transaction<'_>, attempt_id: &str) -> AppResult<Option<AttemptRow>> {
    Ok(tx
        .query_row(
            "SELECT a.id, a.shard_id, s.job_id, a.generation, a.node, a.lease_id, a.state,
                    a.expires_at, a.hard_deadline, a.output_digest, a.output_bytes,
                    s.generation, s.state, j.cancel_requested
             FROM attempts a JOIN shards s ON s.id = a.shard_id JOIN jobs j ON j.id = s.job_id
             WHERE a.id = ?1",
            params![attempt_id],
            |r| {
                Ok(AttemptRow {
                    id: r.get(0)?,
                    shard_id: r.get(1)?,
                    job_id: r.get(2)?,
                    generation: r.get(3)?,
                    node: r.get(4)?,
                    lease_id: r.get(5)?,
                    state: r.get(6)?,
                    expires_at: r.get(7)?,
                    hard_deadline: r.get(8)?,
                    output_digest: r.get(9)?,
                    output_bytes: r.get(10)?,
                    shard_generation: r.get(11)?,
                    shard_state: r.get(12)?,
                    cancel_requested: r.get(13)?,
                })
            },
        )
        .optional()?)
}

fn epoch(tx: &Transaction<'_>) -> AppResult<String> {
    Ok(tx.query_row(
        "SELECT value FROM meta WHERE key='workspace_epoch'",
        [],
        |r| r.get(0),
    )?)
}

/// Loads an attempt and checks it is the live lease held by `node` with matching proof.
fn current_attempt(
    tx: &Transaction<'_>,
    node: &Principal,
    attempt_id: &str,
    proof: &LeaseProof,
    now: i64,
) -> AppResult<AttemptRow> {
    let a = load_attempt(tx, attempt_id)?.ok_or_else(AppError::stale)?;
    let ok = a.node == node.id
        && a.state == "active"
        && a.lease_id == proof.lease_id
        && a.generation == proof.generation
        && a.shard_generation == a.generation
        && a.shard_id == proof.shard_id
        && a.expires_at > now
        && proof.workspace_epoch == epoch(tx)?;
    if ok {
        Ok(a)
    } else {
        Err(AppError::stale())
    }
}

/// Recomputes the job state from its shards, bumps the revision and appends an event.
pub(super) fn touch_job(tx: &Transaction<'_>, job_id: &str, now: i64) -> AppResult<JobState> {
    let mut counts = ShardCounts::default();
    {
        let mut st =
            tx.prepare_cached("SELECT state, COUNT(*) FROM shards WHERE job_id=?1 GROUP BY state")?;
        let rows = st.query_map(params![job_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?))
        })?;
        for row in rows {
            let (state, n) = row?;
            if let Some(s) = ShardState::parse(&state) {
                for _ in 0..n {
                    counts.add(s);
                }
            }
        }
    }
    let (cancel, owner): (bool, String) = tx.query_row(
        "SELECT cancel_requested, owner FROM jobs WHERE id=?1",
        params![job_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let state = derive_job_state(counts, cancel);
    let finished = if state.is_terminal() { Some(now) } else { None };
    tx.execute(
        "UPDATE jobs SET state=?2, revision=revision+1,
                finished_at=CASE WHEN ?3 IS NULL THEN NULL ELSE COALESCE(finished_at, ?3) END
         WHERE id=?1",
        params![job_id, state.as_str(), finished],
    )?;
    let revision: i64 = tx.query_row(
        "SELECT revision FROM jobs WHERE id=?1",
        params![job_id],
        |r| r.get(0),
    )?;
    tx.execute(
        "INSERT INTO events(kind, job_id, owner, revision, state, created_at)
         VALUES ('job.updated', ?1, ?2, ?3, ?4, ?5)",
        params![job_id, owner, revision, state.as_str(), now],
    )?;
    Ok(state)
}

/// Ends an attempt and moves its shard to the next state.
fn end_attempt(
    tx: &Transaction<'_>,
    a: &AttemptRow,
    end: &AttemptEnd,
    now: i64,
) -> AppResult<ShardState> {
    let (attempt_state, code, message): (&str, Option<String>, Option<String>) = match end {
        AttemptEnd::Succeeded { .. } => ("succeeded", None, None),
        AttemptEnd::Failed { code, message, .. } => {
            ("failed", Some(code.clone()), Some(message.clone()))
        }
        AttemptEnd::Lost { code } => ("lost", Some(code.clone()), Some("lease lost".into())),
        AttemptEnd::Cancelled => ("cancelled", Some("cancelled".into()), None),
    };
    tx.execute(
        "UPDATE attempts SET state=?2, ended_at=?3, exit_code=?4, exit_message=?5 WHERE id=?1",
        params![a.id, attempt_state, now, code, message],
    )?;
    // A shard only follows its current generation; older attempts are diagnostics only.
    if a.shard_generation != a.generation
        || !ShardState::parse(&a.shard_state).is_some_and(|s| s.is_active())
    {
        return Ok(ShardState::parse(&a.shard_state).unwrap_or(ShardState::Failed));
    }
    let (attempts, queue_deadline, owner): (u32, i64, String) = tx.query_row(
        "SELECT s.attempts, j.queue_deadline, j.owner FROM shards s JOIN jobs j ON j.id = s.job_id WHERE s.id=?1",
        params![a.shard_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let next = match end {
        AttemptEnd::Succeeded { digest, bytes } => {
            tx.execute(
                "UPDATE shards SET state='succeeded', result_digest=?2, result_bytes=?3,
                        error_code=NULL, error_message=NULL WHERE id=?1",
                params![a.shard_id, digest, *bytes as i64],
            )?;
            add_ref(tx, digest, &owner, "result", Some(&a.job_id), None, now)?;
            ShardState::Succeeded
        }
        AttemptEnd::Cancelled => {
            set_shard_terminal(
                tx,
                &a.shard_id,
                ShardState::Cancelled,
                Some(("cancelled", "cancelled by user")),
            )?;
            ShardState::Cancelled
        }
        AttemptEnd::Failed { .. } | AttemptEnd::Lost { .. } => {
            let retryable = match end {
                AttemptEnd::Failed { retryable, .. } => *retryable,
                _ => true,
            };
            let (code, message) = (code.unwrap_or_default(), message.unwrap_or_default());
            if a.cancel_requested {
                set_shard_terminal(
                    tx,
                    &a.shard_id,
                    ShardState::Cancelled,
                    Some(("cancelled", "cancelled by user")),
                )?;
                ShardState::Cancelled
            } else if should_retry(retryable, attempts) && queue_deadline > now {
                let jitter = {
                    let mut b = [0u8; 2];
                    let _ = getrandom::fill(&mut b);
                    u16::from_le_bytes(b) as f64 / 65536.0
                };
                tx.execute(
                    "UPDATE shards SET state='queued', not_before=?2, error_code=?3, error_message=?4
                     WHERE id=?1",
                    params![a.shard_id, now + retry_backoff_ms(attempts, jitter), code, message],
                )?;
                ShardState::Queued
            } else {
                set_shard_terminal(tx, &a.shard_id, ShardState::Failed, Some((&code, &message)))?;
                ShardState::Failed
            }
        }
    };
    touch_job(tx, &a.job_id, now)?;
    Ok(next)
}

fn set_shard_terminal(
    tx: &Transaction<'_>,
    shard_id: &str,
    state: ShardState,
    err: Option<(&str, &str)>,
) -> AppResult<()> {
    tx.execute(
        "UPDATE shards SET state=?2, error_code=?3, error_message=?4 WHERE id=?1",
        params![
            shard_id,
            state.as_str(),
            err.map(|e| e.0.to_string()),
            err.map(|e| e.1.to_string())
        ],
    )?;
    Ok(())
}

/// Ends every active attempt of a node (revocation, worker restart).
pub(super) fn end_active_attempts_of_node(
    tx: &Transaction<'_>,
    node: &str,
    code: &str,
    now: i64,
) -> AppResult<usize> {
    let ids: Vec<String> = {
        let mut st = tx.prepare("SELECT id FROM attempts WHERE node=?1 AND state='active'")?;
        let rows = st.query_map(params![node], |r| r.get(0))?;
        rows.collect::<Result<_, _>>()?
    };
    for id in &ids {
        if let Some(a) = load_attempt(tx, id)? {
            end_attempt(tx, &a, &AttemptEnd::Lost { code: code.into() }, now)?;
        }
    }
    Ok(ids.len())
}

fn job_owner(tx: &Transaction<'_>, job_id: &str) -> AppResult<Option<String>> {
    Ok(tx
        .query_row("SELECT owner FROM jobs WHERE id=?1", params![job_id], |r| {
            r.get(0)
        })
        .optional()?)
}

impl Store {
    // ---- submission ---------------------------------------------------------------------------

    /// Creates a job. Same principal + key + body returns the original job; a different body
    /// under the same key is a conflict.
    pub fn create_job(
        &mut self,
        owner: &Principal,
        req: &SubmitJobRequest,
        idempotency_key: &str,
        body_hash: &str,
        now: i64,
    ) -> AppResult<(SubmitJobResponse, bool)> {
        owner.require(Role::Manage)?;
        if idempotency_key.is_empty() || idempotency_key.len() > 128 {
            return Err(AppError::invalid(
                "Idempotency-Key header (1..=128 chars) is required",
            ));
        }
        let tx = self.tx()?;
        let prior: Option<(String, String)> = tx
            .query_row(
                "SELECT body_hash, result FROM idempotency WHERE principal=?1 AND operation='jobs.create' AND key=?2",
                params![owner.id, idempotency_key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((hash, job_id)) = prior {
            if hash != body_hash {
                return Err(AppError::new(
                    ErrorCode::IdempotencyConflict,
                    "Idempotency-Key was already used with a different request body",
                ));
            }
            let state: String =
                tx.query_row("SELECT state FROM jobs WHERE id=?1", params![job_id], |r| {
                    r.get(0)
                })?;
            return Ok((
                SubmitJobResponse {
                    job_id,
                    state: JobState::parse(&state).unwrap_or(JobState::Queued),
                },
                false,
            ));
        }

        if let Err(m) = req.validate() {
            let code = if ache_domain::template::lookup(&req.template).is_none() {
                ErrorCode::InvalidTemplate
            } else {
                ErrorCode::InvalidRequest
            };
            return Err(AppError::new(code, m));
        }
        let spec = ache_domain::template::lookup(&req.template).expect("validated");
        let mut total: u64 = 0;
        for d in &req.inputs {
            let size: Option<i64> = tx
                .query_row(
                    "SELECT b.size FROM blobs b WHERE b.digest=?1 AND EXISTS(
                       SELECT 1 FROM blob_refs r WHERE r.digest=b.digest AND r.owner=?2
                       AND r.purpose IN ('upload','result'))",
                    params![d, owner.id],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(size) = size else {
                return Err(AppError::invalid(format!(
                    "input {d} has not been uploaded by this identity"
                )));
            };
            if size as u64 > spec.max_input_bytes {
                return Err(AppError::new(
                    ErrorCode::PayloadTooLarge,
                    format!(
                        "input {d} exceeds the template limit of {} bytes",
                        spec.max_input_bytes
                    ),
                ));
            }
            total += size as u64;
        }
        if total > ache_domain::limits::MAX_JOB_INPUT_BYTES {
            return Err(AppError::new(
                ErrorCode::PayloadTooLarge,
                "total job input exceeds 1 GiB; split the batch",
            ));
        }
        for node in req.placement.targets() {
            let ok: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM principals WHERE id=?1 AND revoked_at IS NULL
                               AND (',' || roles || ',') LIKE '%,compute,%')",
                params![node],
                |r| r.get(0),
            )?;
            if !ok {
                return Err(AppError::invalid(format!(
                    "placement target {node} is not an active compute node"
                )));
            }
        }

        let job_id = ache_client::random_id("j");
        tx.execute(
            "INSERT INTO jobs(id, owner, template, placement, placement_mode, state, queue_deadline,
                              run_timeout_s, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'queued', ?6, ?7, ?8)",
            params![
                job_id,
                owner.id,
                req.template,
                serde_json::to_string(&req.placement)?,
                req.placement.mode(),
                now + req.queue_ttl_s as i64 * 1000,
                req.run_timeout_s as i64,
                now
            ],
        )?;
        for node in req.placement.targets() {
            tx.execute(
                "INSERT INTO job_targets(job_id, node) VALUES (?1, ?2)",
                params![job_id, node],
            )?;
        }
        for (i, d) in req.inputs.iter().enumerate() {
            let name = req.input_names.as_ref().map(|n| n[i].clone());
            tx.execute(
                "INSERT INTO shards(id, job_id, ordinal, input_digest, input_name, state)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'queued')",
                params![ache_client::random_id("s"), job_id, i as i64, d, name],
            )?;
            add_ref(&tx, d, &owner.id, "input", Some(&job_id), None, now)?;
        }
        tx.execute(
            "INSERT INTO idempotency(principal, operation, key, body_hash, result, created_at)
             VALUES (?1, 'jobs.create', ?2, ?3, ?4, ?5)",
            params![owner.id, idempotency_key, body_hash, job_id, now],
        )?;
        let state = touch_job(&tx, &job_id, now)?;
        tx.commit()?;
        Ok((SubmitJobResponse { job_id, state }, true))
    }

    // ---- queries ----------------------------------------------------------------------------

    pub fn event_watermark(&self) -> AppResult<i64> {
        Ok(self
            .conn
            .query_row(
                "SELECT seq FROM sqlite_sequence WHERE name='events'",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0))
    }

    fn summary(&self, job_id: &str) -> AppResult<JobSummary> {
        let (owner, template, placement, state, revision, created, finished): (
            String,
            String,
            String,
            String,
            i64,
            i64,
            Option<i64>,
        ) = self.conn.query_row(
            "SELECT owner, template, placement, state, revision, created_at, finished_at FROM jobs WHERE id=?1",
            params![job_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
        )?;
        let mut counts = ShardCounts::default();
        let mut st = self
            .conn
            .prepare_cached("SELECT state FROM shards WHERE job_id=?1")?;
        for s in st.query_map(params![job_id], |r| r.get::<_, String>(0))? {
            if let Some(s) = ShardState::parse(&s?) {
                counts.add(s);
            }
        }
        Ok(JobSummary {
            job_id: job_id.to_string(),
            owner,
            template,
            placement: serde_json::from_str(&placement)?,
            state: JobState::parse(&state).unwrap_or(JobState::Queued),
            revision,
            created_at: rfc3339(created),
            finished_at: finished.map(rfc3339),
            counts,
        })
    }

    /// Lists visible jobs, newest first. `cursor` is an opaque value from a previous page.
    pub fn list_jobs(
        &mut self,
        viewer: &Principal,
        cursor: Option<&str>,
        limit: u32,
    ) -> AppResult<JobList> {
        viewer.require(Role::Manage)?;
        let limit = limit.clamp(1, 200) as i64;
        let before: i64 = match cursor {
            Some(c) => c.parse().map_err(|_| AppError::invalid("invalid cursor"))?,
            None => i64::MAX,
        };
        // Snapshot and watermark read in one transaction.
        let tx = self.conn.transaction()?;
        let rows: Vec<(i64, String)> = {
            let mut st = tx.prepare(
                "SELECT rowid, id FROM jobs WHERE rowid < ?1 AND (?2 OR owner = ?3)
                 ORDER BY rowid DESC LIMIT ?4",
            )?;
            let rows = st.query_map(params![before, viewer.sees_all(), viewer.id, limit], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
            rows.collect::<Result<_, _>>()?
        };
        let watermark: i64 = tx
            .query_row(
                "SELECT seq FROM sqlite_sequence WHERE name='events'",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        let epoch = epoch(&tx)?;
        drop(tx);
        let mut jobs = Vec::with_capacity(rows.len());
        for (_, id) in &rows {
            jobs.push(self.summary(id)?);
        }
        let next_cursor = if rows.len() as i64 == limit {
            rows.last().map(|(rowid, _)| rowid.to_string())
        } else {
            None
        };
        Ok(JobList {
            jobs,
            next_cursor,
            event_cursor: watermark,
            workspace_epoch: epoch,
        })
    }

    pub fn job_detail(
        &mut self,
        viewer: &Principal,
        job_id: &str,
        now: i64,
    ) -> AppResult<JobDetail> {
        viewer.require(Role::Manage)?;
        let tx = self.conn.transaction()?;
        let owner = job_owner(&tx, job_id)?;
        drop(tx);
        match owner {
            Some(o) if viewer.can_view_owner(&o) => {}
            // Indistinguishable from a job that does not exist.
            _ => return Err(AppError::not_found("job")),
        }
        let watermark = self.event_watermark()?;
        let summary = self.summary(job_id)?;
        let (deadline, timeout, cancel): (i64, i64, bool) = self.conn.query_row(
            "SELECT queue_deadline, run_timeout_s, cancel_requested FROM jobs WHERE id=?1",
            params![job_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let mut st = self.conn.prepare(
            "SELECT s.ordinal, s.input_digest, s.input_name, b.size, s.state, s.attempts, s.generation,
                    s.node, s.result_digest, s.result_bytes, s.error_code, s.error_message, s.not_before
             FROM shards s JOIN blobs b ON b.digest = s.input_digest
             WHERE s.job_id=?1 ORDER BY s.ordinal",
        )?;
        let mut backoff = false;
        let shards = st
            .query_map(params![job_id], |r| {
                let code: Option<String> = r.get(10)?;
                let state =
                    ShardState::parse(&r.get::<_, String>(4)?).unwrap_or(ShardState::Failed);
                let not_before: i64 = r.get(12)?;
                Ok((
                    ShardView {
                        ordinal: r.get(0)?,
                        input_digest: r.get(1)?,
                        input_name: r.get(2)?,
                        input_bytes: r.get::<_, i64>(3)? as u64,
                        state,
                        attempts: r.get(5)?,
                        generation: r.get(6)?,
                        node: r.get(7)?,
                        result_digest: r.get(8)?,
                        result_bytes: r.get::<_, Option<i64>>(9)?.map(|b| b as u64),
                        error: code.map(|code| ShardError {
                            code,
                            message: r
                                .get::<_, Option<String>>(11)
                                .ok()
                                .flatten()
                                .unwrap_or_default(),
                        }),
                    },
                    state == ShardState::Queued && not_before > now,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .map(|(s, b)| {
                backoff |= b;
                s
            })
            .collect::<Vec<_>>();
        drop(st);
        let mut waiting_reasons = Vec::new();
        if summary.counts.queued > 0 && !cancel {
            if backoff {
                waiting_reasons.push("retry_backoff".to_string());
            }
            waiting_reasons.extend(self.waiting_reasons(
                &summary.placement,
                &summary.template,
                now,
            )?);
        }
        Ok(JobDetail {
            summary,
            queue_deadline: rfc3339(deadline),
            run_timeout_s: timeout as u64,
            cancel_requested: cancel,
            shards,
            waiting_reasons,
            event_cursor: watermark,
        })
    }

    /// Machine-readable reasons (`code` or `code:node_id`) why queued work is not starting.
    fn waiting_reasons(
        &self,
        placement: &Placement,
        template: &str,
        now: i64,
    ) -> AppResult<Vec<String>> {
        let nodes = self.nodes(now)?;
        let targets = placement.targets();
        let candidates: Vec<&NodeView> = if targets.is_empty() {
            nodes.iter().collect()
        } else {
            nodes.iter().filter(|n| targets.contains(&n.id)).collect()
        };
        let mut reasons = Vec::new();
        for t in &targets {
            if !nodes.iter().any(|n| &n.id == t) {
                reasons.push(format!("node_revoked:{t}"));
            }
        }
        if candidates.is_empty() && targets.is_empty() {
            reasons.push("no_compute_nodes".into());
        }
        for n in candidates {
            if !n.online {
                reasons.push(format!("node_offline:{}", n.id));
            } else if !n.accepting {
                reasons.push(format!("node_paused:{}", n.id));
            } else if n
                .capabilities
                .as_ref()
                .is_some_and(|c| !c.templates.iter().any(|t| t == template))
            {
                reasons.push(format!("template_unsupported:{}", n.id));
            } else if n.active_leases >= n.slots {
                reasons.push(format!("node_busy:{}", n.id));
            }
        }
        Ok(reasons)
    }

    /// Returns the result digest of a shard the viewer may read.
    pub fn result_for_download(
        &mut self,
        viewer: &Principal,
        job_id: &str,
        ordinal: u32,
    ) -> AppResult<(String, u64)> {
        viewer.require(Role::Manage)?;
        let tx = self.conn.transaction()?;
        match job_owner(&tx, job_id)? {
            Some(o) if viewer.can_view_owner(&o) => {}
            _ => return Err(AppError::not_found("job")),
        }
        let row: Option<(String, Option<String>, Option<i64>)> = tx
            .query_row(
                "SELECT state, result_digest, result_bytes FROM shards WHERE job_id=?1 AND ordinal=?2",
                params![job_id, ordinal],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        match row {
            Some((s, Some(d), Some(b))) if s == "succeeded" => Ok((d, b as u64)),
            Some(_) => Err(AppError::new(
                ErrorCode::Conflict,
                "shard has no published result",
            )),
            None => Err(AppError::not_found("shard")),
        }
    }

    /// Requests cancellation. Queued shards are cancelled at once; running ones are told to
    /// stop on their next renewal. Terminal jobs are returned unchanged.
    pub fn cancel_job(
        &mut self,
        viewer: &Principal,
        job_id: &str,
        now: i64,
    ) -> AppResult<CancelResponse> {
        viewer.require(Role::Manage)?;
        let tx = self.tx()?;
        match job_owner(&tx, job_id)? {
            Some(o) if viewer.can_view_owner(&o) => {}
            _ => return Err(AppError::not_found("job")),
        }
        let state: String =
            tx.query_row("SELECT state FROM jobs WHERE id=?1", params![job_id], |r| {
                r.get(0)
            })?;
        let state = JobState::parse(&state).unwrap_or(JobState::Failed);
        if state.is_terminal() {
            return Ok(CancelResponse {
                job_id: job_id.to_string(),
                state,
            });
        }
        tx.execute(
            "UPDATE jobs SET cancel_requested=1 WHERE id=?1",
            params![job_id],
        )?;
        tx.execute(
            "UPDATE shards SET state='cancelled', error_code='cancelled', error_message='cancelled by user'
             WHERE job_id=?1 AND state='queued'",
            params![job_id],
        )?;
        let state = touch_job(&tx, job_id, now)?;
        tx.commit()?;
        Ok(CancelResponse {
            job_id: job_id.to_string(),
            state,
        })
    }

    // ---- leases -----------------------------------------------------------------------------

    /// Picks the earliest ready shard this node may run and leases it, atomically.
    pub fn claim(
        &mut self,
        node: &Principal,
        req: &ClaimRequest,
        now: i64,
    ) -> AppResult<Option<Lease>> {
        node.require(Role::Compute)?;
        if req.request_id.is_empty() || req.request_id.len() > 128 {
            return Err(AppError::invalid("request_id must be 1..=128 chars"));
        }
        let cfg = self.cfg.clone();
        let tx = self.tx()?;
        let replay: Option<(String, String, i64)> = tx
            .query_row(
                "SELECT id, state, expires_at FROM attempts WHERE node=?1 AND request_id=?2",
                params![node.id, req.request_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((attempt_id, state, expires)) = replay {
            if state == "active" && expires > now {
                let lease = build_lease(&tx, &attempt_id, now)?;
                return Ok(Some(lease));
            }
            return Err(AppError::stale());
        }
        let node_row: Option<(bool, u32)> = tx
            .query_row(
                "SELECT accepting, slots FROM nodes WHERE principal_id=?1",
                params![node.id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((accepting, slots)) = node_row else {
            return Err(AppError::new(
                ErrorCode::Conflict,
                "send a heartbeat before claiming work",
            ));
        };
        let active: u32 = tx.query_row(
            "SELECT COUNT(*) FROM attempts WHERE node=?1 AND state='active'",
            params![node.id],
            |r| r.get(0),
        )?;
        if !accepting || active >= slots {
            return Ok(None);
        }
        let templates = serde_json::to_string(&req.templates)?;
        let pick: Option<(String, String, u32, i64)> = tx
            .query_row(
                "SELECT s.id, s.job_id, s.generation, j.run_timeout_s
                 FROM shards s JOIN jobs j ON j.id = s.job_id
                 WHERE s.state='queued' AND s.not_before <= ?1 AND j.cancel_requested = 0
                   AND j.queue_deadline > ?1
                   AND j.template IN (SELECT value FROM json_each(?2))
                   AND (j.placement_mode = 'auto'
                        OR EXISTS (SELECT 1 FROM job_targets t WHERE t.job_id = j.id AND t.node = ?3))
                 ORDER BY j.rowid, s.ordinal LIMIT 1",
                params![now, templates, node.id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((shard_id, job_id, generation, run_timeout_s)) = pick else {
            return Ok(None);
        };
        let generation = generation + 1;
        let attempt_id = ache_client::random_id("a");
        let lease_id = ache_client::random_hex(16);
        let hard_deadline = now + cfg.transfer_budget_ms + run_timeout_s * 1000;
        let expires = (now + cfg.lease_ttl_ms).min(hard_deadline);
        let changed = tx.execute(
            "UPDATE shards SET state='leased', generation=?2, attempts=attempts+1, node=?3
             WHERE id=?1 AND state='queued'",
            params![shard_id, generation, node.id],
        )?;
        if changed != 1 {
            return Err(AppError::internal("shard changed during claim"));
        }
        tx.execute(
            "INSERT INTO attempts(id, shard_id, generation, node, lease_id, request_id, state,
                                  started_at, expires_at, hard_deadline)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'active', ?7, ?8, ?9)",
            params![
                attempt_id,
                shard_id,
                generation,
                node.id,
                lease_id,
                req.request_id,
                now,
                expires,
                hard_deadline
            ],
        )?;
        touch_job(&tx, &job_id, now)?;
        let lease = build_lease(&tx, &attempt_id, now)?;
        tx.commit()?;
        Ok(Some(lease))
    }

    pub fn renew(
        &mut self,
        node: &Principal,
        attempt_id: &str,
        req: &RenewRequest,
        now: i64,
    ) -> AppResult<RenewResponse> {
        node.require(Role::Compute)?;
        let ttl = self.cfg.lease_ttl_ms;
        let tx = self.tx()?;
        let a = current_attempt(&tx, node, attempt_id, &req.proof, now)?;
        if now >= a.hard_deadline {
            end_attempt(
                &tx,
                &a,
                &AttemptEnd::Failed {
                    code: "attempt_deadline".into(),
                    message: "attempt exceeded transfer budget plus run timeout".into(),
                    retryable: true,
                },
                now,
            )?;
            tx.commit()?;
            return Err(AppError::stale());
        }
        let expires = (now + ttl).min(a.hard_deadline);
        tx.execute(
            "UPDATE attempts SET expires_at=?2 WHERE id=?1",
            params![a.id, expires],
        )?;
        if req.running && a.shard_state == "leased" {
            tx.execute(
                "UPDATE shards SET state='running' WHERE id=?1",
                params![a.shard_id],
            )?;
            touch_job(&tx, &a.job_id, now)?;
        }
        tx.commit()?;
        Ok(RenewResponse {
            ttl_ms: expires - now,
            cancel: a.cancel_requested,
        })
    }

    /// Validates a live lease for an input download; returns (digest, size).
    pub fn lease_input(
        &mut self,
        node: &Principal,
        attempt_id: &str,
        proof: &LeaseProof,
        now: i64,
    ) -> AppResult<(String, u64)> {
        node.require(Role::Compute)?;
        let tx = self.tx()?;
        let a = current_attempt(&tx, node, attempt_id, proof, now)?;
        let (d, s): (String, i64) = tx.query_row(
            "SELECT s.input_digest, b.size FROM shards s JOIN blobs b ON b.digest = s.input_digest WHERE s.id=?1",
            params![a.shard_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((d, s as u64))
    }

    /// Validates a live lease before accepting output bytes; returns the template output cap.
    pub fn lease_output_limit(
        &mut self,
        node: &Principal,
        attempt_id: &str,
        proof: &LeaseProof,
        now: i64,
    ) -> AppResult<u64> {
        node.require(Role::Compute)?;
        let tx = self.tx()?;
        let a = current_attempt(&tx, node, attempt_id, proof, now)?;
        let template: String = tx.query_row(
            "SELECT template FROM jobs WHERE id=?1",
            params![a.job_id],
            |r| r.get(0),
        )?;
        Ok(ache_domain::template::lookup(&template)
            .map(|t| t.max_output_bytes)
            .unwrap_or(0))
    }

    /// Records staged output bytes for an attempt (not yet visible to anyone).
    pub fn record_output(
        &mut self,
        node: &Principal,
        attempt_id: &str,
        proof: &LeaseProof,
        digest: &str,
        size: u64,
        now: i64,
    ) -> AppResult<bool> {
        let tx = self.tx()?;
        let a = current_attempt(&tx, node, attempt_id, proof, now)?;
        let created = tx.execute(
            "INSERT OR IGNORE INTO blobs(digest, size, created_at) VALUES (?1, ?2, ?3)",
            params![digest, size as i64, now],
        )? == 1;
        add_ref(&tx, digest, &node.id, "output", None, Some(&a.id), now)?;
        tx.execute(
            "UPDATE attempts SET output_digest=?2, output_bytes=?3 WHERE id=?1",
            params![a.id, digest, size as i64],
        )?;
        tx.commit()?;
        Ok(created)
    }

    /// Publishes the attempt's uploaded output as the shard result. Retrying an already
    /// committed completion with the same output returns the original receipt.
    pub fn complete(
        &mut self,
        node: &Principal,
        attempt_id: &str,
        req: &CompleteRequest,
        now: i64,
    ) -> AppResult<CompleteResponse> {
        node.require(Role::Compute)?;
        let tx = self.tx()?;
        if let Some(a) = load_attempt(&tx, attempt_id)? {
            if a.state == "succeeded" && a.node == node.id && a.lease_id == req.proof.lease_id {
                if a.output_digest.as_deref() == Some(req.result_digest.as_str()) {
                    let job_state: String = tx.query_row(
                        "SELECT state FROM jobs WHERE id=?1",
                        params![a.job_id],
                        |r| r.get(0),
                    )?;
                    return Ok(CompleteResponse {
                        shard_state: ShardState::Succeeded,
                        job_state: JobState::parse(&job_state).unwrap_or(JobState::Running),
                        duplicate: true,
                    });
                }
                return Err(AppError::new(
                    ErrorCode::Conflict,
                    "a different result was already committed for this attempt",
                ));
            }
        }
        let a = current_attempt(&tx, node, attempt_id, &req.proof, now)?;
        let shard_state = if a.cancel_requested {
            // Cancellation committed first: cancel wins.
            end_attempt(&tx, &a, &AttemptEnd::Cancelled, now)?
        } else {
            if a.output_digest.as_deref() != Some(req.result_digest.as_str())
                || a.output_bytes != Some(req.result_bytes as i64)
            {
                return Err(AppError::invalid(
                    "result digest/size does not match the uploaded output for this attempt",
                ));
            }
            end_attempt(
                &tx,
                &a,
                &AttemptEnd::Succeeded {
                    digest: req.result_digest.clone(),
                    bytes: req.result_bytes,
                },
                now,
            )?
        };
        let job_state: String = tx.query_row(
            "SELECT state FROM jobs WHERE id=?1",
            params![a.job_id],
            |r| r.get(0),
        )?;
        tx.commit()?;
        Ok(CompleteResponse {
            shard_state,
            job_state: JobState::parse(&job_state).unwrap_or(JobState::Running),
            duplicate: false,
        })
    }

    pub fn fail(
        &mut self,
        node: &Principal,
        attempt_id: &str,
        req: &FailRequest,
        now: i64,
    ) -> AppResult<FailResponse> {
        node.require(Role::Compute)?;
        let tx = self.tx()?;
        let a = current_attempt(&tx, node, attempt_id, &req.proof, now)?;
        let end = if req.code == "cancelled" {
            AttemptEnd::Cancelled
        } else {
            AttemptEnd::Failed {
                code: truncate(&req.code, 64),
                message: truncate(&req.message, 500),
                retryable: req.retryable,
            }
        };
        let shard_state = end_attempt(&tx, &a, &end, now)?;
        tx.commit()?;
        Ok(FailResponse { shard_state })
    }

    // ---- events -----------------------------------------------------------------------------

    pub fn events_after(&self, viewer: &Principal, after: i64, limit: i64) -> AppResult<EventPage> {
        viewer.require(Role::Manage)?;
        let watermark = self.event_watermark()?;
        let floor: i64 = self
            .conn
            .query_row(
                "SELECT value FROM meta WHERE key='events_pruned_through'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if after < floor || after > watermark || after < 0 {
            return Err(AppError::new(
                ErrorCode::CursorExpired,
                "event cursor is no longer valid; reload the snapshot",
            ));
        }
        let mut st = self.conn.prepare(
            "SELECT id, kind, job_id, revision, state, created_at FROM events
             WHERE id > ?1 AND (?2 OR owner = ?3) ORDER BY id LIMIT ?4",
        )?;
        let events: Vec<EventView> = st
            .query_map(params![after, viewer.sees_all(), viewer.id, limit], |r| {
                Ok(EventView {
                    id: r.get(0)?,
                    kind: r.get(1)?,
                    job_id: r.get(2)?,
                    revision: r.get(3)?,
                    state: r.get(4)?,
                    at: rfc3339(r.get(5)?),
                })
            })?
            .collect::<Result<_, _>>()?;
        let next_cursor = if events.len() as i64 == limit {
            events.last().map(|e| e.id).unwrap_or(after)
        } else {
            watermark
        };
        Ok(EventPage {
            events,
            next_cursor,
            workspace_epoch: self.meta()?.epoch,
        })
    }

    // ---- maintenance ------------------------------------------------------------------------

    /// Expires leases and queue deadlines, prunes old events. Returns the number of changes.
    pub fn sweep(&mut self, now: i64) -> AppResult<usize> {
        let tx = self.tx()?;
        let expired: Vec<String> = {
            let mut st =
                tx.prepare("SELECT id FROM attempts WHERE state='active' AND expires_at <= ?1")?;
            let rows = st.query_map(params![now], |r| r.get(0))?;
            rows.collect::<Result<_, _>>()?
        };
        let mut changes = 0;
        for id in &expired {
            if let Some(a) = load_attempt(&tx, id)? {
                end_attempt(
                    &tx,
                    &a,
                    &AttemptEnd::Lost {
                        code: "lease_expired".into(),
                    },
                    now,
                )?;
                changes += 1;
            }
        }
        let late_jobs: Vec<String> = {
            let mut st = tx.prepare(
                "SELECT DISTINCT s.job_id FROM shards s JOIN jobs j ON j.id = s.job_id
                 WHERE s.state='queued' AND j.queue_deadline <= ?1",
            )?;
            let rows = st.query_map(params![now], |r| r.get(0))?;
            rows.collect::<Result<_, _>>()?
        };
        for job in &late_jobs {
            tx.execute(
                "UPDATE shards SET state='failed', error_code='queue_expired',
                        error_message='no eligible node picked this up before the queue deadline'
                 WHERE job_id=?1 AND state='queued'",
                params![job],
            )?;
            touch_job(&tx, job, now)?;
            changes += 1;
        }
        let cutoff = now - ache_domain::limits::EVENT_RETENTION_MS;
        let pruned_max: Option<i64> = tx
            .query_row(
                "SELECT MAX(id) FROM events WHERE created_at < ?1",
                params![cutoff],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        if let Some(max) = pruned_max {
            tx.execute("DELETE FROM events WHERE id <= ?1", params![max])?;
            tx.execute(
                "INSERT INTO meta(key, value) VALUES ('events_pruned_through', ?1)
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                params![max.to_string()],
            )?;
        }
        tx.execute(
            "UPDATE enrollments SET state='expired' WHERE state='pending' AND created_at <= ?1",
            params![now - ache_domain::limits::ENROLLMENT_TTL_S * 1000],
        )?;
        tx.commit()?;
        Ok(changes)
    }

    /// Conservative recovery after a coordinator restart: every lease from the previous run is
    /// treated as lost (and fenced by the generation bump on the next claim).
    pub fn recover_after_restart(&mut self, now: i64) -> AppResult<usize> {
        let tx = self.tx()?;
        let ids: Vec<String> = {
            let mut st = tx.prepare("SELECT id FROM attempts WHERE state='active'")?;
            let rows = st.query_map([], |r| r.get(0))?;
            rows.collect::<Result<_, _>>()?
        };
        for id in &ids {
            if let Some(a) = load_attempt(&tx, id)? {
                end_attempt(
                    &tx,
                    &a,
                    &AttemptEnd::Lost {
                        code: "coordinator_restarted".into(),
                    },
                    now,
                )?;
            }
        }
        tx.commit()?;
        Ok(ids.len())
    }
}

fn build_lease(tx: &Transaction<'_>, attempt_id: &str, now: i64) -> AppResult<Lease> {
    let epoch = epoch(tx)?;
    Ok(tx.query_row(
        "SELECT s.job_id, s.id, s.ordinal, a.generation, a.id, a.lease_id, a.expires_at,
                j.run_timeout_s, j.template, s.input_digest, b.size
         FROM attempts a JOIN shards s ON s.id = a.shard_id JOIN jobs j ON j.id = s.job_id
              JOIN blobs b ON b.digest = s.input_digest
         WHERE a.id = ?1",
        params![attempt_id],
        |r| {
            Ok(Lease {
                workspace_epoch: epoch.clone(),
                job_id: r.get(0)?,
                shard_id: r.get(1)?,
                ordinal: r.get(2)?,
                generation: r.get(3)?,
                attempt_id: r.get(4)?,
                lease_id: r.get(5)?,
                ttl_ms: r.get::<_, i64>(6)? - now,
                run_timeout_s: r.get::<_, i64>(7)? as u64,
                template: r.get(8)?,
                input_digest: r.get(9)?,
                input_bytes: r.get::<_, i64>(10)? as u64,
            })
        },
    )?)
}

fn truncate(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}
