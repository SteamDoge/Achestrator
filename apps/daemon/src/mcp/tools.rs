//! The seven compute tools. Planning is local (see `policy.rs`); only `compute_submit` and the
//! job tools contact the coordinator, always as the application's own principal.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ache_client::paths::write_atomic;
use ache_client::{ApiClient, ApiError};
use ache_domain::api::{JobDetail, SubmitJobRequest};
use ache_domain::{ErrorCode, JobState, Placement};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::policy::{self, Decision, PlanRequest, PlannedInput, Policy, TargetRef};
use crate::clock::{rfc3339, Clock, SystemClock};

/// Plans expire after this long; a stale plan must be re-planned.
pub const PLAN_TTL_MS: i64 = 3600 * 1000;
pub const WAIT_DEFAULT_MS: u64 = 25_000;
pub const WAIT_MAX_MS: u64 = 600_000;

/// A tool execution error (`isError: true`). Codes are part of the MCP contract.
#[derive(Debug)]
pub struct ToolError {
    pub code: String,
    pub message: String,
    pub retryable: bool,
    pub details: Value,
}

impl ToolError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            retryable: false,
            details: Value::Null,
        }
    }
    fn retryable(mut self) -> Self {
        self.retryable = true;
        self
    }
    fn with(mut self, details: Value) -> Self {
        self.details = details;
        self
    }
    pub fn to_json(&self) -> Value {
        let mut e =
            json!({"code": self.code, "message": self.message, "retryable": self.retryable});
        if let Value::Object(m) = &self.details {
            for (k, v) in m {
                e[k] = v.clone();
            }
        }
        json!({ "error": e })
    }
}

impl From<ApiError> for ToolError {
    fn from(e: ApiError) -> Self {
        match &e {
            ApiError::Unreachable(m) => ToolError::new(
                "coordinator_unreachable",
                format!("cannot reach coordinator: {m}"),
            )
            .retryable(),
            ApiError::Api {
                code,
                message,
                retryable,
                ..
            } => {
                let mapped = match code {
                    ErrorCode::NotFound => "not_found",
                    ErrorCode::Unauthenticated => "unauthenticated",
                    ErrorCode::Forbidden => "forbidden",
                    other => other.as_str(),
                };
                let mut t = ToolError::new(mapped, message.clone());
                t.retryable = *retryable;
                t
            }
            ApiError::Protocol(m) => ToolError::new("protocol_error", m.clone()),
            ApiError::Local(m) => ToolError::new("local_error", m.clone()),
        }
    }
}

pub type ToolResult = Result<Value, ToolError>;

/// Plan persisted under `<state>/plans/<id>.json`. Holds the idempotency key from creation on,
/// so a retried or restarted submit replays the same key and the same request bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredPlan {
    plan_id: String,
    created_at_ms: i64,
    expires_at_ms: i64,
    request: PlanRequest,
    decision: Decision,
    #[serde(default)]
    preset: Option<String>,
    #[serde(default)]
    target: Option<TargetRef>,
    inputs: Vec<PlannedInput>,
    total_bytes: u64,
    queue_ttl_s: u64,
    run_timeout_s: u64,
    policy_digest: String,
    idempotency_key: String,
    #[serde(default)]
    job_id: Option<String>,
}

pub struct Tools {
    policy_path: PathBuf,
    state_dir: PathBuf,
    workspace_id: String,
    addresses: Vec<String>,
    api: ApiClient,
    clock: Box<dyn Clock>,
}

impl Tools {
    pub fn new(
        policy_path: PathBuf,
        state_dir: PathBuf,
        workspace_id: String,
        addresses: Vec<String>,
        api: ApiClient,
    ) -> Self {
        Self {
            policy_path,
            state_dir,
            workspace_id,
            addresses,
            api,
            clock: Box::new(SystemClock),
        }
    }

    /// The policy is re-read on every call so owner edits take effect without a restart and a
    /// plan made under an older policy is re-checked against the current one.
    fn policy(&self) -> Result<Policy, ToolError> {
        let p = Policy::load(&self.policy_path).map_err(|m| ToolError::new("policy_invalid", m))?;
        if p.workspace_id != self.workspace_id {
            return Err(ToolError::new(
                "workspace_mismatch",
                "the policy names a different workspace than the application identity",
            ));
        }
        Ok(p)
    }

    pub async fn call(&self, name: &str, args: Value) -> Option<ToolResult> {
        Some(match name {
            "compute_list" => self.list(args),
            "compute_plan" => self.plan(args).await,
            "compute_submit" => self.submit(args).await,
            "compute_status" => self.status(args).await,
            "compute_wait" => self.wait(args).await,
            "compute_fetch" => self.fetch(args).await,
            "compute_cancel" => self.cancel(args).await,
            _ => return None,
        })
    }

    // ---- compute_list -----------------------------------------------------------------------

    fn list(&self, args: Value) -> ToolResult {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {}
        let _: Args = parse_args(args)?;
        let p = self.policy()?;
        let targets: Vec<Value> = p
            .targets
            .iter()
            .map(|(alias, t)| {
                json!({
                    "alias": alias,
                    "node_id": t.node_id,
                    "description": t.description,
                    "kind": "workspace_node",
                    "status": "unknown",
                    "cost": "not billed by Achestrator (own hardware); energy cost unknown",
                })
            })
            .collect();
        let templates: Vec<Value> = ache_domain::template::TEMPLATES
            .iter()
            .map(
                |t| json!({"id": t.id, "summary": t.summary, "max_input_bytes": t.max_input_bytes}),
            )
            .collect();
        let roots: Vec<Value> = p
            .input_roots
            .iter()
            .map(|(a, r)| json!({"alias": a, "path": policy::display_path(&r.canonical)}))
            .collect();
        Ok(json!({
            "remote": p.remote,
            "workspace_id": p.workspace_id,
            "targets": if p.remote == policy::RemoteMode::Disabled { vec![] } else { targets },
            "templates": templates,
            "presets": p.presets,
            "input_roots": roots,
            "output_root": policy::display_path(&p.output_root),
            "note": "Target status is not probed by this tool and is reported as unknown.",
        }))
    }

    // ---- compute_plan -----------------------------------------------------------------------

    async fn plan(&self, args: Value) -> ToolResult {
        let req: PlanRequest = parse_args(args)?;
        let p = self.policy()?;
        let eval = run_blocking({
            let (p, req) = (p.clone(), req.clone());
            move || policy::evaluate(&p, &req)
        })
        .await?
        .map_err(|m| ToolError::new("invalid_arguments", m))?;
        let now = self.clock.now_ms();
        let mut out = json!({
            "decision": eval.decision,
            "reasons": eval.reasons,
            "template": req.template,
        });
        if matches!(eval.decision, Decision::LocalOnly | Decision::Denied) {
            out["plan_id"] = Value::Null;
            out["next"] = match eval.decision {
                Decision::LocalOnly => "Run this step locally; remote compute is disabled.".into(),
                _ => "Fix or drop the listed inputs. Denied inputs cannot be approved.".into(),
            };
            return Ok(out);
        }
        let (queue_ttl_s, run_timeout_s) = eval
            .preset
            .as_ref()
            .map(|p| (p.queue_ttl_s, p.run_timeout_s))
            .unwrap_or((3600, 120));
        let plan = StoredPlan {
            plan_id: format!("p-{}", ache_client::random_hex(12)),
            created_at_ms: now,
            expires_at_ms: now + PLAN_TTL_MS,
            request: req,
            decision: eval.decision,
            preset: eval.preset.as_ref().map(|p| p.id.clone()),
            target: eval.target.clone(),
            inputs: eval.inputs.clone(),
            total_bytes: eval.total_bytes,
            queue_ttl_s,
            run_timeout_s,
            policy_digest: p.digest.clone(),
            idempotency_key: ache_client::random_hex(16),
            job_id: None,
        };
        self.save_plan(&plan)?;
        out["plan_id"] = plan.plan_id.clone().into();
        out["expires_at"] = rfc3339(plan.expires_at_ms).into();
        out["preset"] = plan.preset.clone().into();
        out["target"] = json!(plan.target);
        out["inputs"] = json!(plan
            .inputs
            .iter()
            .map(|i| json!({"request": i.request, "path": i.path, "name": i.name, "bytes": i.bytes, "sha256": i.digest}))
            .collect::<Vec<_>>());
        out["skipped_duplicates"] = json!(eval.duplicates);
        out["transfer"] = json!({
            "files": plan.inputs.len(),
            "total_bytes": plan.total_bytes,
            "sent_to": {
                "coordinator": { "workspace_id": self.workspace_id, "addresses": self.addresses },
                "executor": plan.target,
                "sent_data": "file contents and file names",
            },
            "retention": "the coordinator keeps uploaded inputs and results until they are cleaned up manually (no automatic deletion yet)",
            "results_to": format!("{}/<job_id>/", policy::display_path(&p.output_root)),
        });
        out["cost"] = json!({"billed": false, "basis": "own workspace node; energy cost unknown"});
        out["estimated_duration"] = "unknown".into();
        out["run_limits"] = json!({"queue_ttl_s": queue_ttl_s, "run_timeout_s": run_timeout_s});
        out["next"] = match eval.decision {
            Decision::Allowed => "Call compute_submit with this plan_id.".into(),
            _ => "Stop and tell the user why: no preset allows this step. Nothing was uploaded. The user can add a preset to the local policy or run the step locally. One-time approval is not available yet.".into(),
        };
        Ok(out)
    }

    // ---- compute_submit ---------------------------------------------------------------------

    async fn submit(&self, args: Value) -> ToolResult {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {
            plan_id: String,
        }
        let a: Args = parse_args(args).map_err(|e| {
            ToolError::new(
                "invalid_arguments",
                format!(
                    "{}. compute_submit accepts only plan_id; targets and approvals cannot be passed as arguments",
                    e.message
                ),
            )
        })?;
        let mut plan = self.load_plan(&a.plan_id)?;
        if let Some(job_id) = &plan.job_id {
            // Already submitted: return the same job, never a second one.
            let state = self.api.job(job_id).await.ok().map(|d| d.summary.state);
            return Ok(json!({
                "job_id": job_id, "plan_id": plan.plan_id, "state": state,
                "already_submitted": true,
                "next": "Call compute_wait with this job_id.",
            }));
        }
        let now = self.clock.now_ms();
        if now > plan.expires_at_ms {
            return Err(ToolError::new(
                "plan_expired",
                "the plan expired; call compute_plan again",
            ));
        }
        // Re-check against the current policy and the current file contents. No network yet.
        let p = self.policy()?;
        let eval = run_blocking({
            let (p, req) = (p.clone(), plan.request.clone());
            move || policy::evaluate(&p, &req)
        })
        .await?
        .map_err(|m| ToolError::new("invalid_arguments", m))?;
        match eval.decision {
            Decision::Allowed => {}
            Decision::NeedsConfirmation => {
                return Err(ToolError::new(
                    "confirmation_required",
                    "no preset allows this plan; nothing was uploaded. Ask the user to add a preset or run the step locally",
                )
                .with(json!({"reasons": eval.reasons})))
            }
            Decision::Denied => {
                return Err(ToolError::new("denied", "the local policy denies this plan; nothing was uploaded")
                    .with(json!({"reasons": eval.reasons})))
            }
            Decision::LocalOnly => {
                return Err(ToolError::new("local_only", "remote compute is disabled by the local policy; run this step locally")
                    .with(json!({"reasons": eval.reasons})))
            }
        }
        let preset_now = eval.preset.as_ref().map(|p| p.id.clone());
        let stale = if plan.decision != Decision::Allowed {
            Some("the plan was not allowed when it was made; plan again".to_string())
        } else if preset_now != plan.preset || eval.target != plan.target {
            Some("the matching preset or target changed since planning".to_string())
        } else if eval.inputs != plan.inputs {
            Some(
                "input files changed since planning (content, size, location or links)".to_string(),
            )
        } else {
            None
        };
        if let Some(why) = stale {
            return Err(ToolError::new(
                "plan_stale",
                format!("{why}; nothing was uploaded. Call compute_plan again"),
            ));
        }
        let target = plan.target.clone().expect("allowed plans have a target");

        // Network from here on, as the application principal.
        let info = self.api.info().await?;
        if info.api_major != ache_domain::API_MAJOR {
            return Err(ToolError::new(
                "incompatible_version",
                format!(
                    "coordinator speaks API v{}, this client v{}",
                    info.api_major,
                    ache_domain::API_MAJOR
                ),
            ));
        }
        if info.workspace_id != self.workspace_id {
            return Err(ToolError::new(
                "workspace_mismatch",
                "coordinator belongs to a different workspace",
            ));
        }
        for i in &plan.inputs {
            // The coordinator verifies the streamed bytes against the planned digest, so a file
            // swapped after the re-check is rejected instead of uploaded under the old digest.
            match self
                .api
                .upload_file_as(Path::new(&i.path), &i.digest, i.bytes)
                .await
            {
                Ok(_) => {}
                Err(e) if e.code() == Some(ErrorCode::DigestMismatch) => {
                    return Err(ToolError::new(
                        "input_changed",
                        format!(
                            "{} changed while uploading; call compute_plan again",
                            i.request
                        ),
                    ))
                }
                Err(e) => return Err(e.into()),
            }
        }
        let req = SubmitJobRequest {
            template: plan.request.template.clone(),
            inputs: plan.inputs.iter().map(|i| i.digest.clone()).collect(),
            input_names: Some(plan.inputs.iter().map(|i| i.name.clone()).collect()),
            placement: Placement::Pinned {
                node: target.node_id.clone(),
            },
            queue_ttl_s: plan.queue_ttl_s,
            run_timeout_s: plan.run_timeout_s,
        };
        req.validate()
            .map_err(|m| ToolError::new("invalid_arguments", m))?;
        let mut resp = None;
        for attempt in 0..4u32 {
            match self.api.submit_job(&req, &plan.idempotency_key).await {
                Ok(r) => {
                    resp = Some(r);
                    break;
                }
                Err(e) if e.is_retryable() && attempt < 3 => {
                    tokio::time::sleep(Duration::from_millis(500 << attempt)).await
                }
                Err(e) => return Err(e.into()),
            }
        }
        let resp = resp.expect("loop returns or sets");
        plan.job_id = Some(resp.job_id.clone());
        self.save_plan(&plan)?;
        Ok(json!({
            "job_id": resp.job_id,
            "plan_id": plan.plan_id,
            "state": resp.state,
            "target": target,
            "uploaded_files": plan.inputs.len(),
            "uploaded_bytes": plan.total_bytes,
            "already_submitted": false,
            "next": "Call compute_wait with this job_id; the job continues if you stop waiting.",
        }))
    }

    // ---- compute_status / wait / cancel -----------------------------------------------------

    async fn status(&self, args: Value) -> ToolResult {
        let a: JobArgs = parse_args(args)?;
        a.check()?;
        let d = self.api.job(&a.job_id).await?;
        Ok(job_view(&d))
    }

    async fn wait(&self, args: Value) -> ToolResult {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {
            job_id: String,
            #[serde(default)]
            timeout_ms: Option<u64>,
        }
        let a: Args = parse_args(args)?;
        JobArgs {
            job_id: a.job_id.clone(),
        }
        .check()?;
        let budget = a.timeout_ms.unwrap_or(WAIT_DEFAULT_MS);
        if budget > WAIT_MAX_MS {
            return Err(ToolError::new(
                "invalid_arguments",
                format!("timeout_ms must be <= {WAIT_MAX_MS}"),
            ));
        }
        let deadline = Instant::now() + Duration::from_millis(budget);
        let mut last: Option<JobDetail> = None;
        let mut cursor: Option<i64> = None;
        let mut unreachable: Option<ToolError>;
        loop {
            // The snapshot is authoritative; events only wake us up.
            match self.api.job(&a.job_id).await {
                Ok(d) => {
                    unreachable = None;
                    if cursor.is_none_or(|c| d.event_cursor - c > 10_000) {
                        cursor = Some(d.event_cursor);
                    }
                    let terminal = d.summary.state.is_terminal();
                    last = Some(d);
                    if terminal {
                        break;
                    }
                }
                Err(e) if e.is_retryable() => unreachable = Some(e.into()),
                Err(e) => return Err(e.into()),
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            if unreachable.is_some() {
                tokio::time::sleep(left.min(Duration::from_secs(1))).await;
                continue;
            }
            let wait_ms = left
                .as_millis()
                .min(ache_domain::limits::LONG_POLL_MS as u128) as i64;
            match self.api.events(cursor.unwrap_or(0), wait_ms).await {
                Ok(page) => cursor = Some(page.next_cursor),
                Err(e) if e.code() == Some(ErrorCode::CursorExpired) => cursor = None,
                Err(e) if e.is_retryable() => {
                    tokio::time::sleep(left.min(Duration::from_secs(1))).await
                }
                Err(e) => return Err(e.into()),
            }
        }
        let terminal = last.as_ref().is_some_and(|d| d.summary.state.is_terminal());
        match (last, unreachable) {
            (Some(d), None) => {
                let mut v = job_view(&d);
                v["timed_out"] = (!terminal).into();
                v["next"] = if terminal {
                    "Call compute_fetch with this job_id.".into()
                } else {
                    "The job is still running; call compute_wait again with the same job_id.".into()
                };
                Ok(v)
            }
            // Never report success while the coordinator is unreachable.
            (last, Some(e)) => Err(e.with(json!({
                "job_id": a.job_id,
                "timed_out": true,
                "last_known_state": last.map(|d| d.summary.state),
                "next": "The job keeps its state on the coordinator; call compute_wait again later.",
            }))),
            (None, None) => Err(ToolError::new("internal", "wait ended without a snapshot")),
        }
    }

    async fn cancel(&self, args: Value) -> ToolResult {
        let a: JobArgs = parse_args(args)?;
        a.check()?;
        let r = self.api.cancel_job(&a.job_id).await?;
        let outcome = match r.state {
            JobState::Cancelled => "cancelled",
            JobState::Succeeded | JobState::Failed => "already_finished",
            _ => "requested",
        };
        Ok(json!({"job_id": a.job_id, "state": r.state, "outcome": outcome}))
    }

    // ---- compute_fetch ----------------------------------------------------------------------

    async fn fetch(&self, args: Value) -> ToolResult {
        let a: JobArgs = parse_args(args)?;
        a.check()?;
        let p = self.policy()?;
        let d = self.api.job(&a.job_id).await?;
        if !d.summary.state.is_terminal() {
            return Err(ToolError::new(
                "not_finished",
                format!(
                    "job is {}; call compute_wait first",
                    d.summary.state.as_str()
                ),
            )
            .with(json!({"state": d.summary.state})));
        }
        let dir = p.output_root.join(&a.job_id);
        match std::fs::symlink_metadata(&dir) {
            Ok(m) if !m.is_dir() || m.file_type().is_symlink() => {
                return Err(ToolError::new(
                    "output_conflict",
                    format!(
                        "{} exists and is not a plain directory",
                        policy::display_path(&dir)
                    ),
                ))
            }
            Ok(_) => {}
            Err(_) => std::fs::create_dir_all(&dir).map_err(local)?,
        }
        let mut entries = Vec::new();
        let mut problems = 0usize;
        for s in &d.shards {
            let mut e = json!({
                "ordinal": s.ordinal,
                "input_name": s.input_name,
                "input_sha256": s.input_digest,
                "state": s.state,
                "result_sha256": s.result_digest,
                "result_bytes": s.result_bytes,
                "result_file": Value::Null,
                "verified": false,
                "error": s.error.as_ref().map(|e| format!("{}: {}", e.code, e.message)),
            });
            if let (Some(digest), Some(bytes)) = (&s.result_digest, s.result_bytes) {
                let file = format!("{:04}.result", s.ordinal);
                let path = dir.join(&file);
                match self
                    .fetch_one(
                        &a.job_id,
                        s.ordinal,
                        digest,
                        bytes,
                        &path,
                        &d.summary.template,
                    )
                    .await
                {
                    Ok(value) => {
                        e["result_file"] = file.into();
                        e["verified"] = true.into();
                        if let Some(v) = value {
                            e["value"] = v.into();
                        }
                    }
                    Err(err) => {
                        problems += 1;
                        e["error"] = format!("{}: {}", err.code, err.message).into();
                    }
                }
            } else if s.state != ache_domain::ShardState::Succeeded {
                problems += 1;
            }
            entries.push(e);
        }
        let complete = problems == 0 && d.summary.state == JobState::Succeeded;
        let manifest = json!({
            "job_id": a.job_id,
            "template": d.summary.template,
            "state": d.summary.state,
            "complete": complete,
            "fetched_at": rfc3339(self.clock.now_ms()),
            "entries": entries,
        });
        let mpath = dir.join("manifest.json");
        write_atomic(
            &mpath,
            &serde_json::to_vec_pretty(&manifest).expect("json"),
            false,
        )
        .map_err(local)?;
        Ok(json!({
            "job_id": a.job_id,
            "state": d.summary.state,
            "complete": complete,
            "problems": problems,
            "dir": policy::display_path(&dir),
            "manifest": policy::display_path(&mpath),
            "entries": manifest["entries"],
            "next": if complete {
                "Read the manifest and the result files to continue the task."
            } else {
                "Some entries have no verified result; see each entry's error."
            },
        }))
    }

    /// Downloads one result unless an identical verified file is already there. Returns the
    /// parsed value for templates with a textual result.
    async fn fetch_one(
        &self,
        job_id: &str,
        ordinal: u32,
        digest: &str,
        bytes: u64,
        path: &Path,
        template: &str,
    ) -> Result<Option<String>, ToolError> {
        if std::fs::symlink_metadata(path).is_ok() {
            // Never overwrite: an existing file must be exactly the published result.
            let (have, len) = policy::hash_file(path).map_err(local)?;
            if have != digest || len != bytes {
                return Err(ToolError::new(
                    "output_conflict",
                    format!(
                        "{} already exists with different content; not overwritten",
                        policy::display_path(path)
                    ),
                ));
            }
        } else {
            let tmp = path.with_extension(format!("part-{}", ache_client::random_hex(4)));
            let got = self
                .api
                .download_result(job_id, ordinal, digest, &tmp)
                .await;
            let got = match got {
                Ok(n) => n,
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(match e {
                        ApiError::Local(m) if m.contains("does not match") => ToolError::new(
                            "result_invalid",
                            format!("downloaded result failed verification: {m}"),
                        ),
                        other => other.into(),
                    });
                }
            };
            if got != bytes {
                let _ = std::fs::remove_file(&tmp);
                return Err(ToolError::new(
                    "result_invalid",
                    format!("result has {got} bytes, coordinator published {bytes}"),
                ));
            }
            // Create-new semantics: refuse if something appeared at the path meanwhile.
            if std::fs::symlink_metadata(path).is_ok() {
                let _ = std::fs::remove_file(&tmp);
                return Err(ToolError::new(
                    "output_conflict",
                    "result file appeared during download; not overwritten",
                ));
            }
            std::fs::rename(&tmp, path).map_err(local)?;
        }
        if template == ache_domain::template::FILE_SHA256_V1 {
            let text = std::fs::read_to_string(path).map_err(local)?;
            let v = text.strip_suffix('\n').unwrap_or("");
            if !ache_domain::is_valid_digest(v) {
                return Err(ToolError::new(
                    "result_invalid",
                    "result is not a SHA-256 hex line",
                ));
            }
            return Ok(Some(v.to_string()));
        }
        Ok(None)
    }

    // ---- plan storage -----------------------------------------------------------------------

    fn plan_path(&self, id: &str) -> PathBuf {
        self.state_dir.join("plans").join(format!("{id}.json"))
    }

    fn save_plan(&self, plan: &StoredPlan) -> Result<(), ToolError> {
        let path = self.plan_path(&plan.plan_id);
        write_atomic(&path, &serde_json::to_vec_pretty(plan).expect("json"), true).map_err(local)
    }

    fn load_plan(&self, id: &str) -> Result<StoredPlan, ToolError> {
        let valid = id.len() == 26
            && id.starts_with("p-")
            && id[2..]
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !valid {
            return Err(ToolError::new("plan_not_found", "unknown plan_id"));
        }
        let bytes = std::fs::read(self.plan_path(id))
            .map_err(|_| ToolError::new("plan_not_found", "unknown plan_id; call compute_plan"))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| ToolError::new("plan_not_found", format!("plan file unreadable: {e}")))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JobArgs {
    job_id: String,
}

impl JobArgs {
    fn check(&self) -> Result<(), ToolError> {
        if ache_domain::is_valid_id(&self.job_id) {
            Ok(())
        } else {
            Err(ToolError::new(
                "invalid_arguments",
                "job_id is not a valid id",
            ))
        }
    }
}

fn parse_args<T: for<'de> Deserialize<'de>>(args: Value) -> Result<T, ToolError> {
    let args = if args.is_null() { json!({}) } else { args };
    serde_json::from_value(args).map_err(|e| ToolError::new("invalid_arguments", e.to_string()))
}

fn local(e: impl std::fmt::Display) -> ToolError {
    ToolError::new("local_error", e.to_string())
}

async fn run_blocking<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ToolError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| ToolError::new("internal", e.to_string()))
}

fn job_view(d: &JobDetail) -> Value {
    let c = &d.summary.counts;
    json!({
        "job_id": d.summary.job_id,
        "template": d.summary.template,
        "state": d.summary.state,
        "terminal": d.summary.state.is_terminal(),
        "progress": {
            "total": c.total(), "queued": c.queued, "running": c.active,
            "succeeded": c.succeeded, "failed": c.failed, "cancelled": c.cancelled,
        },
        "cancel_requested": d.cancel_requested,
        "waiting_reasons": d.waiting_reasons,
        "queue_deadline": d.queue_deadline,
        "shards": d.shards.iter().map(|s| json!({
            "ordinal": s.ordinal,
            "input_name": s.input_name,
            "state": s.state,
            "attempts": s.attempts,
            "error": s.error.as_ref().map(|e| format!("{}: {}", e.code, e.message)),
        })).collect::<Vec<_>>(),
    })
}
