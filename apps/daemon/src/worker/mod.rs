//! Worker role: heartbeats, pulls leases, executes them in runner processes and reports back.
//!
//! The worker only ever connects out to the coordinator. Local contribution policy lives in
//! `<home>/device/worker.json` and can only be changed on this machine.

pub mod runner;

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ache_client::api::ApiError;
use ache_client::paths::{write_atomic, Layout};
use ache_client::ApiClient;
use ache_domain::api::*;
use ache_domain::ErrorCode;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::sync::{Notify, RwLock};
use tokio_util::sync::CancellationToken;

/// `<home>/device/worker.json`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerPolicy {
    /// Accept new work. Turning this off does not stop attempts already running.
    pub enabled: bool,
    /// Concurrent attempts this machine commits to.
    pub slots: u32,
}

impl Default for WorkerPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            slots: 1,
        }
    }
}

impl WorkerPolicy {
    pub fn load(layout: &Layout) -> Self {
        std::fs::read(layout.worker_policy())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }
    pub fn save(&self, layout: &Layout) -> anyhow::Result<()> {
        write_atomic(
            &layout.worker_policy(),
            &serde_json::to_vec_pretty(self)?,
            false,
        )?;
        Ok(())
    }
}

/// Timing knobs (tests shorten them).
#[derive(Debug, Clone)]
pub struct WorkerTiming {
    pub heartbeat: Duration,
    pub claim_wait_ms: i64,
}

impl Default for WorkerTiming {
    fn default() -> Self {
        Self {
            heartbeat: Duration::from_millis(ache_domain::limits::HEARTBEAT_INTERVAL_MS as u64),
            claim_wait_ms: ache_domain::limits::LONG_POLL_MS,
        }
    }
}

/// The current API client; swapped after certificate renewal.
pub type ClientHandle = Arc<RwLock<Arc<ApiClient>>>;

struct Ctx {
    layout: Layout,
    client: ClientHandle,
    runner_exe: PathBuf,
    active: AtomicU32,
    slot_freed: Notify,
    heartbeat_now: Notify,
    stop: CancellationToken,
    timing: WorkerTiming,
}

pub async fn run(
    layout: Layout,
    client: ClientHandle,
    runner_exe: PathBuf,
    timing: WorkerTiming,
    stop: CancellationToken,
) {
    let attempts_dir = layout.worker_dir().join("attempts");
    // Leftover scratch from a previous run belongs to attempts the coordinator has released.
    let _ = std::fs::remove_dir_all(&attempts_dir);
    let _ = std::fs::create_dir_all(&attempts_dir);
    let ctx = Arc::new(Ctx {
        layout,
        client,
        runner_exe,
        active: AtomicU32::new(0),
        slot_freed: Notify::new(),
        heartbeat_now: Notify::new(),
        stop,
        timing,
    });
    let hb = tokio::spawn(heartbeat_loop(ctx.clone()));
    dispatch_loop(ctx.clone()).await;
    // Wait for in-flight attempts to report back after stop.
    for _ in 0..100 {
        if ctx.active.load(Ordering::SeqCst) == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    hb.abort();
}

async fn client(ctx: &Ctx) -> Arc<ApiClient> {
    ctx.client.read().await.clone()
}

async fn heartbeat_loop(ctx: Arc<Ctx>) {
    let boot_id = ache_client::random_hex(8);
    let mut seq: u64 = 0;
    loop {
        let policy = WorkerPolicy::load(&ctx.layout);
        seq += 1;
        let now = crate::clock::Clock::now_ms(&crate::clock::SystemClock);
        let caps =
            crate::sys::capabilities(&ctx.layout.worker_dir(), ache_domain::template::ids(), now);
        let req = HeartbeatRequest {
            boot_id: boot_id.clone(),
            seq,
            accepting: policy.enabled,
            slots: policy.slots,
            active: ctx.active.load(Ordering::SeqCst),
            capabilities: caps,
        };
        if let Err(e) = client(&ctx).await.heartbeat(&req).await {
            tracing::warn!(error = %e, "heartbeat failed");
        }
        // Sleep until the next interval, but report a local policy change (pause, slots)
        // within a second even while a claim long-poll is pending: the coordinator checks
        // `accepting` on every claim pass.
        let next = Instant::now() + ctx.timing.heartbeat;
        loop {
            let step = next
                .saturating_duration_since(Instant::now())
                .min(Duration::from_secs(1));
            if step.is_zero() {
                break;
            }
            tokio::select! {
                _ = ctx.stop.cancelled() => return,
                _ = ctx.heartbeat_now.notified() => break,
                _ = tokio::time::sleep(step) => {}
            }
            if WorkerPolicy::load(&ctx.layout) != policy {
                break;
            }
        }
    }
}

async fn dispatch_loop(ctx: Arc<Ctx>) {
    let mut last_policy = WorkerPolicy::load(&ctx.layout);
    let mut backoff = Duration::from_millis(500);
    // Give the first heartbeat a moment to register capabilities.
    tokio::time::sleep(Duration::from_millis(300)).await;
    loop {
        if ctx.stop.is_cancelled() {
            return;
        }
        let policy = WorkerPolicy::load(&ctx.layout);
        if policy != last_policy {
            ctx.heartbeat_now.notify_one();
            last_policy = policy.clone();
        }
        if !policy.enabled || ctx.active.load(Ordering::SeqCst) >= policy.slots {
            tokio::select! {
                _ = ctx.stop.cancelled() => return,
                _ = ctx.slot_freed.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
            continue;
        }
        let req = ClaimRequest {
            request_id: ache_client::random_id("r"),
            templates: ache_domain::template::ids(),
            wait_ms: Some(ctx.timing.claim_wait_ms),
        };
        let res = tokio::select! {
            _ = ctx.stop.cancelled() => return,
            r = claim_with_replay(&ctx, &req) => r,
        };
        match res {
            Ok(Some(lease)) => {
                backoff = Duration::from_millis(500);
                ctx.active.fetch_add(1, Ordering::SeqCst);
                ctx.heartbeat_now.notify_one();
                let c = ctx.clone();
                tokio::spawn(async move {
                    run_attempt(&c, lease).await;
                    c.active.fetch_sub(1, Ordering::SeqCst);
                    c.slot_freed.notify_one();
                    c.heartbeat_now.notify_one();
                });
            }
            Ok(None) => backoff = Duration::from_millis(500),
            Err(e) => {
                match e.code() {
                    Some(ErrorCode::Conflict) => ctx.heartbeat_now.notify_one(),
                    Some(ErrorCode::Unauthenticated) => {
                        tracing::error!(
                            "coordinator rejected this device's identity (revoked or expired)"
                        );
                        backoff = Duration::from_secs(30);
                    }
                    _ => tracing::warn!(error = %e, "claim failed"),
                }
                tokio::select! {
                    _ = ctx.stop.cancelled() => return,
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}

/// Retries a claim with the same request id after transport errors, so a lost response
/// replays the same lease instead of leaking it until expiry.
async fn claim_with_replay(ctx: &Ctx, req: &ClaimRequest) -> Result<Option<Lease>, ApiError> {
    let mut last = None;
    for i in 0..3 {
        match client(ctx).await.claim(req).await {
            Ok(r) => return Ok(r),
            Err(e @ ApiError::Unreachable(_)) => {
                last = Some(e);
                tokio::time::sleep(Duration::from_millis(500 * (i + 1))).await;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last.expect("at least one attempt"))
}

enum Outcome {
    Done {
        digest: String,
        bytes: u64,
    },
    Fail {
        code: &'static str,
        message: String,
        retryable: bool,
    },
    Cancelled,
    /// Lease lost; do not publish anything.
    Lost,
    Shutdown,
}

async fn run_attempt(ctx: &Arc<Ctx>, lease: Lease) {
    let dir = ctx
        .layout
        .worker_dir()
        .join("attempts")
        .join(&lease.attempt_id);
    let cancel = CancellationToken::new();
    let lost = CancellationToken::new();
    let running = Arc::new(AtomicBool::new(false));
    let renew_now = Arc::new(Notify::new());
    let renewer = tokio::spawn(renew_loop(
        ctx.clone(),
        lease.clone(),
        running.clone(),
        renew_now.clone(),
        cancel.clone(),
        lost.clone(),
    ));
    tracing::info!(job = %lease.job_id, ordinal = lease.ordinal, attempt = %lease.attempt_id, "attempt started");
    let outcome = execute(ctx, &lease, &dir, &running, &renew_now, &cancel, &lost).await;
    renewer.abort();
    let c = client(ctx).await;
    let report = match &outcome {
        Outcome::Done { digest, bytes } => {
            let req = CompleteRequest {
                proof: lease.proof(),
                result_digest: digest.clone(),
                result_bytes: *bytes,
            };
            retry(|| c.complete(&lease.attempt_id, &req)).await.map(|r| {
                tracing::info!(job = %lease.job_id, ordinal = lease.ordinal, shard = ?r.shard_state, "attempt completed");
            })
        }
        Outcome::Fail {
            code,
            message,
            retryable,
        } => {
            tracing::warn!(job = %lease.job_id, ordinal = lease.ordinal, code, %message, "attempt failed");
            let req = FailRequest {
                proof: lease.proof(),
                code: code.to_string(),
                message: message.clone(),
                retryable: *retryable,
            };
            retry(|| c.fail(&lease.attempt_id, &req)).await.map(|_| ())
        }
        Outcome::Cancelled => {
            let req = FailRequest {
                proof: lease.proof(),
                code: "cancelled".into(),
                message: "stopped on request".into(),
                retryable: false,
            };
            retry(|| c.fail(&lease.attempt_id, &req)).await.map(|_| ())
        }
        Outcome::Shutdown => {
            let req = FailRequest {
                proof: lease.proof(),
                code: "worker_shutdown".into(),
                message: "worker service stopped".into(),
                retryable: true,
            };
            retry(|| c.fail(&lease.attempt_id, &req)).await.map(|_| ())
        }
        Outcome::Lost => {
            tracing::warn!(job = %lease.job_id, ordinal = lease.ordinal, "lease lost; result discarded");
            Ok(())
        }
    };
    if let Err(e) = report {
        tracing::warn!(error = %e, attempt = %lease.attempt_id, "could not report attempt outcome; coordinator will expire the lease");
    }
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

async fn retry<T, F, Fut>(mut f: F) -> Result<T, ApiError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, ApiError>>,
{
    let mut delay = Duration::from_millis(500);
    let mut last = None;
    for _ in 0..5 {
        match f().await {
            Ok(v) => return Ok(v),
            Err(e) if e.is_retryable() => {
                last = Some(e);
                tokio::time::sleep(delay).await;
                delay *= 2;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last.expect("attempted"))
}

/// Renews the lease; signals `cancel` when the job is cancelled and `lost` when the lease can
/// no longer be held. Uses a local monotonic deadline: if renewals keep failing, stop before
/// the coordinator could have reassigned the work.
async fn renew_loop(
    ctx: Arc<Ctx>,
    lease: Lease,
    running: Arc<AtomicBool>,
    renew_now: Arc<Notify>,
    cancel: CancellationToken,
    lost: CancellationToken,
) {
    let margin = |ttl_ms: i64| Duration::from_millis((ttl_ms / 5).clamp(1_000, 10_000) as u64);
    let mut ttl_ms = lease.ttl_ms.max(1);
    let mut deadline = Instant::now() + Duration::from_millis(ttl_ms as u64) - margin(ttl_ms);
    loop {
        let interval = Duration::from_millis(
            (ttl_ms / 3).clamp(200, ache_domain::limits::LEASE_RENEW_INTERVAL_MS) as u64,
        );
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = renew_now.notified() => {}
        }
        let sent = Instant::now();
        let req = RenewRequest {
            proof: lease.proof(),
            running: running.load(Ordering::SeqCst),
        };
        match client(&ctx).await.renew(&lease.attempt_id, &req).await {
            Ok(r) => {
                ttl_ms = r.ttl_ms.max(1);
                // Count the round trip against the granted time.
                deadline = sent + Duration::from_millis(ttl_ms as u64)
                    - margin(ttl_ms).min(Duration::from_millis(ttl_ms as u64));
                if r.cancel {
                    cancel.cancel();
                }
            }
            Err(e) if e.is_retryable() => {
                tracing::warn!(error = %e, "lease renewal failed; retrying");
            }
            Err(e) => {
                tracing::warn!(error = %e, attempt = %lease.attempt_id, "lease rejected");
                lost.cancel();
                return;
            }
        }
        if Instant::now() >= deadline {
            tracing::warn!(attempt = %lease.attempt_id, "lease could not be renewed in time");
            lost.cancel();
            return;
        }
    }
}

async fn execute(
    ctx: &Arc<Ctx>,
    lease: &Lease,
    dir: &Path,
    running: &AtomicBool,
    renew_now: &Notify,
    cancel: &CancellationToken,
    lost: &CancellationToken,
) -> Outcome {
    let Some(spec) = ache_domain::template::lookup(&lease.template) else {
        return Outcome::Fail {
            code: "template_unsupported",
            message: format!("template {} is not installed on this node", lease.template),
            retryable: false,
        };
    };
    if lease.input_bytes > spec.max_input_bytes {
        return Outcome::Fail {
            code: "input_too_large",
            message: "input exceeds the template limit".into(),
            retryable: false,
        };
    }
    // Local admission: refuse when scratch space cannot hold the input.
    if let Some(free) = crate::sys::free_space(&ctx.layout.worker_dir()) {
        if free < lease.input_bytes + 64 * 1024 * 1024 {
            return Outcome::Fail {
                code: "insufficient_scratch",
                message: "not enough free disk space on this node".into(),
                retryable: true,
            };
        }
    }
    if let Err(e) = tokio::fs::create_dir_all(dir).await {
        return Outcome::Fail {
            code: "scratch_io",
            message: e.to_string(),
            retryable: true,
        };
    }
    let input = dir.join("input");
    let output = dir.join("output");
    let c = client(ctx).await;
    let download = tokio::select! {
        r = c.lease_input(lease, &input) => r,
        _ = cancel.cancelled() => return Outcome::Cancelled,
        _ = lost.cancelled() => return Outcome::Lost,
        _ = ctx.stop.cancelled() => return Outcome::Shutdown,
    };
    if let Err(e) = download {
        return match e.code() {
            Some(ErrorCode::LeaseStale) => Outcome::Lost,
            _ => Outcome::Fail {
                code: "input_transfer",
                message: e.to_string(),
                retryable: true,
            },
        };
    }

    let mut child = match spawn_runner(&ctx.runner_exe, &lease.template, &input, &output, dir) {
        Ok(c) => c,
        Err(e) => {
            return Outcome::Fail {
                code: "runner_spawn",
                message: e.to_string(),
                retryable: true,
            }
        }
    };
    running.store(true, Ordering::SeqCst);
    renew_now.notify_one();
    let mut stderr = child.stderr().take();
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(s) = stderr.as_mut() {
            let _ = s.take(4096).read_to_end(&mut buf).await;
        }
        String::from_utf8_lossy(&buf).trim().to_string()
    });
    let timeout = Duration::from_secs(lease.run_timeout_s);
    let status = tokio::select! {
        s = child.wait() => Some(s),
        _ = cancel.cancelled() => None,
        _ = lost.cancelled() => None,
        _ = ctx.stop.cancelled() => None,
        _ = tokio::time::sleep(timeout) => None,
    };
    let Some(status) = status else {
        // Kill the whole process tree, then classify why.
        let _ = Box::into_pin(child.kill()).await;
        return if cancel.is_cancelled() {
            Outcome::Cancelled
        } else if lost.is_cancelled() {
            Outcome::Lost
        } else if ctx.stop.is_cancelled() {
            Outcome::Shutdown
        } else {
            Outcome::Fail {
                code: "run_timeout",
                message: format!("runner exceeded {} s", lease.run_timeout_s),
                retryable: true,
            }
        };
    };
    let stderr = stderr_task.await.unwrap_or_default();
    match status {
        Ok(s) if s.success() => {}
        Ok(s) => {
            let code = s.code().unwrap_or(-1);
            return Outcome::Fail {
                code: if code == runner::EXIT_BAD_REQUEST {
                    "invalid_request"
                } else {
                    "runner_failed"
                },
                message: format!("exit {code}: {stderr}"),
                retryable: code != runner::EXIT_BAD_REQUEST,
            };
        }
        Err(e) => {
            return Outcome::Fail {
                code: "runner_wait",
                message: e.to_string(),
                retryable: true,
            }
        }
    }
    if lost.is_cancelled() {
        return Outcome::Lost;
    }
    let size = tokio::fs::metadata(&output)
        .await
        .map(|m| m.len())
        .unwrap_or(u64::MAX);
    if size > spec.max_output_bytes {
        return Outcome::Fail {
            code: "output_too_large",
            message: format!("output exceeds {} bytes", spec.max_output_bytes),
            retryable: false,
        };
    }
    let upload = tokio::select! {
        r = c.lease_output(lease, &output) => r,
        _ = lost.cancelled() => return Outcome::Lost,
        _ = cancel.cancelled() => return Outcome::Cancelled,
    };
    match upload {
        Ok(receipt) => Outcome::Done {
            digest: receipt.digest,
            bytes: receipt.size,
        },
        Err(e) if e.code() == Some(ErrorCode::LeaseStale) => Outcome::Lost,
        Err(e) => Outcome::Fail {
            code: "output_transfer",
            message: e.to_string(),
            retryable: true,
        },
    }
}

fn spawn_runner(
    exe: &Path,
    template: &str,
    input: &Path,
    output: &Path,
    dir: &Path,
) -> std::io::Result<Box<dyn process_wrap::tokio::ChildWrapper>> {
    use process_wrap::tokio::*;
    let mut cmd = CommandWrap::with_new(exe, |c| {
        c.arg("runner")
            .arg(template)
            .arg(input)
            .arg(output)
            .current_dir(dir)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        if let Some(root) = std::env::var_os("SystemRoot") {
            c.env("SystemRoot", root);
        }
        if let Some(v) = std::env::var_os("ACHE_TEST_RUNNER_DELAY_MS") {
            c.env("ACHE_TEST_RUNNER_DELAY_MS", v);
        }
    });
    #[cfg(windows)]
    cmd.wrap(JobObject);
    #[cfg(unix)]
    cmd.wrap(ProcessGroup::leader());
    cmd.wrap(KillOnDrop);
    cmd.spawn()
}
