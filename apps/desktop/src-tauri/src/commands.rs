//! Typed Tauri commands. Each is a thin wrapper over [`crate::remote`] (coordinator API) or
//! [`crate::local`] (`ache-d --json`); the webview never gets a shell, filesystem or network
//! capability of its own.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use ache_client::identity::IdentityMeta;
use ache_domain::api::*;
use serde::Serialize;
use tauri::ipc::Channel;
use tauri::{State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;

use crate::error::{HostError, HostResult};
use crate::local::{AcheD, InitRequest, JoinResult, LocalStatus, WorkerPolicyView};
use crate::remote::{
    describe_files, EnrollmentItem, Manifest, NewJobRequest, PickedFile, Remote, SubmitOutcome,
    UploadProgress,
};

pub struct AppState {
    pub remote: Remote,
    /// Idempotency keys with a submission in flight; a second click with the same key is
    /// refused instead of uploading twice.
    submitting: Mutex<HashSet<String>>,
}

impl AppState {
    pub fn new(home: PathBuf) -> Self {
        Self {
            remote: Remote::new(home),
            submitting: Mutex::new(HashSet::new()),
        }
    }

    fn ache_d(&self) -> HostResult<AcheD> {
        AcheD::locate(self.remote.home())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HostInfo {
    pub home: String,
    pub ache_d: Option<String>,
    pub enrolled: bool,
    pub app_version: String,
    pub os: String,
}

pub fn host_info_of(state: &AppState) -> HostInfo {
    HostInfo {
        home: state.remote.home().display().to_string(),
        ache_d: crate::local::locate_ache_d().map(|p| p.display().to_string()),
        enrolled: state.remote.enrolled(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
    }
}

// ---- local (ache-d) ---------------------------------------------------------------------------

#[tauri::command]
pub fn host_info(state: State<'_, AppState>) -> HostInfo {
    host_info_of(&state)
}

#[tauri::command]
pub async fn local_status(state: State<'_, AppState>) -> HostResult<LocalStatus> {
    state.ache_d()?.status().await
}

#[tauri::command]
pub async fn init_workspace(
    state: State<'_, AppState>,
    req: InitRequest,
) -> HostResult<IdentityMeta> {
    check_name(&req.workspace_name)?;
    check_name(&req.device_name)?;
    state.ache_d()?.init(&req).await
}

#[tauri::command]
pub async fn join_workspace(
    state: State<'_, AppState>,
    invite: String,
    device_name: String,
) -> HostResult<JoinResult> {
    check_name(&device_name)?;
    if invite.trim().is_empty() || invite.len() > 4096 {
        return Err(HostError::new("invalid_request", "invalid invite code"));
    }
    state.ache_d()?.join(&invite, &device_name).await
}

#[tauri::command]
pub async fn join_resume(state: State<'_, AppState>) -> HostResult<JoinResult> {
    state.ache_d()?.join_resume().await
}

#[tauri::command]
pub async fn join_abandon(state: State<'_, AppState>) -> HostResult<()> {
    state.ache_d()?.join_abandon().await
}

#[tauri::command]
pub async fn set_worker_policy(
    state: State<'_, AppState>,
    enabled: Option<bool>,
    slots: Option<u32>,
) -> HostResult<WorkerPolicyView> {
    if let Some(s) = slots {
        if s == 0 || s > 256 {
            return Err(HostError::new("invalid_request", "slots must be 1..=256"));
        }
    }
    state.ache_d()?.worker(enabled, slots).await
}

/// Starts `ache-d serve` unless it already runs, then waits briefly for it to take the service
/// lock. Returns the fresh status.
#[tauri::command]
pub async fn start_service(state: State<'_, AppState>) -> HostResult<LocalStatus> {
    let d = state.ache_d()?;
    let mut status = d.status().await?;
    if status.service_running {
        return Ok(status);
    }
    d.spawn_service()?;
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        status = d.status().await?;
        if status.service_running {
            break;
        }
    }
    Ok(status)
}

fn check_name(s: &str) -> HostResult<()> {
    if ache_domain::is_valid_display_name(s) {
        Ok(())
    } else {
        Err(HostError::new(
            "invalid_name",
            "names must be 1-64 characters without leading/trailing spaces or control characters",
        ))
    }
}

// ---- coordinator ------------------------------------------------------------------------------

#[tauri::command]
pub async fn workspace_info(state: State<'_, AppState>) -> HostResult<InfoResponse> {
    state.remote.info().await
}

#[tauri::command]
pub async fn list_nodes(state: State<'_, AppState>) -> HostResult<NodeList> {
    state.remote.nodes().await
}

#[tauri::command]
pub async fn create_invite(
    state: State<'_, AppState>,
    roles: Vec<String>,
    ttl_s: Option<i64>,
) -> HostResult<CreateInviteResponse> {
    state.remote.create_invite(&roles, ttl_s).await
}

#[tauri::command]
pub async fn list_enrollments(state: State<'_, AppState>) -> HostResult<Vec<EnrollmentItem>> {
    state.remote.enrollments().await
}

#[tauri::command]
pub async fn approve_enrollment(
    state: State<'_, AppState>,
    enrollment_id: String,
) -> HostResult<EnrollmentItem> {
    state.remote.approve(&enrollment_id).await
}

#[tauri::command]
pub async fn reject_enrollment(
    state: State<'_, AppState>,
    enrollment_id: String,
) -> HostResult<EnrollmentItem> {
    state.remote.reject(&enrollment_id).await
}

#[tauri::command]
pub async fn list_devices(state: State<'_, AppState>) -> HostResult<PrincipalList> {
    state.remote.devices().await
}

#[tauri::command]
pub async fn revoke_device(
    state: State<'_, AppState>,
    principal_id: String,
) -> HostResult<PrincipalView> {
    state.remote.revoke(&principal_id).await
}

#[tauri::command]
pub async fn list_jobs(state: State<'_, AppState>, limit: Option<u32>) -> HostResult<JobList> {
    state.remote.jobs(limit.unwrap_or(50)).await
}

#[tauri::command]
pub async fn get_job(state: State<'_, AppState>, job_id: String) -> HostResult<JobDetail> {
    state.remote.job(&job_id).await
}

#[tauri::command]
pub async fn cancel_job(state: State<'_, AppState>, job_id: String) -> HostResult<CancelResponse> {
    state.remote.cancel(&job_id).await
}

/// Long-polls workspace events after `after` for up to `wait_ms`; the UI refetches snapshots
/// when anything arrives.
#[tauri::command]
pub async fn wait_events(
    state: State<'_, AppState>,
    after: i64,
    wait_ms: i64,
) -> HostResult<EventPage> {
    state.remote.events(after, wait_ms).await
}

#[tauri::command]
pub async fn pick_input_files(window: WebviewWindow) -> HostResult<Vec<PickedFile>> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    window
        .dialog()
        .file()
        .set_parent(&window)
        .pick_files(move |paths| {
            let _ = tx.send(paths);
        });
    let picked = rx
        .await
        .map_err(|_| HostError::new("cancelled", "dialog closed"))?;
    let paths = picked
        .unwrap_or_default()
        .into_iter()
        .filter_map(|p| p.into_path().ok())
        .collect();
    Ok(describe_files(paths))
}

#[tauri::command]
pub async fn pick_output_dir(window: WebviewWindow) -> HostResult<Option<String>> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    window
        .dialog()
        .file()
        .set_parent(&window)
        .pick_folder(move |dir| {
            let _ = tx.send(dir);
        });
    let picked = rx
        .await
        .map_err(|_| HostError::new("cancelled", "dialog closed"))?;
    Ok(picked
        .and_then(|p| p.into_path().ok())
        .map(|p| p.display().to_string()))
}

#[tauri::command]
pub async fn submit_job(
    state: State<'_, AppState>,
    req: NewJobRequest,
    on_progress: Channel<UploadProgress>,
) -> HostResult<SubmitOutcome> {
    let key = req.idempotency_key.clone();
    {
        let mut inflight = state.submitting.lock().unwrap_or_else(|p| p.into_inner());
        if !inflight.insert(key.clone()) {
            return Err(HostError::new(
                "conflict",
                "this submission is already in progress",
            ));
        }
    }
    let result = state
        .remote
        .submit(&req, |p| {
            let _ = on_progress.send(p);
        })
        .await;
    state
        .submitting
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .remove(&key);
    result
}

#[tauri::command]
pub async fn download_results(
    state: State<'_, AppState>,
    job_id: String,
    dir: String,
) -> HostResult<Manifest> {
    let dir = PathBuf::from(dir);
    if !dir.is_absolute() {
        return Err(HostError::new("invalid_request", "choose an output folder"));
    }
    state.remote.download(&job_id, &dir).await
}
