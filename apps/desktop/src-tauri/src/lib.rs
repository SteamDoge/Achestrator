//! Achestrator desktop host.
//!
//! - [`remote`]: coordinator API over mTLS via `ache-client` (nodes, jobs, invites, devices).
//! - [`local`]: local-only operations through the `ache-d --json` CLI (init, join, worker
//!   policy, status, starting the background service). The scheduler is never linked here.
//! - [`commands`]: the typed Tauri commands exposed to the webview.

pub mod commands;
pub mod error;
pub mod local;
pub mod remote;

use std::path::PathBuf;

use serde_json::json;

pub use error::{HostError, HostResult};

pub fn run() {
    let home = ache_client::paths::default_home();
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(commands::AppState::new(home))
        .invoke_handler(tauri::generate_handler![
            commands::host_info,
            commands::local_status,
            commands::init_workspace,
            commands::join_workspace,
            commands::join_resume,
            commands::join_abandon,
            commands::set_worker_policy,
            commands::start_service,
            commands::workspace_info,
            commands::list_nodes,
            commands::create_invite,
            commands::list_enrollments,
            commands::approve_enrollment,
            commands::reject_enrollment,
            commands::list_devices,
            commands::revoke_device,
            commands::list_jobs,
            commands::get_job,
            commands::cancel_job,
            commands::wait_events,
            commands::pick_input_files,
            commands::pick_output_dir,
            commands::submit_job,
            commands::download_results,
        ])
        .run(tauri::generate_context!())
        .expect("error while running the Achestrator desktop app");
}

/// Headless diagnostic (`ache-desktop --self-check`): runs the read-only host operations the
/// UI uses on startup against the configured state directory and reports each result.
pub async fn self_check(home: PathBuf) -> serde_json::Value {
    fn res<T: serde::Serialize>(r: HostResult<T>) -> serde_json::Value {
        match r {
            Ok(v) => json!({"ok": v}),
            Err(e) => json!({"error": e}),
        }
    }
    let state = commands::AppState::new(home);
    let host = commands::host_info_of(&state);
    let status = match local::AcheD::locate(state.remote.home()) {
        Ok(d) => d.status().await,
        Err(e) => Err(e),
    };
    json!({
        "host_info": host,
        "local_status": res(status),
        "workspace_info": res(state.remote.info().await),
        "list_nodes": res(state.remote.nodes().await),
        "list_jobs": res(state.remote.jobs(20).await),
        "list_devices": res(state.remote.devices().await),
        "list_enrollments": res(state.remote.enrollments().await),
    })
}
