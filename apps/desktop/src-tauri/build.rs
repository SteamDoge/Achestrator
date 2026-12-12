// Declares every app command so Tauri generates one `allow-<command>` permission per command;
// only the permissions listed in `capabilities/default.json` are callable from the webview.
fn main() {
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "host_info",
            "local_status",
            "init_workspace",
            "join_workspace",
            "join_resume",
            "join_abandon",
            "set_worker_policy",
            "start_service",
            "workspace_info",
            "list_nodes",
            "create_invite",
            "list_enrollments",
            "approve_enrollment",
            "reject_enrollment",
            "list_devices",
            "revoke_device",
            "list_jobs",
            "get_job",
            "cancel_job",
            "wait_events",
            "pick_input_files",
            "pick_output_dir",
            "submit_job",
            "download_results",
        ]),
    ))
    .expect("tauri-build failed");
}
