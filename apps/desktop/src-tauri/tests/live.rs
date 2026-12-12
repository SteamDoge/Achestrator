//! End-to-end check of the host layer against a REAL workspace (no mocks).
//!
//! Skipped unless `ACHE_LIVE_HOME` points at a state directory whose `ache-d serve` is running
//! with a compute-enabled device, and `ACHE_D_BIN` (or PATH) finds `ache-d`:
//!
//! ```text
//! ache-d --home <tmp> init --name Demo --device desk --listen 127.0.0.1:17543
//! ache-d --home <tmp> serve &
//! ACHE_LIVE_HOME=<tmp> ACHE_D_BIN=target/debug/ache-d.exe cargo test -p ache-desktop --test live
//! ```

use std::path::PathBuf;
use std::time::{Duration, Instant};

use ache_desktop::local::AcheD;
use ache_desktop::remote::{NewJobRequest, Remote, UploadPhase};
use ache_domain::{JobState, Placement};

fn live_home() -> Option<PathBuf> {
    std::env::var_os("ACHE_LIVE_HOME").map(PathBuf::from)
}

#[tokio::test]
async fn host_commands_against_running_workspace() {
    let Some(home) = live_home() else {
        eprintln!("ACHE_LIVE_HOME not set; skipping live test");
        return;
    };

    // Local side through `ache-d --json`.
    let d = AcheD::locate(&home).expect("ache-d");
    let mut status = d.status().await.expect("status");
    let identity = status.identity.clone().expect("workspace identity");
    if !status.service_running {
        // Same path as the "Start service" button: a detached `ache-d serve`.
        let pid = d.spawn_service().expect("spawn service");
        eprintln!("started ache-d serve pid {pid}");
        let started = Instant::now();
        while !(status.service_running && status.coordinator_reachable) {
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "service did not start"
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
            status = d.status().await.expect("status");
        }
    }
    assert!(
        status.coordinator_reachable,
        "{:?}",
        status.coordinator_error
    );
    let policy = d.worker(None, None).await.expect("worker policy");
    assert!(policy.slots >= 1);

    // Remote side through ache-client.
    let r = Remote::new(home.clone());
    let info = r.info().await.expect("info");
    assert_eq!(info.workspace_id, identity.workspace_id);
    let devices = r.devices().await.expect("devices");
    assert!(devices
        .principals
        .iter()
        .any(|p| p.id == identity.device_id));
    let invite = r
        .create_invite(&["manage".into(), "compute".into()], Some(600))
        .await
        .expect("invite");
    assert!(invite.invite.starts_with("ache1:"));
    r.enrollments().await.expect("enrollments");

    // Wait for this device's worker heartbeat.
    let started = Instant::now();
    loop {
        let nodes = r.nodes().await.expect("nodes");
        if nodes
            .nodes
            .iter()
            .any(|n| n.id == identity.device_id && n.online)
        {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(40),
            "node never came online"
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    // Submit two files (plus a duplicate) pinned to this node, with progress reports.
    let dir =
        std::env::temp_dir().join(format!("ache-desktop-live-{}", ache_client::random_hex(4)));
    std::fs::create_dir_all(&dir).unwrap();
    let a = dir.join("a.txt");
    let b = dir.join("b.txt");
    let dup = dir.join("a-copy.txt");
    std::fs::write(&a, b"hello\n").unwrap();
    std::fs::write(&b, b"world\n").unwrap();
    std::fs::write(&dup, b"hello\n").unwrap();
    let req = NewJobRequest {
        files: [&a, &b, &dup]
            .iter()
            .map(|p| p.display().to_string())
            .collect(),
        placement: Placement::Pinned {
            node: identity.device_id.clone(),
        },
        idempotency_key: ache_client::random_hex(16),
        queue_ttl_s: Some(600),
        run_timeout_s: Some(60),
    };
    let mut phases = Vec::new();
    let out = r
        .submit(&req, |p| phases.push(p.phase))
        .await
        .expect("submit");
    assert_eq!(out.input_count, 2);
    assert_eq!(out.skipped_duplicates, 1);
    assert!(phases.contains(&UploadPhase::Uploading) && phases.contains(&UploadPhase::Skipped));

    // Same key + same body = same job (no duplicate).
    let again = r.submit(&req, |_| {}).await.expect("resubmit");
    assert_eq!(again.job_id, out.job_id);

    // Follow events until the job is terminal; the snapshot is the truth.
    let mut detail = r.job(&out.job_id).await.expect("job");
    let mut cursor = detail.event_cursor;
    let started = Instant::now();
    while !detail.summary.state.is_terminal() {
        assert!(
            started.elapsed() < Duration::from_secs(90),
            "job did not finish"
        );
        if let Ok(page) = r.events(cursor, 5_000).await {
            cursor = page.next_cursor;
        }
        detail = r.job(&out.job_id).await.expect("job");
    }
    assert_eq!(detail.summary.state, JobState::Succeeded);
    let listed = r.jobs(20).await.expect("jobs");
    assert!(listed.jobs.iter().any(|j| j.job_id == out.job_id));

    // Download results + manifest like `ache-d fetch`.
    let out_dir = dir.join("out");
    let m = r.download(&out.job_id, &out_dir).await.expect("download");
    assert_eq!(m.entries.len(), 2);
    let hello = m
        .entries
        .iter()
        .find(|e| e.input_name.as_deref() == Some("a.txt"))
        .unwrap();
    assert_eq!(
        hello.value.as_deref(),
        Some(ache_client::sha256_hex(b"hello\n").as_str())
    );
    assert!(out_dir.join("manifest.json").is_file());
    let _ = std::fs::remove_dir_all(&dir);
}
