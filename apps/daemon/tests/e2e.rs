//! End-to-end tests: real `ache-d` processes, real mTLS over loopback, separate state
//! directories per device. Timing is shortened through the documented ACHE_TEST_* variables.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use common::*;

fn write_inputs(dir: &Path) -> Vec<(PathBuf, String)> {
    std::fs::create_dir_all(dir).unwrap();
    let mut v = Vec::new();
    let mut big = vec![0u8; 3 * 1024 * 1024 + 17];
    for (i, b) in big.iter_mut().enumerate() {
        *b = (i * 31 % 251) as u8;
    }
    for (name, data) in [
        ("empty.bin", Vec::new()),
        ("文件 ü.txt", "héllo\n".as_bytes().to_vec()),
        ("big.bin", big),
        ("small.txt", b"abc".to_vec()),
    ] {
        let p = dir.join(name);
        std::fs::write(&p, &data).unwrap();
        v.push((p, ache_client::sha256_hex(&data)));
    }
    v
}

#[test]
fn pairing_scheduling_and_verified_results() {
    let root = tempfile::tempdir().unwrap();
    let (a, b, _) = workspace(root.path(), true, Device::new(root.path(), "b"));
    let inputs = write_inputs(&root.path().join("in"));
    let files: Vec<&str> = inputs.iter().map(|(p, _)| p.to_str().unwrap()).collect();

    // Auto placement, submitted from the joined management device.
    let out_dir = root.path().join("out-auto");
    let mut args = vec!["submit"];
    args.extend(files.iter().copied());
    args.extend(["--wait", "--out", out_dir.to_str().unwrap()]);
    let r = b.json(&args);
    assert_eq!(r["state"], "succeeded", "{r:#}");
    let entries = r["manifest"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), inputs.len());
    for (e, (_, digest)) in entries.iter().zip(&inputs) {
        assert_eq!(
            e["value"].as_str().unwrap(),
            digest,
            "result must equal the reference SHA-256"
        );
    }
    // Result files are exactly "<hex>\n" and the manifest is on disk.
    let first = std::fs::read_to_string(out_dir.join("0000.result")).unwrap();
    assert_eq!(first, format!("{}\n", inputs[0].1));
    assert!(out_dir.join("manifest.json").is_file());

    // The owner sees the same job (second management device view).
    let job_id = r["job_id"].as_str().unwrap();
    let seen = a.json(&["job", job_id]);
    assert_eq!(seen["state"], "succeeded");

    // Pinned placement never drifts.
    let b_id = node_id(&a, "node-b");
    let mut args = vec!["submit"];
    args.extend(files.iter().copied());
    args.extend(["--node", "node-b", "--wait"]);
    let r = a.json(&args);
    assert_eq!(r["state"], "succeeded");
    for s in r["detail"]["shards"].as_array().unwrap() {
        assert_eq!(s["node"].as_str().unwrap(), b_id);
    }

    // Pool placement restricted to desk-a.
    let a_id = node_id(&a, "desk-a");
    let r = a.json(&["submit", files[1], files[3], "--pool", "desk-a", "--wait"]);
    for s in r["detail"]["shards"].as_array().unwrap() {
        assert_eq!(s["node"].as_str().unwrap(), a_id);
    }

    // Unknown pinned target is rejected before anything is queued.
    assert_eq!(a.json_err(&["submit", files[3], "--node", "nope"]), "error");
}

#[test]
fn single_writer_and_init_is_not_destructive() {
    let root = tempfile::tempdir().unwrap();
    let (a, _b, _) = workspace(root.path(), true, Device::new(root.path(), "b"));
    let before = a.json(&["status"])["identity"]["workspace_id"].clone();
    // Second init refuses and keeps the workspace.
    assert!(!a.run(&["init", "--name", "again"]).status.success());
    assert_eq!(a.json(&["status"])["identity"]["workspace_id"], before);
    // A second service process for the same state directory is refused.
    assert_eq!(a.json(&["status"])["service_running"], true);
    let out = a.run(&["serve", "--no-worker"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("already running"));

    // A rejected join reports a stable code (the desktop app relies on it) and leaves no state.
    let c = Device::new(root.path(), "c");
    let invite = a.json(&["invite", "--roles", "compute"]);
    let code = invite["invite"].as_str().unwrap().to_string();
    c.json(&["join", &code, "--name", "node-c", "--no-wait"]);
    a.json(&["reject", "node-c"]);
    assert_eq!(c.json_err(&["join", "--resume"]), "enrollment_rejected");
    assert!(!c.home.join("device").exists());
    // The invite was consumed by the rejected request.
    assert_eq!(
        c.json_err(&["join", &code, "--name", "node-c2"]),
        "invite_invalid"
    );
}

#[test]
fn cancel_crash_recovery_and_revocation() {
    let root = tempfile::tempdir().unwrap();
    let b = Device::new(root.path(), "b").with_env("ACHE_TEST_RUNNER_DELAY_MS", "2500");
    let (mut a, mut b, _) = workspace(root.path(), false, b);
    let inputs = write_inputs(&root.path().join("in"));
    let f = |i: usize| inputs[i].0.to_str().unwrap().to_string();

    // --- cancel while running -----------------------------------------------------------
    let job = a.json(&["submit", &f(0), &f(3)]);
    let job_id = job["job_id"].as_str().unwrap().to_string();
    wait_until("shard running", Duration::from_secs(20), || {
        let d = a.json(&["job", &job_id]);
        d["shards"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["state"] == "running" || s["state"] == "leased")
    });
    let c = a.json(&["cancel", &job_id]);
    assert!(
        c["state"] == "cancelling" || c["state"] == "cancelled",
        "{c}"
    );
    wait_until("cancelled", Duration::from_secs(20), || {
        a.json(&["job", &job_id])["state"] == "cancelled"
    });
    // Cancelling again is a no-op on a terminal job.
    assert_eq!(a.json(&["cancel", &job_id])["state"], "cancelled");

    // --- worker crash: lease expires and the shard is retried -----------------------------
    let job = a.json(&["submit", &f(3)]);
    let job_id = job["job_id"].as_str().unwrap().to_string();
    wait_until("running on b", Duration::from_secs(20), || {
        a.json(&["job", &job_id])["shards"][0]["state"] == "running"
    });
    b.kill();
    wait_until("requeued after expiry", Duration::from_secs(20), || {
        let s = &a.json(&["job", &job_id])["shards"][0];
        s["state"] == "queued" && s["error"]["code"] == "lease_expired"
    });
    b.serve();
    wait_until("retried to success", Duration::from_secs(40), || {
        a.json(&["job", &job_id])["state"] == "succeeded"
    });
    let d = a.json(&["job", &job_id]);
    assert_eq!(d["shards"][0]["attempts"], 2);
    assert_eq!(d["shards"][0]["generation"], 2);

    // --- coordinator restart mid-attempt ----------------------------------------------------
    let job = a.json(&["submit", &f(1)]);
    let job_id = job["job_id"].as_str().unwrap().to_string();
    wait_until("running", Duration::from_secs(20), || {
        a.json(&["job", &job_id])["shards"][0]["state"] == "running"
    });
    a.kill();
    std::thread::sleep(Duration::from_millis(500));
    a.serve();
    wait_until(
        "finished after coordinator restart",
        Duration::from_secs(60),
        || {
            a.run(&["--json", "job", &job_id]).status.success()
                && a.json(&["job", &job_id])["state"] == "succeeded"
        },
    );
    let d = a.json(&["job", &job_id]);
    assert_eq!(
        d["shards"][0]["result_digest"].as_str().map(|s| s.len()),
        Some(64)
    );
    assert!(d["shards"][0]["attempts"].as_u64().unwrap() >= 2, "{d:#}");

    // --- local pause: only the node's own machine changes it; work waits with a reason ------
    let b_id = node_id(&a, "node-b");
    b.json(&["worker", "--disable"]);
    wait_until("paused visible", Duration::from_secs(10), || {
        let n = a.json(&["nodes"]);
        n["nodes"][0]["accepting"] == false
    });
    let job = a.json(&["submit", &f(0), "--node", "node-b"]);
    let job_id = job["job_id"].as_str().unwrap().to_string();
    std::thread::sleep(Duration::from_secs(2));
    let d = a.json(&["job", &job_id]);
    assert_eq!(d["state"], "queued");
    let paused = format!("node_paused:{b_id}");
    assert!(
        d["waiting_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == paused.as_str()),
        "{d:#}"
    );
    b.json(&["worker", "--enable"]);
    wait_until("resumed and finished", Duration::from_secs(30), || {
        a.json(&["job", &job_id])["state"] == "succeeded"
    });

    // --- revocation ---------------------------------------------------------------------------
    a.json(&["revoke", "node-b"]);
    assert_eq!(b.json_err(&["nodes"]), "unauthenticated");
    let job = a.json(&["submit", &f(3)]);
    let job_id = job["job_id"].as_str().unwrap().to_string();
    std::thread::sleep(Duration::from_secs(2));
    let d = a.json(&["job", &job_id]);
    assert_eq!(d["state"], "queued");
    assert!(
        d["waiting_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "no_compute_nodes"),
        "{d:#}"
    );
    let devices = a.json(&["devices"]);
    let revoked = devices["principals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == b_id.as_str())
        .unwrap();
    assert!(revoked["revoked_at"].is_string());
}

fn python() -> Option<&'static str> {
    ["python3", "python"].into_iter().find(|p| {
        Command::new(p)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    })
}

#[test]
fn third_party_app_over_mtls_from_python() {
    let Some(py) = python() else {
        eprintln!("SKIP: python not found; A10 cross-language check not run");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let port = free_port();
    let mut a = Device::new(root.path(), "a");
    let listen = format!("127.0.0.1:{port}");
    a.json(&[
        "init", "--name", "apps", "--device", "desk", "--listen", &listen,
    ]);
    a.serve();
    wait_until("node online", Duration::from_secs(20), || {
        a.run(&["--json", "nodes"]).status.success()
            && a.json(&["nodes"])["nodes"][0]["online"] == true
    });
    let inputs = write_inputs(&root.path().join("in"));
    let owner_job = a.json(&["submit", inputs[3].0.to_str().unwrap(), "--wait"]);
    let owner_job_id = owner_job["job_id"].as_str().unwrap().to_string();

    let ident = root.path().join("app-identity");
    let app = a.json(&["app", "my-tool", "--out", ident.to_str().unwrap()]);
    assert!(app["principal_id"].as_str().unwrap().starts_with("app-"));

    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/contracts/api_client.py");
    let out = Command::new(py)
        .arg(script)
        .arg("--identity")
        .arg(&ident)
        .arg("--input")
        .arg(&inputs[2].0)
        .arg("--foreign-job")
        .arg(&owner_job_id)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "python client failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("PASS A10"));

    // The owner can revoke the app; its certificate then stops working.
    a.json(&["revoke", "my-tool"]);
    let out = Command::new(py)
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/contracts/api_client.py"))
        .arg("--identity")
        .arg(&ident)
        .arg("--input")
        .arg(&inputs[2].0)
        .output()
        .unwrap();
    assert!(!out.status.success(), "revoked app must be rejected");
}
