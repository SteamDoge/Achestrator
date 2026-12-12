//! T11 acceptance (A13, A14): `ache-d mcp` driven over real stdio JSON-RPC by a minimal
//! protocol client, against a real coordinator and a separate worker process, using an
//! independent `app` identity and an owner policy in a temporary workspace.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use common::*;
use serde_json::{json, Value};

/// Minimal MCP stdio client: newline-delimited JSON-RPC, legacy initialize handshake.
struct Mcp {
    child: Child,
    stdin: ChildStdin,
    lines: mpsc::Receiver<String>,
    next_id: i64,
}

impl Mcp {
    fn start(app: &Path, policy: &Path, state: &Path) -> Self {
        let mut child = Command::new(bin())
            .args(["mcp", "--app"])
            .arg(app)
            .arg("--policy")
            .arg(policy)
            .arg("--state")
            .arg(state)
            .env_remove("ACHE_HOME")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn ache-d mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let mut m = Self {
            child,
            stdin,
            lines: rx,
            next_id: 1,
        };
        let init = m.request(
            "initialize",
            json!({"protocolVersion": "2025-11-25", "capabilities": {},
                   "clientInfo": {"name": "t11-test", "version": "0"}}),
        );
        assert_eq!(init["result"]["protocolVersion"], "2025-11-25");
        assert!(init["result"]["capabilities"]["tools"].is_object());
        m.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        m
    }

    fn send(&mut self, msg: Value) {
        let mut line = serde_json::to_vec(&msg).unwrap();
        line.push(b'\n');
        self.stdin.write_all(&line).unwrap();
        self.stdin.flush().unwrap();
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        loop {
            let line = self
                .lines
                .recv_timeout(Duration::from_secs(90))
                .unwrap_or_else(|_| panic!("no response to {method}"));
            let v: Value = serde_json::from_str(&line).expect("stdout carries only JSON-RPC");
            if v["id"] == id {
                return v;
            }
        }
    }

    /// Calls a tool; returns (isError, structuredContent).
    fn call(&mut self, tool: &str, args: Value) -> (bool, Value) {
        let r = self.request("tools/call", json!({"name": tool, "arguments": args}));
        let res = &r["result"];
        assert!(res.is_object(), "{tool}: protocol error {r}");
        let text: Value =
            serde_json::from_str(res["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(
            text, res["structuredContent"],
            "text and structured content agree"
        );
        (res["isError"] == true, res["structuredContent"].clone())
    }

    fn ok(&mut self, tool: &str, args: Value) -> Value {
        let (err, v) = self.call(tool, args);
        assert!(!err, "{tool} failed: {v}");
        v
    }

    fn err(&mut self, tool: &str, args: Value) -> Value {
        let (err, v) = self.call(tool, args);
        assert!(err, "{tool} unexpectedly succeeded: {v}");
        v["error"].clone()
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Env {
    a: Device,
    b: Device,
    root: tempfile::TempDir,
    app: PathBuf,
    app_id: String,
    policy: PathBuf,
    state: PathBuf,
    data: PathBuf,
    out: PathBuf,
    node_b: String,
}

impl Env {
    fn new(b_env: &[(&str, &str)]) -> Self {
        let root = tempfile::tempdir().unwrap();
        let mut b = Device::new(root.path(), "b");
        for (k, v) in b_env {
            b = b.with_env(k, v);
        }
        // Coordinator does not compute: every job must be claimed by the separate worker B.
        let (a, b, _) = workspace(root.path(), false, b);
        let node_b = node_id(&a, "node-b");
        let app = root.path().join("agent-app");
        let created = a.json(&["app", "agent", "--out", app.to_str().unwrap()]);
        let app_id = created["principal_id"].as_str().unwrap().to_string();
        let work = root.path().join("work");
        let data = work.join("data");
        let out = work.join("results");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(work.join("secret")).unwrap();
        std::fs::write(work.join("secret/s.txt"), b"private").unwrap();
        let env = Self {
            a,
            b,
            app,
            app_id,
            policy: root.path().join("policy.json"),
            state: root.path().join("mcp-state"),
            data,
            out,
            node_b,
            root,
        };
        env.write_policy("allowed");
        env
    }

    fn workspace_id(&self) -> String {
        let c: Value =
            serde_json::from_slice(&std::fs::read(self.app.join("connection.json")).unwrap())
                .unwrap();
        c["workspace_id"].as_str().unwrap().to_string()
    }

    fn write_policy(&self, remote: &str) {
        let p = json!({
            "version": 1,
            "remote": remote,
            "workspace_id": self.workspace_id(),
            "input_roots": {"data": self.data},
            "output_root": self.out,
            "targets": {"node-b": {"node_id": self.node_b, "description": "separate worker"}},
            "presets": [{"id": "sha-on-b", "template": "file.sha256.v1", "target": "node-b",
                         "input_roots": ["data"], "max_files": 8, "max_total_bytes": 1048576}]
        });
        std::fs::write(&self.policy, serde_json::to_vec_pretty(&p).unwrap()).unwrap();
    }

    fn mcp(&self) -> Mcp {
        Mcp::start(&self.app, &self.policy, &self.state)
    }

    fn file(&self, name: &str, data: &[u8]) -> String {
        let p = self.data.join(name);
        std::fs::write(&p, data).unwrap();
        ache_client::sha256_hex(data)
    }

    /// Number of stored artifacts and jobs on the coordinator (owner view).
    fn coordinator_footprint(&self) -> (usize, usize) {
        fn count(dir: &Path) -> usize {
            std::fs::read_dir(dir).map_or(0, |rd| {
                rd.flatten()
                    .map(|e| {
                        if e.path().is_dir() {
                            count(&e.path())
                        } else {
                            1
                        }
                    })
                    .sum()
            })
        }
        let objects = count(&self.a.home.join("coordinator").join("objects"));
        let jobs = self.a.json(&["jobs", "--limit", "200"])["jobs"]
            .as_array()
            .unwrap()
            .len();
        (objects, jobs)
    }
}

fn link_dir(link: &Path, target: &Path) -> bool {
    #[cfg(windows)]
    {
        // Directory junctions need no special privilege.
        Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
}

/// A13: only the matching preset's fixed node and inputs can be submitted; planning, pending
/// confirmation and refusals perform zero uploads and create zero jobs.
#[test]
fn a13_presets_gate_every_upload() {
    let env = Env::new(&[]);
    let mut m = env.mcp();

    // Protocol surface: seven tools, modern discovery, version errors.
    let tools = m.request("tools/list", json!({}));
    assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 7);
    let disc = m.request(
        "server/discover",
        json!({"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}),
    );
    assert!(disc["result"]["supportedVersions"]
        .as_array()
        .unwrap()
        .contains(&json!("2026-07-28")));
    let bad = m.request(
        "tools/list",
        json!({"_meta": {"io.modelcontextprotocol/protocolVersion": "1900-01-01"}}),
    );
    assert_eq!(bad["error"]["code"], -32022);
    let unknown = m.request(
        "tools/call",
        json!({"name": "remote_shell", "arguments": {}}),
    );
    assert_eq!(unknown["error"]["code"], -32602);

    // compute_list is local and does not claim liveness.
    let list = m.ok("compute_list", json!({}));
    assert_eq!(list["targets"][0]["alias"], "node-b");
    assert_eq!(list["targets"][0]["status"], "unknown");

    let a_digest = env.file("a.txt", b"alpha\n");
    let b_digest = env.file("b.txt", "βeta ü\n".as_bytes());
    env.file("dup-of-a.txt", b"alpha\n");
    env.file("big.bin", &vec![9u8; 2 * 1024 * 1024]);
    let before = env.coordinator_footprint();
    assert_eq!(before.1, 0);

    // Over the preset byte limit → needs confirmation; submit refuses.
    let p = m.ok(
        "compute_plan",
        json!({"template": "file.sha256.v1", "inputs": ["data/big.bin"]}),
    );
    assert_eq!(p["decision"], "needs_confirmation");
    assert!(p["reasons"].to_string().contains("over_byte_limit"));
    let pending = p["plan_id"].as_str().unwrap().to_string();
    assert_eq!(
        m.err("compute_submit", json!({"plan_id": pending}))["code"],
        "confirmation_required"
    );
    // Forged approvals and target swaps are not arguments.
    for forged in [
        json!({"plan_id": pending, "approved": true}),
        json!({"plan_id": pending, "target": "node-b"}),
        json!({"plan_id": pending, "approval": {"granted": true}}),
    ] {
        assert_eq!(m.err("compute_submit", forged)["code"], "invalid_arguments");
    }
    // No preset for this target.
    let p = m.ok(
        "compute_plan",
        json!({"template": "file.sha256.v1", "target": "cloud-x", "inputs": ["data/a.txt"]}),
    );
    assert_eq!(p["decision"], "needs_confirmation");
    assert_eq!(p["reasons"][0]["code"], "unknown_target");

    // Outside the allowed roots, traversal, link escape → denied, no plan.
    let secret = env.data.parent().unwrap().join("secret/s.txt");
    let mut denied = vec![
        (secret.display().to_string(), "outside_roots"),
        ("data/../secret/s.txt".to_string(), "outside_roots"),
        ("data".to_string(), "not_a_file"),
    ];
    if link_dir(
        &env.data.join("link"),
        &env.data.parent().unwrap().join("secret"),
    ) {
        denied.push(("data/link/s.txt".to_string(), "link_escape"));
    } else {
        eprintln!("SKIP link escape: cannot create a directory link on this host");
    }
    for (input, code) in &denied {
        let p = m.ok(
            "compute_plan",
            json!({"template": "file.sha256.v1", "inputs": [input]}),
        );
        assert_eq!(p["decision"], "denied", "{input}");
        assert_eq!(p["reasons"][0]["code"], *code, "{input}");
        assert!(p["plan_id"].is_null());
    }

    // File replaced after planning → stale, nothing uploaded.
    env.file("swap.txt", b"original");
    let p = m.ok(
        "compute_plan",
        json!({"template": "file.sha256.v1", "inputs": ["data/swap.txt"]}),
    );
    assert_eq!(p["decision"], "allowed");
    let swapped = p["plan_id"].as_str().unwrap().to_string();
    env.file("swap.txt", b"replaced");
    assert_eq!(
        m.err("compute_submit", json!({"plan_id": swapped}))["code"],
        "plan_stale"
    );

    // Local-only policy: plans and even previously allowed plans stay local.
    env.file("swap.txt", b"original");
    env.write_policy("disabled");
    let p = m.ok(
        "compute_plan",
        json!({"template": "file.sha256.v1", "inputs": ["data/a.txt"]}),
    );
    assert_eq!(p["decision"], "local_only");
    assert_eq!(
        m.err("compute_submit", json!({"plan_id": swapped}))["code"],
        "local_only"
    );
    env.write_policy("allowed");

    // Planning never contacts the coordinator: an MCP whose identity points at a dead address
    // still plans; only submit needs the network.
    let offline_app = env.root.path().join("offline-app");
    std::fs::create_dir_all(&offline_app).unwrap();
    for f in ["key.pem", "cert.pem", "ca.pem"] {
        std::fs::copy(env.app.join(f), offline_app.join(f)).unwrap();
    }
    let mut conn: Value =
        serde_json::from_slice(&std::fs::read(env.app.join("connection.json")).unwrap()).unwrap();
    conn["addresses"] = json!([format!("127.0.0.1:{}", free_port())]);
    std::fs::write(offline_app.join("connection.json"), conn.to_string()).unwrap();
    let mut offline = Mcp::start(
        &offline_app,
        &env.policy,
        &env.root.path().join("offline-state"),
    );
    let p = offline.ok(
        "compute_plan",
        json!({"template": "file.sha256.v1", "inputs": ["data/a.txt"]}),
    );
    assert_eq!(p["decision"], "allowed");
    let e = offline.err("compute_submit", json!({"plan_id": p["plan_id"]}));
    assert_eq!(e["code"], "coordinator_unreachable");
    assert_eq!(e["retryable"], true);
    drop(offline);

    // Zero uploads, zero jobs so far.
    assert_eq!(
        env.coordinator_footprint(),
        before,
        "refused paths must not upload"
    );

    // The matching preset runs on the fixed node; duplicate content is sent once.
    let p = m.ok(
        "compute_plan",
        json!({"template": "file.sha256.v1",
               "inputs": ["data/a.txt", env.data.join("b.txt").display().to_string(), "data/dup-of-a.txt"]}),
    );
    assert_eq!(p["decision"], "allowed");
    assert_eq!(p["target"]["node_id"], env.node_b.as_str());
    assert_eq!(p["inputs"].as_array().unwrap().len(), 2);
    assert_eq!(p["skipped_duplicates"][0], "data/dup-of-a.txt");
    assert_eq!(p["cost"]["billed"], false);
    assert_eq!(p["estimated_duration"], "unknown");
    let s = m.ok("compute_submit", json!({"plan_id": p["plan_id"]}));
    let job = s["job_id"].as_str().unwrap().to_string();
    let done = m.ok("compute_wait", json!({"job_id": job, "timeout_ms": 60000}));
    assert_eq!(done["state"], "succeeded", "{done}");
    assert_eq!(done["timed_out"], false);
    let detail = env.a.json(&["job", &job]);
    assert_eq!(detail["placement"]["node"], env.node_b.as_str());
    assert_eq!(detail["owner"], env.app_id.as_str());
    for sh in detail["shards"].as_array().unwrap() {
        assert_eq!(sh["node"], env.node_b.as_str(), "ran on the pinned worker");
    }
    let f = m.ok("compute_fetch", json!({"job_id": job}));
    assert_eq!(f["complete"], true);
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(f["manifest"].as_str().unwrap()).unwrap()).unwrap();
    let values: Vec<&str> = manifest["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["value"].as_str().unwrap())
        .collect();
    assert_eq!(values, [a_digest.as_str(), b_digest.as_str()]);

    // The application identity has no management rights (cannot list nodes).
    let ca = std::fs::read_to_string(env.app.join("ca.pem")).unwrap();
    let cert = std::fs::read_to_string(env.app.join("cert.pem")).unwrap();
    let key = std::fs::read_to_string(env.app.join("key.pem")).unwrap();
    let tls =
        ache_client::tls::workspace_client_config(&env.workspace_id(), &ca, &cert, &key).unwrap();
    let addresses: Vec<String> = serde_json::from_value(conn_addresses(&env.app)).unwrap();
    let api = ache_client::ApiClient::with_config(&addresses, tls).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let e = rt.block_on(api.nodes()).unwrap_err();
    assert_eq!(e.code(), Some(ache_domain::ErrorCode::Forbidden));
}

fn conn_addresses(app: &Path) -> Value {
    let c: Value =
        serde_json::from_slice(&std::fs::read(app.join("connection.json")).unwrap()).unwrap();
    c["addresses"].clone()
}

/// A14: submit returns at once, waits time out without cancelling, a restarted MCP resumes by
/// job id, retries never duplicate jobs, outages are not reported as success, results are
/// verified and never overwrite user files, and foreign or revoked access is refused.
#[test]
fn a14_wait_resume_cancel_and_verified_results() {
    let mut env = Env::new(&[("ACHE_TEST_RUNNER_DELAY_MS", "1500")]);
    let x = env.file("x.txt", b"first input\n");
    let y = env.file("y.txt", b"second input\n");

    // Target paused: the job queues with an explicit reason.
    env.b.json(&["worker", "--disable"]);
    std::thread::sleep(Duration::from_millis(1500));
    let mut m = env.mcp();
    let p = m.ok(
        "compute_plan",
        json!({"template": "file.sha256.v1", "target": "node-b", "inputs": ["data/x.txt", "data/y.txt"]}),
    );
    let plan = p["plan_id"].as_str().unwrap().to_string();
    let t0 = std::time::Instant::now();
    let s = m.ok("compute_submit", json!({"plan_id": plan}));
    assert!(
        t0.elapsed() < Duration::from_secs(15),
        "submit returns at once"
    );
    let job = s["job_id"].as_str().unwrap().to_string();
    assert_eq!(s["state"], "queued");
    let again = m.ok("compute_submit", json!({"plan_id": plan}));
    assert_eq!(again["job_id"], job.as_str());
    assert_eq!(again["already_submitted"], true);

    let w = m.ok("compute_wait", json!({"job_id": job, "timeout_ms": 1500}));
    assert_eq!(w["timed_out"], true);
    assert_eq!(w["state"], "queued");
    assert!(
        w["waiting_reasons"]
            .to_string()
            .contains(&format!("node_paused:{}", env.node_b)),
        "{w}"
    );

    // Restart the MCP server; continue with the same job id and plan.
    drop(m);
    let mut m = env.mcp();
    let again = m.ok("compute_submit", json!({"plan_id": plan}));
    assert_eq!(again["job_id"], job.as_str(), "restart does not resubmit");
    let w = m.ok("compute_wait", json!({"job_id": job, "timeout_ms": 500}));
    assert_eq!(w["timed_out"], true);
    assert_eq!(env.coordinator_footprint().1, 1, "exactly one job");

    // Coordinator outage: status and wait report unreachable, never success.
    env.a.kill();
    let e = m.err("compute_status", json!({"job_id": job}));
    assert_eq!(e["code"], "coordinator_unreachable");
    assert_eq!(e["retryable"], true);
    let e = m.err("compute_wait", json!({"job_id": job, "timeout_ms": 1500}));
    assert_eq!(e["code"], "coordinator_unreachable");
    assert_eq!(e["timed_out"], true);
    env.a.serve();
    wait_until("coordinator back", Duration::from_secs(20), || {
        env.a.run(&["--json", "status"]).status.success()
            && env.a.json(&["status"])["coordinator_reachable"] == true
    });

    // Release the target; the same job completes.
    env.b.json(&["worker", "--enable"]);
    let w = m.ok("compute_wait", json!({"job_id": job, "timeout_ms": 60000}));
    assert_eq!(w["state"], "succeeded", "{w}");

    // An existing different file is never overwritten.
    let dir = env.out.join(&job);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("0000.result"), b"user notes").unwrap();
    let f = m.ok("compute_fetch", json!({"job_id": job}));
    assert_eq!(f["complete"], false);
    assert!(f["entries"][0]["error"]
        .as_str()
        .unwrap()
        .starts_with("output_conflict"));
    assert_eq!(
        std::fs::read(dir.join("0000.result")).unwrap(),
        b"user notes"
    );
    std::fs::remove_file(dir.join("0000.result")).unwrap();
    let f = m.ok("compute_fetch", json!({"job_id": job}));
    assert_eq!(f["complete"], true);
    let again = m.ok("compute_fetch", json!({"job_id": job}));
    assert_eq!(again["complete"], true, "fetch is repeatable");

    // The caller uses the result for its next local step.
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(f["manifest"].as_str().unwrap()).unwrap()).unwrap();
    let mut report = String::new();
    for e in manifest["entries"].as_array().unwrap() {
        assert_eq!(e["verified"], true);
        let body = std::fs::read_to_string(dir.join(e["result_file"].as_str().unwrap())).unwrap();
        report.push_str(&format!(
            "{}  {}\n",
            body.trim_end(),
            e["input_name"].as_str().unwrap()
        ));
    }
    assert_eq!(report, format!("{x}  x.txt\n{y}  y.txt\n"));
    std::fs::write(env.out.join("report.txt"), &report).unwrap();

    // Cancel: queued, repeated, running, and already finished.
    env.b.json(&["worker", "--disable"]);
    std::thread::sleep(Duration::from_millis(1500));
    env.file("z.txt", b"to cancel");
    let p = m.ok(
        "compute_plan",
        json!({"template": "file.sha256.v1", "inputs": ["data/z.txt"]}),
    );
    let queued = m.ok("compute_submit", json!({"plan_id": p["plan_id"]}))["job_id"]
        .as_str()
        .unwrap()
        .to_string();
    let c = m.ok("compute_cancel", json!({"job_id": queued}));
    assert_eq!(c["outcome"], "cancelled");
    let c = m.ok("compute_cancel", json!({"job_id": queued}));
    assert_eq!(c["outcome"], "cancelled", "repeatable");
    let c = m.ok("compute_cancel", json!({"job_id": job}));
    assert_eq!(c["outcome"], "already_finished");
    env.b.json(&["worker", "--enable"]);
    env.file("r.txt", b"running then cancelled");
    let p = m.ok(
        "compute_plan",
        json!({"template": "file.sha256.v1", "inputs": ["data/r.txt"]}),
    );
    let running = m.ok("compute_submit", json!({"plan_id": p["plan_id"]}))["job_id"]
        .as_str()
        .unwrap()
        .to_string();
    wait_until("job running", Duration::from_secs(20), || {
        m.ok("compute_status", json!({"job_id": running}))["state"] == "running"
    });
    let c = m.ok("compute_cancel", json!({"job_id": running}));
    assert!(
        c["outcome"] == "requested" || c["outcome"] == "cancelled",
        "{c}"
    );
    let w = m.ok(
        "compute_wait",
        json!({"job_id": running, "timeout_ms": 30000}),
    );
    assert_eq!(w["state"], "cancelled");

    // Corrupted result on the coordinator is rejected, not written.
    let corrupt_input = env.file("c.txt", b"will be corrupted");
    let p = m.ok(
        "compute_plan",
        json!({"template": "file.sha256.v1", "inputs": ["data/c.txt"]}),
    );
    let cj = m.ok("compute_submit", json!({"plan_id": p["plan_id"]}))["job_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        m.ok("compute_wait", json!({"job_id": cj, "timeout_ms": 60000}))["state"],
        "succeeded"
    );
    let rd = env.a.json(&["job", &cj])["shards"][0]["result_digest"]
        .as_str()
        .unwrap()
        .to_string();
    let obj = env
        .a
        .home
        .join("coordinator/objects")
        .join(&rd[..2])
        .join(&rd);
    assert!(obj.is_file(), "result object at {}", obj.display());
    std::fs::write(&obj, vec![b'0'; 65]).unwrap();
    let f = m.ok("compute_fetch", json!({"job_id": cj}));
    assert_eq!(f["complete"], false);
    assert!(
        f["entries"][0]["error"]
            .as_str()
            .unwrap()
            .starts_with("result_invalid"),
        "{f}"
    );
    assert!(!env.out.join(&cj).join("0000.result").exists());
    let _ = corrupt_input;

    // Jobs of other principals are invisible.
    std::fs::write(env.root.path().join("owner.txt"), b"owner job").unwrap();
    let owner_job = env.a.json(&[
        "submit",
        env.root.path().join("owner.txt").to_str().unwrap(),
    ]);
    let oj = owner_job["job_id"].as_str().unwrap();
    for tool in ["compute_status", "compute_fetch", "compute_cancel"] {
        assert_eq!(
            m.err(tool, json!({"job_id": oj}))["code"],
            "not_found",
            "{tool}"
        );
    }

    // Revoking the application stops it immediately.
    env.a.json(&["revoke", &env.app_id]);
    assert_eq!(
        m.err("compute_status", json!({"job_id": job}))["code"],
        "unauthenticated"
    );
}
