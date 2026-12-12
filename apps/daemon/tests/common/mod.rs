//! Shared harness for process-level tests: real `ache-d` processes, real mTLS over loopback,
//! separate state directories per device. Timing is shortened through the documented
//! ACHE_TEST_* variables.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

pub fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_ache-d")
}

pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

pub struct Device {
    pub home: PathBuf,
    child: Option<Child>,
    env: Vec<(String, String)>,
}

impl Device {
    pub fn new(root: &Path, name: &str) -> Self {
        Self {
            home: root.join(name),
            child: None,
            env: vec![
                ("ACHE_TEST_LEASE_TTL_MS".into(), "3000".into()),
                ("ACHE_TEST_HEARTBEAT_MS".into(), "500".into()),
                ("ACHE_TEST_NODE_LOST_MS".into(), "3000".into()),
            ],
        }
    }

    pub fn with_env(mut self, k: &str, v: &str) -> Self {
        self.env.push((k.into(), v.into()));
        self
    }

    pub fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(bin());
        c.arg("--home").arg(&self.home).args(args);
        for (k, v) in &self.env {
            c.env(k, v);
        }
        c.env_remove("ACHE_HOME");
        c
    }

    pub fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().expect("run ache-d")
    }

    /// Runs with --json and requires success.
    pub fn json(&self, args: &[&str]) -> Value {
        let mut full = vec!["--json"];
        full.extend_from_slice(args);
        let out = self.run(&full);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "ache-d {args:?} failed: {stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("bad json from {args:?}: {e}: {stdout}"))
    }

    /// Runs with --json and requires failure; returns the error code.
    pub fn json_err(&self, args: &[&str]) -> String {
        let mut full = vec!["--json"];
        full.extend_from_slice(args);
        let out = self.run(&full);
        assert!(
            !out.status.success(),
            "ache-d {args:?} unexpectedly succeeded"
        );
        let v: Value = serde_json::from_slice(&out.stdout).expect("error json");
        v["error"]["code"].as_str().unwrap_or("").to_string()
    }

    pub fn serve(&mut self) {
        let log = std::fs::File::create(self.home.with_extension("log")).unwrap();
        let child = self
            .cmd(&["serve"])
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .expect("spawn serve");
        self.child = Some(child);
    }

    pub fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        self.kill();
    }
}

pub fn wait_until(what: &str, timeout: Duration, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    panic!("timed out waiting for {what}");
}

/// Creates a coordinator device A (optionally contributing) and a joined device B.
pub fn workspace(root: &Path, a_compute: bool, b: Device) -> (Device, Device, u16) {
    let port = free_port();
    let mut a = Device::new(root, "a");
    let listen = format!("127.0.0.1:{port}");
    let mut args = vec![
        "init", "--name", "e2e", "--device", "desk-a", "--listen", &listen,
    ];
    if !a_compute {
        args.push("--no-compute");
    }
    a.json(&args);
    a.serve();
    wait_until("coordinator", Duration::from_secs(20), || {
        a.run(&["--json", "status"]).status.success()
            && a.json(&["status"])["coordinator_reachable"] == Value::Bool(true)
    });
    let mut b = b;
    let invite = a.json(&["invite", "--roles", "manage,compute"]);
    let code = invite["invite"].as_str().unwrap().to_string();
    let joined = b.json(&["join", &code, "--name", "node-b", "--no-wait"]);
    assert_eq!(joined["state"], "pending");
    let pending = a.json(&["enrollments"]);
    assert_eq!(
        pending["enrollments"][0]["key_fingerprint"],
        joined["key_fingerprint"]
    );
    a.json(&["approve", "node-b"]);
    let done = b.json(&["join", "--resume"]);
    assert_eq!(done["state"], "approved");
    b.serve();
    let expected = if a_compute { 2 } else { 1 };
    wait_until("nodes online", Duration::from_secs(20), || {
        let n = a.json(&["nodes"]);
        n["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|n| n["online"] == true)
            .count()
            == expected
    });
    (a, b, port)
}

pub fn node_id(a: &Device, name: &str) -> String {
    let n = a.json(&["nodes"]);
    n["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["name"] == name)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string()
}
