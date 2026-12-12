//! Local-only operations run through the `ache-d` executable's `--json` interface: creating or
//! joining a workspace, the local worker policy, status and starting the background service.
//! The desktop never links the daemon; this module is the whole local IPC surface.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use ache_client::identity::IdentityMeta;
use ache_domain::api::{EnrollmentState, InfoResponse};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::error::{HostError, HostResult};

/// Windows `CREATE_NO_WINDOW`: child console programs get no console window.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// Windows `CREATE_NEW_PROCESS_GROUP`: the service does not receive the desktop's Ctrl-C.
#[cfg(windows)]
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

fn exe_name() -> &'static str {
    if cfg!(windows) {
        "ache-d.exe"
    } else {
        "ache-d"
    }
}

/// Finds `ache-d`: `ACHE_D_BIN`, then next to the desktop executable, then `PATH`.
pub fn locate_ache_d() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("ACHE_D_BIN").filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(p));
    }
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(Path::to_path_buf))
    {
        let candidate = dir.join(exe_name());
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(exe_name()))
        .find(|c| c.is_file())
}

/// `ache-d status --json` (the daemon's `StatusOut`). Unknown fields are ignored so a newer
/// daemon stays readable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalStatus {
    pub home: String,
    #[serde(default)]
    pub identity: Option<IdentityMeta>,
    #[serde(default)]
    pub hosts_coordinator: bool,
    #[serde(default)]
    pub service_running: bool,
    #[serde(default)]
    pub coordinator_reachable: bool,
    #[serde(default)]
    pub coordinator_error: Option<String>,
    #[serde(default)]
    pub info: Option<InfoResponse>,
    pub worker: WorkerPolicyView,
    #[serde(default)]
    pub pending_join: bool,
}

/// `<home>/device/worker.json` as printed by `ache-d worker --json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerPolicyView {
    pub enabled: bool,
    pub slots: u32,
}

/// `ache-d join --json` output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinResult {
    pub state: EnrollmentState,
    pub enrollment_id: String,
    pub verification_code: String,
    pub key_fingerprint: String,
    #[serde(default)]
    pub identity: Option<IdentityMeta>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct InitRequest {
    pub workspace_name: String,
    pub device_name: String,
    /// `true`: listen on all interfaces (`0.0.0.0:7443`) so other devices can join;
    /// `false`: this machine only (`127.0.0.1:7443`).
    pub listen_lan: bool,
    pub compute: bool,
    /// Optional `host:port` other devices should use, written into invites.
    #[serde(default)]
    pub advertise: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ErrorEnvelope {
    error: ErrorInner,
}

#[derive(Debug, Deserialize)]
struct ErrorInner {
    code: String,
    message: String,
}

/// Runs `ache-d` with the given arguments for one JSON document.
pub struct AcheD {
    pub bin: PathBuf,
    pub home: PathBuf,
}

impl AcheD {
    pub fn locate(home: &Path) -> HostResult<Self> {
        let bin = locate_ache_d().ok_or_else(|| {
            HostError::new(
                "ache_d_missing",
                "ache-d was not found (set ACHE_D_BIN, place it next to the app, or add it to PATH)",
            )
        })?;
        Ok(Self {
            bin,
            home: home.to_path_buf(),
        })
    }

    fn base_args(&self) -> Vec<OsString> {
        vec![
            "--json".into(),
            "--home".into(),
            self.home.clone().into_os_string(),
        ]
    }

    pub async fn run_json<T: DeserializeOwned>(&self, args: &[&str]) -> HostResult<T> {
        let mut cmd = tokio::process::Command::new(&self.bin);
        cmd.args(self.base_args())
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        let out = cmd.output().await.map_err(|e| {
            HostError::new(
                "ache_d_missing",
                format!("cannot run {}: {e}", self.bin.display()),
            )
        })?;
        parse_output(out.status.success(), &out.stdout, &out.stderr)
    }

    pub async fn status(&self) -> HostResult<LocalStatus> {
        self.run_json(&["status"]).await
    }

    pub async fn init(&self, req: &InitRequest) -> HostResult<IdentityMeta> {
        let listen = if req.listen_lan {
            "0.0.0.0:7443"
        } else {
            "127.0.0.1:7443"
        };
        let mut args = vec![
            "init",
            "--name",
            req.workspace_name.as_str(),
            "--device",
            req.device_name.as_str(),
            "--listen",
            listen,
        ];
        if let Some(a) = req.advertise.as_deref().filter(|a| !a.trim().is_empty()) {
            args.push("--advertise");
            args.push(a.trim());
        }
        if !req.compute {
            args.push("--no-compute");
        }
        self.run_json(&args).await
    }

    pub async fn join(&self, invite: &str, device_name: &str) -> HostResult<JoinResult> {
        self.run_json(&["join", invite.trim(), "--name", device_name, "--no-wait"])
            .await
    }

    pub async fn join_resume(&self) -> HostResult<JoinResult> {
        self.run_json(&["join", "--resume", "--no-wait"]).await
    }

    pub async fn join_abandon(&self) -> HostResult<()> {
        let _: serde_json::Value = self.run_json(&["join", "--abandon"]).await?;
        Ok(())
    }

    pub async fn worker(
        &self,
        enabled: Option<bool>,
        slots: Option<u32>,
    ) -> HostResult<WorkerPolicyView> {
        let slots_text = slots.map(|s| s.to_string());
        let mut args = vec!["worker"];
        match enabled {
            Some(true) => args.push("--enable"),
            Some(false) => args.push("--disable"),
            None => {}
        }
        if let Some(s) = slots_text.as_deref() {
            args.push("--slots");
            args.push(s);
        }
        self.run_json(&args).await
    }

    /// Starts `ache-d serve` as an independent background process. It keeps running when the
    /// window closes; its log goes to `<home>/service.log`.
    pub fn spawn_service(&self) -> HostResult<u32> {
        std::fs::create_dir_all(&self.home)?;
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.home.join("service.log"))?;
        let mut cmd = std::process::Command::new(&self.bin);
        cmd.arg("--home")
            .arg(&self.home)
            .arg("serve")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(log));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
            // Otherwise the long-lived service inherits this process's own stdio handles (e.g.
            // the `tauri dev` terminal pipe) and keeps them open after the window closes.
            disinherit_std_handles();
        }
        let child = cmd.spawn().map_err(|e| {
            HostError::new(
                "ache_d_missing",
                format!("cannot start {}: {e}", self.bin.display()),
            )
        })?;
        // Dropping the handle does not stop the process.
        Ok(child.id())
    }
}

/// Clears `HANDLE_FLAG_INHERIT` on this process's stdin/stdout/stderr. Rust's `Command` spawns
/// with handle inheritance on; the child's own stdio is set explicitly, so nothing it needs is
/// lost. Failures are ignored (the only effect is the leaked handle described above).
#[cfg(windows)]
fn disinherit_std_handles() {
    type Handle = *mut std::ffi::c_void;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(which: u32) -> Handle;
        fn SetHandleInformation(handle: Handle, mask: u32, flags: u32) -> i32;
    }
    const STD_INPUT_HANDLE: u32 = -10i32 as u32;
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const STD_ERROR_HANDLE: u32 = -12i32 as u32;
    const HANDLE_FLAG_INHERIT: u32 = 1;
    for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: plain Win32 calls on this process's standard handles; an invalid or null
        // handle makes SetHandleInformation fail harmlessly.
        unsafe {
            let h = GetStdHandle(which);
            if !h.is_null() && h as isize != -1 {
                SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
            }
        }
    }
}

/// Interprets one `ache-d --json` run: stdout carries the result on success and
/// `{"error":{code,message}}` on failure.
pub fn parse_output<T: DeserializeOwned>(
    success: bool,
    stdout: &[u8],
    stderr: &[u8],
) -> HostResult<T> {
    let text = String::from_utf8_lossy(stdout);
    let text = text.trim();
    if !success {
        if let Ok(env) = serde_json::from_str::<ErrorEnvelope>(text) {
            return Err(HostError::new(&env.error.code, env.error.message));
        }
        let err = String::from_utf8_lossy(stderr);
        let msg = err.trim();
        return Err(HostError::new(
            "ache_d",
            if msg.is_empty() {
                "ache-d failed without output".to_string()
            } else {
                msg.chars().take(500).collect()
            },
        ));
    }
    serde_json::from_str(text).map_err(|e| {
        HostError::new(
            "protocol",
            format!("unexpected ache-d output ({e}): {}", truncate(text, 200)),
        )
    })
}

fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_error_envelope() {
        let e = parse_output::<WorkerPolicyView>(
            false,
            br#"{"error":{"code":"error","message":"--slots must be 1..=256"}}"#,
            b"",
        )
        .unwrap_err();
        assert_eq!(e.code, "error");
        assert_eq!(e.message, "--slots must be 1..=256");
    }

    #[test]
    fn parses_success_and_reports_garbage() {
        let p: WorkerPolicyView =
            parse_output(true, b"{\n  \"enabled\": true,\n  \"slots\": 2\n}\n", b"").unwrap();
        assert_eq!(
            p,
            WorkerPolicyView {
                enabled: true,
                slots: 2
            }
        );
        let e = parse_output::<WorkerPolicyView>(true, b"not json", b"").unwrap_err();
        assert_eq!(e.code, "protocol");
        let e = parse_output::<WorkerPolicyView>(false, b"", b"boom").unwrap_err();
        assert_eq!((e.code.as_str(), e.message.as_str()), ("ache_d", "boom"));
    }

    #[test]
    fn status_without_identity_deserializes() {
        let s: LocalStatus = serde_json::from_str(
            r#"{"home":"C:\\x","identity":null,"hosts_coordinator":false,"service_running":false,
                "coordinator_reachable":false,"coordinator_error":null,"info":null,
                "worker":{"enabled":true,"slots":1},"pending_join":true,"future_field":1}"#,
        )
        .unwrap();
        assert!(s.pending_join && s.identity.is_none());
    }
}
