//! State directory layout.
//!
//! ```text
//! <home>/device/         this device's membership: identity.json, key.pem, cert.pem, ca.pem
//! <home>/device/worker.json  local contribution policy (only editable on this machine)
//! <home>/coordinator/    present only on the coordinator host (CA, DB, objects, staging)
//! <home>/worker/         per-attempt scratch directories
//! ```
//!
//! `ACHE_HOME` overrides the platform default (Windows: `%LOCALAPPDATA%\Achestrator`,
//! macOS: `~/Library/Application Support/Achestrator`, Linux: `$XDG_DATA_HOME/achestrator`).

use std::path::{Path, PathBuf};

pub fn default_home() -> PathBuf {
    if let Some(h) = std::env::var_os("ACHE_HOME") {
        return PathBuf::from(h);
    }
    let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
    if cfg!(target_os = "linux") {
        base.join("achestrator")
    } else {
        base.join("Achestrator")
    }
}

#[derive(Debug, Clone)]
pub struct Layout {
    pub home: PathBuf,
}

impl Layout {
    pub fn new(home: impl Into<PathBuf>) -> Self {
        Self { home: home.into() }
    }
    pub fn device_dir(&self) -> PathBuf {
        self.home.join("device")
    }
    pub fn coordinator_dir(&self) -> PathBuf {
        self.home.join("coordinator")
    }
    pub fn worker_dir(&self) -> PathBuf {
        self.home.join("worker")
    }
    pub fn worker_policy(&self) -> PathBuf {
        self.device_dir().join("worker.json")
    }
    pub fn pending_join(&self) -> PathBuf {
        self.home.join("join-pending")
    }
}

/// Write a file atomically: write to a sibling temp file, fsync, then rename over the target.
pub fn write_atomic(path: &Path, data: &[u8], private: bool) -> std::io::Result<()> {
    use std::io::Write;
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".{}.tmp-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        crate::random_hex(4)
    ));
    {
        let mut f = open_new(&tmp, private)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

#[cfg(unix)]
fn open_new(path: &Path, private: bool) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    if private {
        o.mode(0o600);
    }
    o.open(path)
}

#[cfg(not(unix))]
fn open_new(path: &Path, _private: bool) -> std::io::Result<std::fs::File> {
    // On Windows the per-user profile (LocalAppData) ACL already restricts access to the user.
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

/// Create a directory readable only by the current user where the platform supports it.
pub fn create_private_dir(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}
