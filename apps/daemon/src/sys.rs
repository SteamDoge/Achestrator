//! Host probes via sysinfo. Every value is optional; unknown is reported as unknown.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use ache_domain::api::Capabilities;

/// Free bytes on the volume holding `path`, if it can be determined.
pub fn free_space(path: &Path) -> Option<u64> {
    let target = normalize(&std::fs::canonicalize(path).ok()?);
    let disks = sysinfo::Disks::new_with_refreshed_list().ok()?;
    disks
        .iter()
        .filter(|d| target.starts_with(normalize(d.mount_point())))
        .max_by_key(|d| d.mount_point().as_os_str().len())
        .map(|d| d.available_space())
}

/// Strips the Windows verbatim prefix (`\\?\C:\` → `C:\`) so it compares with mount points.
fn normalize(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) => PathBuf::from(rest.to_uppercase()),
        None if cfg!(windows) => PathBuf::from(s.to_uppercase()),
        None => p.to_path_buf(),
    }
}

/// Non-loopback IPv4 addresses of up interfaces, for invites when listening on 0.0.0.0.
pub fn local_ipv4_addresses() -> Vec<IpAddr> {
    let Ok(nets) = sysinfo::Networks::new_with_refreshed_list() else {
        return Vec::new();
    };
    let mut out: Vec<IpAddr> = (&nets)
        .into_iter()
        .flat_map(|(_, n)| n.ip_networks().iter().map(|ip| ip.addr))
        .filter(|ip| ip.is_ipv4() && !ip.is_loopback() && !ip.is_unspecified())
        .filter(|ip| match ip {
            // Skip link-local 169.254/16 (no DHCP lease).
            IpAddr::V4(v4) => !v4.is_link_local(),
            _ => false,
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

pub fn capabilities(scratch: &Path, templates: Vec<String>, now_ms: i64) -> Capabilities {
    let (total, avail) = match sysinfo::System::new() {
        Ok(mut sys) => {
            sys.refresh_memory();
            (sys.total_memory(), sys.available_memory())
        }
        Err(_) => (0, 0),
    };
    Capabilities {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        agent_version: ache_client::AGENT_VERSION.to_string(),
        cpu_logical: std::thread::available_parallelism()
            .ok()
            .map(|n| n.get() as u32),
        memory_total_bytes: (total > 0).then_some(total),
        memory_available_bytes: (total > 0).then_some(avail),
        scratch_available_bytes: free_space(scratch),
        templates,
        isolation: "process".into(),
        hard_memory_limit: false,
        sampled_at: crate::clock::rfc3339(now_ms),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn free_space_of_temp_dir_is_known() {
        let dir = std::env::temp_dir();
        assert!(super::free_space(&dir).unwrap_or(0) > 0);
    }
}
