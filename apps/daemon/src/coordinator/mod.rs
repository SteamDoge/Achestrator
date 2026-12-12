//! Coordinator role: workspace creation, the single-writer lock, and the HTTPS service.

pub mod error;
pub mod http;
pub mod objects;
pub mod pki;
pub mod store;
pub mod tls_server;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ache_client::identity::{DeviceIdentity, IdentityMeta};
use ache_client::paths::{create_private_dir, write_atomic, Layout};
use ache_domain::api::PrincipalKind;
use ache_domain::{Role, Roles};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore};
use tokio_util::sync::CancellationToken;

use crate::clock::Clock;
use store::{LeaseConfig, Principal, Store, WorkspaceMeta};

pub const DEFAULT_LISTEN: &str = "127.0.0.1:7443";

/// `<home>/coordinator/config.json`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoordinatorConfig {
    pub workspace_id: String,
    /// Socket addresses to bind. Loopback by default; LAN/VPN exposure is explicit.
    pub listen: Vec<String>,
    /// Addresses written into invites. Empty: derived from `listen` (and local interfaces
    /// when listening on an unspecified address).
    #[serde(default)]
    pub advertise: Vec<String>,
    #[serde(default = "default_quota")]
    pub quota_bytes: u64,
    #[serde(default = "default_reserve")]
    pub disk_reserve_bytes: u64,
}

fn default_quota() -> u64 {
    ache_domain::limits::DEFAULT_WORKSPACE_QUOTA_BYTES
}
fn default_reserve() -> u64 {
    ache_domain::limits::DEFAULT_DISK_RESERVE_BYTES
}

impl CoordinatorConfig {
    pub fn load(dir: &Path) -> Result<Self> {
        let p = dir.join("config.json");
        serde_json::from_slice(&std::fs::read(&p).with_context(|| format!("read {}", p.display()))?)
            .context("parse coordinator config.json")
    }
    pub fn save(&self, dir: &Path) -> Result<()> {
        write_atomic(
            &dir.join("config.json"),
            &serde_json::to_vec_pretty(self)?,
            false,
        )?;
        Ok(())
    }
}

pub struct InitOptions {
    pub workspace_name: String,
    pub device_name: String,
    pub listen: Vec<String>,
    pub advertise: Vec<String>,
    pub compute: bool,
}

/// Completes or discards an interrupted `init` (crash between the two directory renames).
pub fn recover_interrupted_init(layout: &Layout) -> Result<()> {
    let Ok(entries) = std::fs::read_dir(&layout.home) else {
        return Ok(());
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !name.starts_with(".init-") {
            continue;
        }
        let staged_device = e.path().join("device");
        let coordinator_ok = layout.coordinator_dir().join("config.json").is_file();
        if coordinator_ok
            && !DeviceIdentity::exists(layout)
            && staged_device.join("identity.json").is_file()
        {
            let staged_id: IdentityMeta =
                serde_json::from_slice(&std::fs::read(staged_device.join("identity.json"))?)?;
            let cfg = CoordinatorConfig::load(&layout.coordinator_dir())?;
            if staged_id.workspace_id == cfg.workspace_id {
                std::fs::rename(&staged_device, layout.device_dir())?;
                tracing::warn!("completed an interrupted workspace initialisation");
            }
        }
        std::fs::remove_dir_all(e.path()).ok();
    }
    Ok(())
}

/// Creates a new workspace on this machine: CA, database, owner identity. Refuses to touch an
/// existing workspace or membership.
pub fn init_workspace(layout: &Layout, opts: &InitOptions) -> Result<IdentityMeta> {
    std::fs::create_dir_all(&layout.home)?;
    recover_interrupted_init(layout)?;
    if layout.coordinator_dir().exists() {
        bail!(
            "a coordinator already exists in {} — refusing to overwrite it",
            layout.coordinator_dir().display()
        );
    }
    if DeviceIdentity::exists(layout) {
        bail!("this device already belongs to a workspace (see `ache-d status`)");
    }
    if !ache_domain::is_valid_display_name(&opts.workspace_name)
        || !ache_domain::is_valid_display_name(&opts.device_name)
    {
        bail!("workspace and device names must be 1-64 printable characters");
    }
    for l in &opts.listen {
        l.parse::<SocketAddr>()
            .with_context(|| format!("--listen {l} is not an IP:port socket address"))?;
    }

    let workspace_id = format!("w{}", ache_client::random_hex(10));
    let staging = layout
        .home
        .join(format!(".init-{}", ache_client::random_hex(4)));
    let coord_dir = staging.join("coordinator");
    create_private_dir(&coord_dir)?;

    let ca = pki::create_ca(&workspace_id)?;
    write_atomic(&coord_dir.join("ca.key.pem"), ca.key_pem.as_bytes(), true)?;
    write_atomic(&coord_dir.join("ca.pem"), ca.cert_pem.as_bytes(), false)?;
    let signer = pki::Signer::load(&workspace_id, &ca.cert_pem, &ca.key_pem)?;

    let mut roles = Roles::from_slice(&[Role::Owner]);
    if opts.compute {
        roles.insert(Role::Compute);
    }
    let owner = Principal {
        id: ache_client::random_id("d"),
        kind: PrincipalKind::Device,
        name: opts.device_name.clone(),
        roles,
    };
    // The owner device key is generated like any joining device's key.
    let k = ache_client::pki::generate_key_and_csr(&opts.device_name)?;
    let issued = signer.issue_from_csr(&k.csr_pem, &owner.id)?;
    let clock = crate::clock::SystemClock;
    {
        let mut store = Store::open(
            &coord_dir.join("coordinator.sqlite"),
            LeaseConfig::default(),
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        store
            .init_workspace(
                &WorkspaceMeta {
                    workspace_id: workspace_id.clone(),
                    workspace_name: opts.workspace_name.clone(),
                    epoch: ache_client::random_hex(8),
                },
                &owner,
                &issued,
                clock.now_ms(),
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    let cfg = CoordinatorConfig {
        workspace_id: workspace_id.clone(),
        listen: if opts.listen.is_empty() {
            vec![DEFAULT_LISTEN.to_string()]
        } else {
            opts.listen.clone()
        },
        advertise: opts.advertise.clone(),
        quota_bytes: default_quota(),
        disk_reserve_bytes: default_reserve(),
    };
    cfg.save(&coord_dir)?;

    // The owner reaches its own coordinator over loopback first.
    let mut addresses: Vec<String> = cfg
        .listen
        .iter()
        .filter_map(|l| l.parse::<SocketAddr>().ok())
        .map(|a| {
            if a.ip().is_unspecified() || a.ip().is_loopback() {
                format!("127.0.0.1:{}", a.port())
            } else {
                a.to_string()
            }
        })
        .collect();
    addresses.dedup();
    let der = ache_client::pki::first_cert_der(&issued.cert_pem)?;
    let identity = DeviceIdentity {
        meta: IdentityMeta {
            workspace_id: workspace_id.clone(),
            workspace_name: opts.workspace_name.clone(),
            device_id: owner.id.clone(),
            device_name: opts.device_name.clone(),
            addresses,
            ca_fingerprint: ca.fingerprint.clone(),
            roles,
            cert_not_after: ache_client::pki::cert_not_after(&der)?,
        },
        ca_pem: ca.cert_pem.clone(),
        cert_pem: issued.cert_pem,
        key_pem: k.key_pem,
    };
    identity.save(&Layout::new(&staging))?;

    // Publish: coordinator first, then the device identity. `recover_interrupted_init`
    // finishes the second rename if we crash in between.
    std::fs::rename(&coord_dir, layout.coordinator_dir())?;
    std::fs::rename(staging.join("device"), layout.device_dir())?;
    std::fs::remove_dir_all(&staging).ok();
    Ok(identity.meta)
}

/// Addresses to embed in invites.
pub fn advertised_addresses(cfg: &CoordinatorConfig, bound: &[SocketAddr]) -> Vec<String> {
    if !cfg.advertise.is_empty() {
        return cfg.advertise.clone();
    }
    let mut out = Vec::new();
    for a in bound {
        if a.ip().is_unspecified() {
            for ip in crate::sys::local_ipv4_addresses() {
                out.push(SocketAddr::new(ip, a.port()).to_string());
            }
        } else if !a.ip().is_loopback() {
            out.push(a.to_string());
        }
    }
    if out.is_empty() {
        // Loopback-only coordinator: invites only work on this machine (useful for tests and
        // a second local process).
        out.extend(bound.iter().map(|a| a.to_string()));
    }
    out.dedup();
    out
}

pub struct RunningCoordinator {
    pub bound: Vec<SocketAddr>,
    pub state: http::Shared,
    _lock: std::fs::File,
}

/// Holds `<coordinator>/coordinator.lock` for the life of the process. A second instance for
/// the same workspace fails here instead of corrupting state.
fn acquire_lock(dir: &Path) -> Result<std::fs::File> {
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("coordinator.lock"))?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(std::fs::TryLockError::WouldBlock) => bail!(
            "another coordinator process is already running for this workspace ({})",
            dir.display()
        ),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

pub async fn start(
    layout: &Layout,
    clock: Arc<dyn Clock>,
    lease_cfg: LeaseConfig,
    stop: CancellationToken,
    listen_override: Option<Vec<String>>,
) -> Result<RunningCoordinator> {
    let dir: PathBuf = layout.coordinator_dir();
    let lock = acquire_lock(&dir)?;
    let mut cfg = CoordinatorConfig::load(&dir)?;
    if let Some(l) = listen_override {
        cfg.listen = l;
    }
    let ca_pem = std::fs::read_to_string(dir.join("ca.pem"))?;
    let ca_key = std::fs::read_to_string(dir.join("ca.key.pem"))?;
    let signer = Arc::new(pki::Signer::load(&cfg.workspace_id, &ca_pem, &ca_key)?);
    let ca_fingerprint =
        ache_client::pki::cert_fingerprint(&ache_client::pki::first_cert_der(&ca_pem)?);

    let mut store = Store::open(&dir.join("coordinator.sqlite"), lease_cfg)
        .map_err(|e| anyhow::anyhow!("open database: {e}"))?;
    let meta = store.meta().map_err(|e| anyhow::anyhow!("{e}"))?;
    let released = store
        .recover_after_restart(clock.now_ms())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if released > 0 {
        tracing::warn!(released, "released leases left over from the previous run");
    }
    let objects = objects::ObjectStore::open(&dir)?;

    let mut listeners = Vec::new();
    for l in &cfg.listen {
        let addr: SocketAddr = l.parse().with_context(|| format!("listen address {l}"))?;
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("bind {addr}"))?;
        listeners.push(listener);
    }
    let bound: Vec<SocketAddr> = listeners
        .iter()
        .filter_map(|l| l.local_addr().ok())
        .collect();
    let advertise = advertised_addresses(&cfg, &bound);
    let mut san_addresses = advertise.clone();
    san_addresses.extend(bound.iter().map(|a| a.to_string()));
    let (chain, key) = signer.issue_server(&san_addresses)?;
    let tls = tls_server::server_config(&ca_pem, &chain, &key)?;

    let state = Arc::new(http::AppState {
        store: Arc::new(Mutex::new(store)),
        objects,
        signer,
        clock,
        workspace_id: meta.workspace_id.clone(),
        workspace_name: meta.workspace_name.clone(),
        advertise,
        ca_fingerprint,
        quota_bytes: cfg.quota_bytes,
        disk_reserve_bytes: cfg.disk_reserve_bytes,
        work: Notify::new(),
        events: Notify::new(),
        transfers: Semaphore::new(8),
        limiter: http::RateLimiter::default(),
    });
    let app = http::router(state.clone());
    for listener in listeners {
        tokio::spawn(tls_server::serve(
            listener,
            tls.clone(),
            app.clone(),
            stop.clone(),
        ));
    }
    tokio::spawn(sweeper(state.clone(), stop.clone()));
    tracing::info!(workspace = %meta.workspace_id, addresses = ?bound, "coordinator listening");
    Ok(RunningCoordinator {
        bound,
        state,
        _lock: lock,
    })
}

async fn sweeper(state: http::Shared, stop: CancellationToken) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tick.tick() => {}
        }
        match state.read(|s, now| s.sweep(now)).await {
            Ok(n) if n > 0 => {
                state.work.notify_waiters();
                state.events.notify_waiters();
                tracing::info!(changes = n, "sweeper released expired work");
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "sweep failed"),
        }
    }
}
