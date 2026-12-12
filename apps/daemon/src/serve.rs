//! `ache-d serve`: runs the roles this device holds until Ctrl-C / SIGTERM.

use std::sync::Arc;
use std::time::Duration;

use ache_client::paths::Layout;
use ache_client::{ApiClient, DeviceIdentity};
use ache_domain::Role;
use anyhow::{Context, Result};
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

use crate::clock::{Clock, SystemClock};
use crate::coordinator::{self, store::LeaseConfig};
use crate::worker::{self, ClientHandle, WorkerTiming};

/// Test-only timing overrides via environment (`ACHE_TEST_*`; never set in production).
fn env_ms(name: &str) -> Option<i64> {
    std::env::var(name).ok().and_then(|v| v.parse().ok())
}

/// `<home>/service.lock` is held by the running service. Two services on one state directory
/// would run two workers under one identity and fight over leases.
fn service_lock(layout: &Layout) -> Result<std::fs::File> {
    std::fs::create_dir_all(&layout.home)?;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(layout.home.join("service.lock"))?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(std::fs::TryLockError::WouldBlock) => anyhow::bail!(
            "ache-d serve is already running for {} (another coordinator/worker process holds it)",
            layout.home.display()
        ),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

/// Whether a service currently holds this state directory.
pub fn service_running(layout: &Layout) -> bool {
    let Ok(f) = std::fs::OpenOptions::new()
        .write(true)
        .open(layout.home.join("service.lock"))
    else {
        return false;
    };
    match f.try_lock() {
        Ok(()) => {
            let _ = f.unlock();
            false
        }
        Err(_) => true,
    }
}

pub async fn run(layout: Layout, no_worker: bool, listen: Vec<String>) -> Result<()> {
    coordinator::recover_interrupted_init(&layout)?;
    let identity = DeviceIdentity::load(&layout)
        .context("this device is not in a workspace yet; run `ache-d init` or `ache-d join`")?;
    let _service_lock = service_lock(&layout)?;
    let stop = CancellationToken::new();
    {
        let stop = stop.clone();
        tokio::spawn(async move {
            shutdown_signal().await;
            tracing::info!("shutting down");
            stop.cancel();
        });
    }

    let mut _coordinator = None;
    if layout.coordinator_dir().join("config.json").is_file() {
        let mut cfg = LeaseConfig::default();
        if let Some(v) = env_ms("ACHE_TEST_LEASE_TTL_MS") {
            cfg.lease_ttl_ms = v;
        }
        if let Some(v) = env_ms("ACHE_TEST_NODE_LOST_MS") {
            cfg.node_lost_after_ms = v;
        }
        let running = coordinator::start(
            &layout,
            Arc::new(SystemClock),
            cfg,
            stop.clone(),
            (!listen.is_empty()).then_some(listen),
        )
        .await?;
        println!(
            "coordinator listening on {}",
            running
                .bound
                .iter()
                .map(|a| a.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
        println!("invite addresses: {}", running.state.advertise.join(", "));
        _coordinator = Some(running);
    }

    let client: ClientHandle = Arc::new(RwLock::new(Arc::new(ApiClient::new(&identity)?)));
    tokio::spawn(renewal_loop(layout.clone(), client.clone(), stop.clone()));

    let worker_task = if identity.meta.roles.has(Role::Compute) && !no_worker {
        let mut timing = WorkerTiming::default();
        if let Some(v) = env_ms("ACHE_TEST_HEARTBEAT_MS") {
            timing.heartbeat = Duration::from_millis(v as u64);
        }
        let policy = worker::WorkerPolicy::load(&layout);
        println!(
            "worker {} with {} slot(s) (change with `ache-d worker`)",
            if policy.enabled {
                "accepting work"
            } else {
                "paused"
            },
            policy.slots
        );
        let exe = std::env::current_exe().context("locate own executable for the runner")?;
        Some(tokio::spawn(worker::run(
            layout.clone(),
            client.clone(),
            exe,
            timing,
            stop.clone(),
        )))
    } else {
        None
    };
    if _coordinator.is_none() && worker_task.is_none() {
        println!(
            "nothing to run: this device hosts no coordinator and does not contribute compute"
        );
        return Ok(());
    }
    println!("ready (Ctrl-C to stop)");
    stop.cancelled().await;
    if let Some(t) = worker_task {
        let _ = tokio::time::timeout(Duration::from_secs(15), t).await;
    }
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Renews the device certificate when fewer than 7 days remain.
async fn renewal_loop(layout: Layout, client: ClientHandle, stop: CancellationToken) {
    loop {
        if let Err(e) = renew_if_due(&layout, &client, false).await {
            tracing::warn!(error = %e, "certificate renewal failed; will retry");
        }
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(Duration::from_secs(3600)) => {}
        }
    }
}

pub async fn renew_if_due(layout: &Layout, client: &ClientHandle, force: bool) -> Result<bool> {
    let mut identity = DeviceIdentity::load(layout)?;
    let now_s = SystemClock.now_ms() / 1000;
    let window = ache_domain::limits::DEVICE_CERT_RENEW_BEFORE_DAYS * 86_400;
    if !force && identity.meta.cert_not_after - now_s > window {
        return Ok(false);
    }
    let k = ache_client::pki::generate_key_and_csr(&identity.meta.device_name)?;
    let c = client.read().await.clone();
    let resp = c
        .renew_cert(&ache_domain::api::RenewCertRequest { csr_pem: k.csr_pem })
        .await?;
    let der = ache_client::pki::first_cert_der(&resp.cert_pem)?;
    anyhow::ensure!(
        ache_client::pki::cert_key_fingerprint(&der)? == k.key_fingerprint,
        "coordinator returned a certificate for a different key"
    );
    identity.save_renewed(layout, resp.cert_pem, k.key_pem)?;
    *client.write().await = Arc::new(ApiClient::new(&identity)?);
    tracing::info!(not_after = %resp.not_after, "device certificate renewed");
    Ok(true)
}
