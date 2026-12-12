//! Command implementations. Human output by default; `--json` prints one JSON document.

use std::path::{Path, PathBuf};
use std::time::Duration;

use ache_client::identity::IdentityMeta;
use ache_client::paths::{create_private_dir, write_atomic, Layout};
use ache_client::{ApiClient, DeviceIdentity};
use ache_domain::api::*;
use ache_domain::{JobState, Placement, Role, Roles};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::coordinator::{self, InitOptions};
use crate::worker::WorkerPolicy;
use crate::{Cli, Cmd};

pub async fn dispatch(cli: Cli) -> i32 {
    let layout = Layout::new(
        cli.home
            .clone()
            .unwrap_or_else(ache_client::paths::default_home),
    );
    let filter = if matches!(cli.cmd, Cmd::Serve { .. }) {
        "info"
    } else {
        "warn"
    };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("ACHE_LOG")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(filter)),
        )
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .try_init();
    let json = cli.json;
    match run(cli, layout).await {
        Ok(()) => 0,
        Err(e) => {
            if json {
                let code = e
                    .downcast_ref::<ache_client::ApiError>()
                    .and_then(|a| a.code())
                    .map(|c| c.as_str().to_string())
                    .or_else(|| e.downcast_ref::<CliError>().map(|c| c.code.to_string()))
                    .unwrap_or_else(|| "error".into());
                println!(
                    "{}",
                    serde_json::json!({"error": {"code": code, "message": format!("{e:#}")}})
                );
            } else {
                eprintln!("error: {e:#}");
            }
            1
        }
    }
}

/// Local (non-HTTP) failures that scripts and the desktop host need to tell apart. The code is
/// printed as `error.code` with `--json`; it is part of the CLI contract.
#[derive(Debug)]
struct CliError {
    code: &'static str,
    message: &'static str,
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for CliError {}

fn out<T: Serialize>(json: bool, value: &T, human: impl FnOnce()) {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(value).unwrap_or_default()
        );
    } else {
        human();
    }
}

fn client(layout: &Layout) -> Result<(DeviceIdentity, ApiClient)> {
    let id = DeviceIdentity::load(layout)
        .context("this device is not in a workspace yet; run `ache-d init` or `ache-d join`")?;
    let c = ApiClient::new(&id)?;
    Ok((id, c))
}

fn default_device_name() -> String {
    sysinfo::System::host_name()
        .ok()
        .map(|h| {
            h.chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect::<String>()
        })
        .filter(|h| !h.trim().is_empty())
        .unwrap_or_else(|| "this-device".into())
}

async fn run(cli: Cli, layout: Layout) -> Result<()> {
    let json = cli.json;
    match cli.cmd {
        Cmd::Init {
            name,
            device,
            listen,
            advertise,
            no_compute,
        } => {
            let meta = coordinator::init_workspace(
                &layout,
                &InitOptions {
                    workspace_name: name,
                    device_name: device.unwrap_or_else(default_device_name),
                    listen,
                    advertise,
                    compute: !no_compute,
                },
            )?;
            if !no_compute {
                WorkerPolicy::default().save(&layout)?;
            }
            out(json, &meta, || {
                println!(
                    "workspace \"{}\" created ({})",
                    meta.workspace_name, meta.workspace_id
                );
                println!(
                    "  this device:      {} ({})",
                    meta.device_name, meta.device_id
                );
                println!("  CA fingerprint:   {}", meta.ca_fingerprint);
                println!("  state directory:  {}", layout.home.display());
                println!(
                    "Back up {} — it holds the workspace CA key and database.",
                    layout.coordinator_dir().display()
                );
                println!(
                    "Next: `ache-d serve` to start, then `ache-d invite` for each other device."
                );
            });
        }
        Cmd::Status => status(&layout, json).await?,
        Cmd::Serve { no_worker, listen } => crate::serve::run(layout, no_worker, listen).await?,
        Cmd::Invite { roles, ttl } => {
            let roles =
                Roles::parse_text(&roles).ok_or_else(|| anyhow!("unknown role in {roles:?}"))?;
            let (_, c) = client(&layout)?;
            let r = c
                .create_invite(&CreateInviteRequest {
                    roles,
                    ttl_s: Some(ttl),
                })
                .await?;
            out(json, &r, || {
                println!("{}", r.invite);
                println!();
                println!(
                    "Give this code to the new device over a trusted channel. It is single-use"
                );
                println!("and expires at {}. On the new device run:", r.expires_at);
                println!("  ache-d join <code> --name <device-name>");
                println!(
                    "Coordinator addresses in the code: {}",
                    r.addresses.join(", ")
                );
            });
        }
        Cmd::Join {
            invite,
            name,
            no_wait,
            resume,
            abandon,
        } => join(&layout, invite, name, no_wait, resume, abandon, json).await?,
        Cmd::Enrollments => {
            let (_, c) = client(&layout)?;
            let r = c.list_enrollments().await?;
            out(json, &r, || {
                if r.enrollments.is_empty() {
                    println!("no devices waiting for approval");
                }
                for e in &r.enrollments {
                    println!(
                        "{}  {:<24} code {}  roles≤{}  since {}",
                        e.enrollment_id,
                        e.device_name,
                        ache_client::pki::short_code(&e.key_fingerprint),
                        e.max_roles.to_text(),
                        e.created_at
                    );
                }
                if !r.enrollments.is_empty() {
                    println!("Compare the code with the one shown on the joining device, then `ache-d approve <id|name>`.");
                }
            });
        }
        Cmd::Approve { target, roles } => {
            let (_, c) = client(&layout)?;
            let id = resolve_enrollment(&c, &target).await?;
            let roles = match roles {
                Some(r) => {
                    Some(Roles::parse_text(&r).ok_or_else(|| anyhow!("unknown role in {r:?}"))?)
                }
                None => None,
            };
            let v = c.approve(&id, &ApproveRequest { roles }).await?;
            out(json, &v, || {
                println!(
                    "approved {} as {} with roles {}",
                    v.device_name,
                    v.principal_id.clone().unwrap_or_default(),
                    v.roles.map(|r| r.to_text()).unwrap_or_default()
                )
            });
        }
        Cmd::Reject { target } => {
            let (_, c) = client(&layout)?;
            let id = resolve_enrollment(&c, &target).await?;
            let v = c.reject(&id).await?;
            out(json, &v, || println!("rejected {}", v.device_name));
        }
        Cmd::Devices => {
            let (id, c) = client(&layout)?;
            let r = c.principals().await?;
            out(json, &r, || {
                for p in &r.principals {
                    let me = if p.id == id.meta.device_id {
                        " (this device)"
                    } else {
                        ""
                    };
                    let state = match &p.revoked_at {
                        Some(t) => format!("revoked {t}"),
                        None => format!(
                            "cert until {}",
                            p.cert_not_after.clone().unwrap_or_default()
                        ),
                    };
                    println!(
                        "{}  {:<24} {:<22} {}{}",
                        p.id,
                        p.name,
                        p.roles.to_text(),
                        state,
                        me
                    );
                }
            });
        }
        Cmd::Revoke { target } => {
            let (_, c) = client(&layout)?;
            let list = c.principals().await?;
            let p = list
                .principals
                .iter()
                .find(|p| p.id == target || (p.name == target && p.revoked_at.is_none()))
                .ok_or_else(|| anyhow!("no device named or with id {target:?}"))?;
            let v = c.revoke(&p.id).await?;
            out(json, &v, || {
                println!(
                    "revoked {} ({}). Its running work is released to other nodes;",
                    v.name, v.id
                );
                println!("data it already received cannot be recalled.");
            });
        }
        Cmd::App { name, out: dir } => {
            let (_, c) = client(&layout)?;
            if dir.join("key.pem").exists() {
                bail!(
                    "{} already contains key.pem; choose an empty directory",
                    dir.display()
                );
            }
            let k = ache_client::pki::generate_key_and_csr(&name)?;
            let r = c
                .create_app(&CreateAppRequest {
                    name,
                    csr_pem: k.csr_pem,
                })
                .await?;
            create_private_dir(&dir)?;
            write_atomic(&dir.join("key.pem"), k.key_pem.as_bytes(), true)?;
            write_atomic(&dir.join("cert.pem"), r.cert_pem.as_bytes(), false)?;
            write_atomic(&dir.join("ca.pem"), r.ca_pem.as_bytes(), false)?;
            let conn = serde_json::json!({
                "workspace_id": r.workspace_id,
                "server_name": r.server_name,
                "addresses": r.addresses,
                "principal_id": r.principal.id,
            });
            write_atomic(
                &dir.join("connection.json"),
                &serde_json::to_vec_pretty(&conn)?,
                false,
            )?;
            out(json, &conn, || {
                println!(
                    "application identity {} ({}) written to {}",
                    r.principal.name,
                    r.principal.id,
                    dir.display()
                );
                println!("It can upload, submit, read and cancel only its own jobs. Revoke with `ache-d revoke {}`.", r.principal.id);
                println!("Verify the server as {} (or by address) against ca.pem; present cert.pem/key.pem.", r.server_name);
            });
        }
        Cmd::Renew => {
            let id = DeviceIdentity::load(&layout)?;
            let handle = std::sync::Arc::new(tokio::sync::RwLock::new(std::sync::Arc::new(
                ApiClient::new(&id)?,
            )));
            crate::serve::renew_if_due(&layout, &handle, true).await?;
            let id = DeviceIdentity::load(&layout)?;
            out(json, &id.meta, || {
                println!(
                    "certificate renewed; valid until {}",
                    crate::clock::rfc3339(id.meta.cert_not_after * 1000)
                )
            });
        }
        Cmd::Nodes => {
            let (_, c) = client(&layout)?;
            let r = c.nodes().await?;
            out(json, &r, || print_nodes(&r));
        }
        Cmd::Worker {
            enable,
            disable,
            slots,
        } => {
            let mut p = WorkerPolicy::load(&layout);
            if enable {
                p.enabled = true;
            }
            if disable {
                p.enabled = false;
            }
            if let Some(s) = slots {
                if s == 0 || s > 256 {
                    bail!("--slots must be 1..=256");
                }
                p.slots = s;
            }
            if enable || disable || slots.is_some() {
                p.save(&layout)?;
            }
            out(json, &p, || {
                println!(
                    "worker {} · {} slot(s). A running `ache-d serve` picks this up within seconds;",
                    if p.enabled { "accepting new work" } else { "paused (running work finishes)" },
                    p.slots
                );
                println!("only this machine can change it.");
            });
        }
        Cmd::Submit {
            files,
            node,
            pool,
            queue_ttl,
            timeout,
            wait,
            out: out_dir,
        } => {
            submit(
                &layout, files, node, pool, queue_ttl, timeout, wait, out_dir, json,
            )
            .await?
        }
        Cmd::Jobs { limit } => {
            let (_, c) = client(&layout)?;
            let r = c.jobs(None, limit).await?;
            out(json, &r, || {
                if r.jobs.is_empty() {
                    println!("no jobs yet");
                }
                for j in &r.jobs {
                    println!(
                        "{}  {:<10} {:>3}/{:<3} done  {:<8} {}",
                        j.job_id,
                        j.state.as_str(),
                        j.counts.succeeded,
                        j.counts.total(),
                        j.placement.mode(),
                        j.created_at
                    );
                }
            });
        }
        Cmd::Job { job_id } => {
            let (_, c) = client(&layout)?;
            let d = c.job(&job_id).await?;
            let names = node_names(&c).await;
            out(json, &d, || print_job(&d, &names));
        }
        Cmd::Cancel { job_id } => {
            let (_, c) = client(&layout)?;
            let r = c.cancel_job(&job_id).await?;
            out(json, &r, || {
                let msg = match r.state {
                    JobState::Cancelling => "cancel requested; waiting for running nodes to stop",
                    JobState::Cancelled => "cancelled",
                    _ => "job already finished; nothing to cancel",
                };
                println!("{}: {} ({})", r.job_id, msg, r.state.as_str());
            });
        }
        Cmd::Fetch { job_id, out: dir } => {
            let (_, c) = client(&layout)?;
            let m = fetch(&c, &job_id, &dir).await?;
            out(json, &m, || print_manifest(&m, &dir));
        }
        Cmd::Watch => watch(&layout, json).await?,
        Cmd::Mcp { app, policy, state } => {
            crate::mcp::run(crate::mcp::Options {
                app_dir: app,
                policy,
                state,
            })
            .await?
        }
        Cmd::Runner { .. } => unreachable!("handled in main"),
    }
    Ok(())
}

// ---- status -----------------------------------------------------------------------------------

#[derive(Serialize)]
struct StatusOut {
    home: String,
    identity: Option<IdentityMeta>,
    hosts_coordinator: bool,
    /// An `ache-d serve` process is running for this state directory.
    service_running: bool,
    coordinator_reachable: bool,
    coordinator_error: Option<String>,
    info: Option<InfoResponse>,
    worker: WorkerPolicy,
    pending_join: bool,
}

async fn status(layout: &Layout, json: bool) -> Result<()> {
    coordinator::recover_interrupted_init(layout)?;
    let identity = DeviceIdentity::load(layout).ok();
    let mut s = StatusOut {
        home: layout.home.display().to_string(),
        identity: identity.as_ref().map(|i| i.meta.clone()),
        hosts_coordinator: layout.coordinator_dir().join("config.json").is_file(),
        service_running: crate::serve::service_running(layout),
        coordinator_reachable: false,
        coordinator_error: None,
        info: None,
        worker: WorkerPolicy::load(layout),
        pending_join: layout.pending_join().join("state.json").is_file(),
    };
    if let Some(id) = &identity {
        let c = ApiClient::new(id)?;
        match tokio::time::timeout(Duration::from_secs(8), c.info()).await {
            Ok(Ok(info)) => {
                s.coordinator_reachable = true;
                s.info = Some(info);
            }
            Ok(Err(e)) => s.coordinator_error = Some(e.to_string()),
            Err(_) => s.coordinator_error = Some("timed out".into()),
        }
    }
    out(json, &s, || {
        println!("state directory: {}", s.home);
        let Some(m) = &s.identity else {
            if s.pending_join {
                println!("join request pending — run `ache-d join --resume`");
            } else {
                println!("not in a workspace — run `ache-d init` (new) or `ache-d join <code>`");
            }
            return;
        };
        println!("workspace:   {} ({})", m.workspace_name, m.workspace_id);
        println!(
            "device:      {} ({}) roles {}",
            m.device_name,
            m.device_id,
            m.roles.to_text()
        );
        println!(
            "certificate: valid until {}",
            crate::clock::rfc3339(m.cert_not_after * 1000)
        );
        println!("CA:          {}", m.ca_fingerprint);
        println!(
            "coordinator: {}{}",
            m.addresses.join(", "),
            if s.hosts_coordinator {
                " (hosted on this device)"
            } else {
                ""
            }
        );
        match (&s.info, &s.coordinator_error) {
            (Some(i), _) => println!(
                "             reachable · API v{}.{} · server {} · storage {}/{} bytes",
                i.api_major,
                i.api_minor,
                i.server_version,
                i.limits.workspace_used_bytes,
                i.limits.workspace_quota_bytes
            ),
            (None, Some(e)) => println!("             NOT reachable: {e}"),
            _ => {}
        }
        println!(
            "service:     {}",
            if s.service_running {
                "running"
            } else {
                "not running — start with `ache-d serve`"
            }
        );
        if m.roles.has(Role::Compute) {
            println!(
                "worker:      {} · {} slot(s)",
                if s.worker.enabled {
                    "accepting work"
                } else {
                    "paused"
                },
                s.worker.slots
            );
        }
    });
    Ok(())
}

// ---- join -------------------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct PendingJoin {
    invite: InvitePayload,
    enrollment_id: String,
    device_name: String,
    key_fingerprint: String,
}

#[derive(Serialize)]
struct JoinOut {
    state: EnrollmentState,
    enrollment_id: String,
    verification_code: String,
    key_fingerprint: String,
    identity: Option<IdentityMeta>,
}

async fn join(
    layout: &Layout,
    invite: Option<String>,
    name: Option<String>,
    no_wait: bool,
    resume: bool,
    abandon: bool,
    json: bool,
) -> Result<()> {
    let pending_dir = layout.pending_join();
    if abandon {
        std::fs::remove_dir_all(&pending_dir).ok();
        out(json, &serde_json::json!({"abandoned": true}), || {
            println!("pending join request discarded")
        });
        return Ok(());
    }
    if DeviceIdentity::exists(layout) {
        bail!("this device already belongs to a workspace (see `ache-d status`)");
    }
    if !resume {
        if pending_dir.join("state.json").is_file() {
            bail!("a join request is already pending; use `ache-d join --resume` or `--abandon`");
        }
        let code = invite.ok_or_else(|| anyhow!("an invite code is required"))?;
        let payload = ache_client::invite::decode(&code)?;
        let device_name = name.unwrap_or_else(default_device_name);
        if !ache_domain::is_valid_display_name(&device_name) {
            bail!("device name must be 1-64 printable characters");
        }
        let k = ache_client::pki::generate_key_and_csr(&device_name)?;
        let c = ApiClient::for_enrollment(&payload)?;
        let v = c
            .enroll(&EnrollRequest {
                workspace_id: payload.w.clone(),
                invite_secret: payload.s.clone(),
                device_name: device_name.clone(),
                csr_pem: k.csr_pem,
            })
            .await?;
        create_private_dir(&pending_dir)?;
        write_atomic(&pending_dir.join("key.pem"), k.key_pem.as_bytes(), true)?;
        let state = PendingJoin {
            invite: payload,
            enrollment_id: v.enrollment_id.clone(),
            device_name,
            key_fingerprint: k.key_fingerprint.clone(),
        };
        write_atomic(
            &pending_dir.join("state.json"),
            &serde_json::to_vec_pretty(&state)?,
            true,
        )?;
        if !json {
            println!(
                "join request sent. Verification code: {}",
                ache_client::pki::short_code(&k.key_fingerprint)
            );
            println!(
                "On the owner's device run `ache-d enrollments`, check the code matches, then"
            );
            println!("  ache-d approve {}", state.device_name);
        }
        if no_wait {
            out(
                json,
                &JoinOut {
                    state: v.state,
                    enrollment_id: v.enrollment_id,
                    verification_code: ache_client::pki::short_code(&k.key_fingerprint),
                    key_fingerprint: k.key_fingerprint,
                    identity: None,
                },
                || println!("run `ache-d join --resume` after approval"),
            );
            return Ok(());
        }
    }
    let state: PendingJoin = serde_json::from_slice(
        &std::fs::read(pending_dir.join("state.json"))
            .context("no pending join request on this device")?,
    )?;
    let key_pem = std::fs::read_to_string(pending_dir.join("key.pem"))?;
    let c = ApiClient::for_enrollment(&state.invite)?;
    if !json {
        println!(
            "waiting for approval (Ctrl-C to stop; `ache-d join --resume` continues later)..."
        );
    }
    let started = std::time::Instant::now();
    let view = loop {
        match c.enrollment(&state.enrollment_id).await {
            Ok(v) if v.state == EnrollmentState::Pending => {}
            Ok(v) => break v,
            Err(e) if e.is_retryable() => {
                tracing::warn!(error = %e, "coordinator not reachable, retrying")
            }
            Err(e) => return Err(e.into()),
        }
        if no_wait || started.elapsed() > Duration::from_secs(15 * 60) {
            out(
                json,
                &JoinOut {
                    state: EnrollmentState::Pending,
                    enrollment_id: state.enrollment_id.clone(),
                    verification_code: ache_client::pki::short_code(&state.key_fingerprint),
                    key_fingerprint: state.key_fingerprint.clone(),
                    identity: None,
                },
                || println!("still pending; run `ache-d join --resume` later"),
            );
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    };
    match view.state {
        EnrollmentState::Approved => {}
        EnrollmentState::Rejected => {
            std::fs::remove_dir_all(&pending_dir).ok();
            return Err(CliError {
                code: "enrollment_rejected",
                message: "the owner rejected this device",
            }
            .into());
        }
        _ => {
            std::fs::remove_dir_all(&pending_dir).ok();
            return Err(CliError {
                code: "enrollment_expired",
                message: "the join request expired; ask for a new invite",
            }
            .into());
        }
    }
    let cert_pem = view
        .cert_pem
        .clone()
        .ok_or_else(|| anyhow!("approved enrollment without certificate"))?;
    let ca_pem = view
        .ca_pem
        .clone()
        .ok_or_else(|| anyhow!("approved enrollment without CA"))?;
    let der = ache_client::pki::first_cert_der(&cert_pem)?;
    if ache_client::pki::cert_key_fingerprint(&der)? != state.key_fingerprint {
        bail!("coordinator returned a certificate for a different key; refusing");
    }
    let ca_der = ache_client::pki::first_cert_der(&ca_pem)?;
    if ache_client::pki::cert_fingerprint(&ca_der) != state.invite.f {
        bail!("coordinator CA does not match the invite fingerprint; refusing");
    }
    let roles = view.roles.unwrap_or_default();
    let identity = DeviceIdentity {
        meta: IdentityMeta {
            workspace_id: state.invite.w.clone(),
            workspace_name: view.workspace_name.clone().unwrap_or_default(),
            device_id: view.principal_id.clone().unwrap_or_default(),
            device_name: state.device_name.clone(),
            addresses: state.invite.a.clone(),
            ca_fingerprint: state.invite.f.clone(),
            roles,
            cert_not_after: ache_client::pki::cert_not_after(&der)?,
        },
        ca_pem,
        cert_pem,
        key_pem,
    };
    identity.save(layout)?;
    if roles.has(Role::Compute) && !layout.worker_policy().is_file() {
        WorkerPolicy::default().save(layout)?;
    }
    std::fs::remove_dir_all(&pending_dir).ok();
    // Verify the new identity end to end over mTLS.
    let info = ApiClient::new(&identity)?.info().await?;
    out(
        json,
        &JoinOut {
            state: EnrollmentState::Approved,
            enrollment_id: state.enrollment_id,
            verification_code: ache_client::pki::short_code(&state.key_fingerprint),
            key_fingerprint: state.key_fingerprint,
            identity: Some(identity.meta.clone()),
        },
        || {
            println!(
                "joined workspace \"{}\" as {} with roles {}",
                info.workspace_name,
                identity.meta.device_name,
                roles.to_text()
            );
            if roles.has(Role::Compute) {
                println!("run `ache-d serve` to start contributing compute");
            }
        },
    );
    Ok(())
}

async fn resolve_enrollment(c: &ApiClient, target: &str) -> Result<String> {
    if target.starts_with("e-") {
        return Ok(target.to_string());
    }
    let list = c.list_enrollments().await?;
    let matches: Vec<_> = list
        .enrollments
        .iter()
        .filter(|e| e.device_name == target)
        .collect();
    match matches.as_slice() {
        [one] => Ok(one.enrollment_id.clone()),
        [] => bail!("no pending device named {target:?} (see `ache-d enrollments`)"),
        _ => bail!("several pending devices are named {target:?}; use the enrollment id"),
    }
}

// ---- jobs -------------------------------------------------------------------------------------

async fn node_names(c: &ApiClient) -> std::collections::HashMap<String, String> {
    c.nodes()
        .await
        .map(|l| l.nodes.into_iter().map(|n| (n.id, n.name)).collect())
        .unwrap_or_default()
}

async fn resolve_node(c: &ApiClient, target: &str) -> Result<String> {
    let nodes = c.nodes().await?.nodes;
    if let Some(n) = nodes.iter().find(|n| n.id == target) {
        return Ok(n.id.clone());
    }
    let named: Vec<_> = nodes.iter().filter(|n| n.name == target).collect();
    match named.as_slice() {
        [one] => Ok(one.id.clone()),
        [] => bail!("no compute node named {target:?} (see `ache-d nodes`)"),
        _ => bail!("several nodes are named {target:?}; use the node id"),
    }
}

#[derive(Serialize)]
struct SubmitOut {
    job_id: String,
    state: JobState,
    uploaded_bytes: u64,
    detail: Option<JobDetail>,
    manifest: Option<Manifest>,
}

#[allow(clippy::too_many_arguments)]
async fn submit(
    layout: &Layout,
    files: Vec<PathBuf>,
    node: Option<String>,
    pool: Option<String>,
    queue_ttl: u64,
    timeout: u64,
    wait: bool,
    out_dir: Option<PathBuf>,
    json: bool,
) -> Result<()> {
    let (_, c) = client(layout)?;
    let info = c.info().await?;
    if info.api_major != ache_domain::API_MAJOR {
        bail!(
            "coordinator speaks API v{} but this client speaks v{}; upgrade before submitting",
            info.api_major,
            ache_domain::API_MAJOR
        );
    }
    let placement = if let Some(n) = node {
        Placement::Pinned {
            node: resolve_node(&c, &n).await?,
        }
    } else if let Some(p) = pool {
        let mut nodes = Vec::new();
        for n in p.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            nodes.push(resolve_node(&c, n).await?);
        }
        Placement::Pool { nodes }
    } else {
        Placement::Auto
    };
    let mut inputs = Vec::new();
    let mut names = Vec::new();
    let mut total = 0u64;
    for f in &files {
        let meta = std::fs::metadata(f).with_context(|| format!("{}", f.display()))?;
        if !meta.is_file() {
            bail!("{} is not a regular file", f.display());
        }
        let (digest, size) = ache_client::api::hash_file(f).await?;
        if inputs.contains(&digest) {
            if !json {
                eprintln!("skipping {}: same content as an earlier file", f.display());
            }
            continue;
        }
        if !json {
            eprintln!("uploading {} ({} bytes)", f.display(), size);
        }
        c.upload_file_as(f, &digest, size).await?;
        total += size;
        inputs.push(digest);
        names.push(
            f.file_name()
                .map(|n| n.to_string_lossy().chars().take(255).collect())
                .unwrap_or_default(),
        );
    }
    let req = SubmitJobRequest {
        template: ache_domain::template::FILE_SHA256_V1.into(),
        inputs,
        input_names: Some(names),
        placement,
        queue_ttl_s: queue_ttl,
        run_timeout_s: timeout,
    };
    req.validate().map_err(|e| anyhow!(e))?;
    let key = ache_client::random_hex(16);
    // Retry transport failures with the same key and body: the coordinator deduplicates.
    let mut resp = None;
    for i in 0..4 {
        match c.submit_job(&req, &key).await {
            Ok(r) => {
                resp = Some(r);
                break;
            }
            Err(e) if e.is_retryable() && i < 3 => {
                tokio::time::sleep(Duration::from_secs(1 << i)).await
            }
            Err(e) => return Err(e.into()),
        }
    }
    let resp = resp.expect("submitted");
    if !json {
        println!(
            "submitted job {} ({} input(s), {} bytes)",
            resp.job_id,
            req.inputs.len(),
            total
        );
    }
    let mut result = SubmitOut {
        job_id: resp.job_id.clone(),
        state: resp.state,
        uploaded_bytes: total,
        detail: None,
        manifest: None,
    };
    if wait {
        let d = wait_for_job(&c, &resp.job_id, json).await?;
        result.state = d.summary.state;
        if !json {
            print_job(&d, &node_names(&c).await);
        }
        if let Some(dir) = out_dir {
            let m = fetch(&c, &resp.job_id, &dir).await?;
            if !json {
                print_manifest(&m, &dir);
            }
            result.manifest = Some(m);
        }
        result.detail = Some(d);
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    }
    Ok(())
}

/// Waits for a terminal state using the event stream as a wake-up and the snapshot as truth.
async fn wait_for_job(c: &ApiClient, job_id: &str, quiet: bool) -> Result<JobDetail> {
    let mut d = c.job(job_id).await?;
    let mut cursor = d.event_cursor;
    let mut last_line = String::new();
    loop {
        if d.summary.state.is_terminal() {
            return Ok(d);
        }
        if !quiet {
            let line = format!(
                "  {} · {}/{} done{}",
                d.summary.state.as_str(),
                d.summary.counts.succeeded,
                d.summary.counts.total(),
                if d.waiting_reasons.is_empty() {
                    String::new()
                } else {
                    format!(" · waiting: {}", d.waiting_reasons.join(", "))
                }
            );
            if line != last_line {
                eprintln!("{line}");
                last_line = line;
            }
        }
        match c.events(cursor, 10_000).await {
            Ok(page) => cursor = page.next_cursor,
            Err(e) if e.code() == Some(ache_domain::ErrorCode::CursorExpired) => {}
            Err(e) if e.is_retryable() => tokio::time::sleep(Duration::from_secs(2)).await,
            Err(e) => return Err(e.into()),
        }
        d = c.job(job_id).await?;
        if cursor < d.event_cursor && d.event_cursor - cursor > 10_000 {
            cursor = d.event_cursor;
        }
    }
}

#[derive(Serialize, Deserialize)]
struct ManifestEntry {
    ordinal: u32,
    input_name: Option<String>,
    input_digest: String,
    state: String,
    result_digest: Option<String>,
    result_file: Option<String>,
    /// For file.sha256.v1: the computed digest (result content without LF).
    value: Option<String>,
    error: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    job_id: String,
    state: String,
    template: String,
    entries: Vec<ManifestEntry>,
}

async fn fetch(c: &ApiClient, job_id: &str, dir: &Path) -> Result<Manifest> {
    let d = c.job(job_id).await?;
    std::fs::create_dir_all(dir)?;
    let mut entries = Vec::new();
    for s in &d.shards {
        let mut e = ManifestEntry {
            ordinal: s.ordinal,
            input_name: s.input_name.clone(),
            input_digest: s.input_digest.clone(),
            state: s.state.as_str().to_string(),
            result_digest: s.result_digest.clone(),
            result_file: None,
            value: None,
            error: s
                .error
                .as_ref()
                .map(|e| format!("{}: {}", e.code, e.message)),
        };
        if let Some(rd) = &s.result_digest {
            let file = format!("{:04}.result", s.ordinal);
            let path = dir.join(&file);
            c.download_result(job_id, s.ordinal, rd, &path).await?;
            if d.summary.template == ache_domain::template::FILE_SHA256_V1 {
                e.value = Some(std::fs::read_to_string(&path)?.trim_end().to_string());
            }
            e.result_file = Some(file);
        }
        entries.push(e);
    }
    let m = Manifest {
        job_id: job_id.to_string(),
        state: d.summary.state.as_str().to_string(),
        template: d.summary.template.clone(),
        entries,
    };
    write_atomic(
        &dir.join("manifest.json"),
        &serde_json::to_vec_pretty(&m)?,
        false,
    )?;
    Ok(m)
}

async fn watch(layout: &Layout, json: bool) -> Result<()> {
    let (_, c) = client(layout)?;
    let mut cursor = c.jobs(None, 1).await?.event_cursor;
    if !json {
        eprintln!("following events from #{cursor} (Ctrl-C to stop)");
    }
    loop {
        match c.events(cursor, ache_domain::limits::LONG_POLL_MS).await {
            Ok(page) => {
                for e in &page.events {
                    if json {
                        println!("{}", serde_json::to_string(e)?);
                    } else {
                        println!(
                            "#{} {} {} {} rev {}",
                            e.id,
                            e.at,
                            e.job_id.clone().unwrap_or_default(),
                            e.state.clone().unwrap_or_default(),
                            e.revision.unwrap_or_default()
                        );
                    }
                }
                cursor = page.next_cursor;
            }
            Err(e) if e.code() == Some(ache_domain::ErrorCode::CursorExpired) => {
                cursor = c.jobs(None, 1).await?.event_cursor;
                eprintln!("event cursor expired; resynced from snapshot");
            }
            Err(e) if e.is_retryable() => {
                eprintln!("coordinator unreachable ({e}); retrying");
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
            Err(e) => return Err(e.into()),
        }
    }
}

// ---- printing ---------------------------------------------------------------------------------

fn fmt_bytes(b: Option<u64>) -> String {
    match b {
        None => "unknown".into(),
        Some(b) if b >= 1 << 30 => format!("{:.1} GiB", b as f64 / (1u64 << 30) as f64),
        Some(b) if b >= 1 << 20 => format!("{:.1} MiB", b as f64 / (1u64 << 20) as f64),
        Some(b) => format!("{b} B"),
    }
}

fn print_nodes(r: &NodeList) {
    if r.nodes.is_empty() {
        println!("no compute nodes yet — invite a device with the compute role");
    }
    for n in &r.nodes {
        let status = if !n.online {
            "offline"
        } else if !n.accepting {
            "paused"
        } else if n.active_leases > 0 {
            "running"
        } else {
            "ready"
        };
        let caps = n.capabilities.as_ref();
        println!(
            "{:<24} {:<8} {}/{} slots busy  {} {}  cpu {}  mem free {}  [{}]",
            n.name,
            status,
            n.active_leases,
            n.slots,
            caps.map(|c| c.os.as_str()).unwrap_or("?"),
            caps.map(|c| c.arch.as_str()).unwrap_or("?"),
            caps.and_then(|c| c.cpu_logical)
                .map(|c| c.to_string())
                .unwrap_or_else(|| "?".into()),
            fmt_bytes(caps.and_then(|c| c.memory_available_bytes)),
            n.id
        );
        if !n.not_ready.is_empty() {
            println!(
                "{:<24} not taking work: {} (last seen {})",
                "",
                n.not_ready.join(", "),
                n.last_seen.clone().unwrap_or_else(|| "never".into())
            );
        }
    }
}

fn print_job(d: &JobDetail, names: &std::collections::HashMap<String, String>) {
    let s = &d.summary;
    println!(
        "job {} · {} · {} · {}/{} succeeded, {} failed, {} cancelled",
        s.job_id,
        s.state.as_str(),
        s.placement.mode(),
        s.counts.succeeded,
        s.counts.total(),
        s.counts.failed,
        s.counts.cancelled
    );
    for sh in &d.shards {
        let node = sh
            .node
            .as_ref()
            .map(|n| names.get(n).cloned().unwrap_or_else(|| n.clone()))
            .unwrap_or_else(|| "-".into());
        println!(
            "  #{:<3} {:<10} try {} on {:<16} {}{}",
            sh.ordinal,
            sh.state.as_str(),
            sh.attempts,
            node,
            sh.input_name
                .clone()
                .unwrap_or_else(|| sh.input_digest[..12].to_string()),
            sh.error
                .as_ref()
                .map(|e| format!("  ({}: {})", e.code, e.message))
                .unwrap_or_default()
        );
    }
    if !d.waiting_reasons.is_empty() {
        println!("  waiting: {}", d.waiting_reasons.join(", "));
    }
}

fn print_manifest(m: &Manifest, dir: &Path) {
    for e in &m.entries {
        match &e.value {
            Some(v) => println!("{}  {}", v, e.input_name.clone().unwrap_or_default()),
            None => println!(
                "{:<64}  {} ({})",
                e.state,
                e.input_name.clone().unwrap_or_default(),
                e.error.clone().unwrap_or_default()
            ),
        }
    }
    println!("results and manifest.json written to {}", dir.display());
}
