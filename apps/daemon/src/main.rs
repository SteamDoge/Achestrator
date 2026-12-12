//! `ache-d`: one executable for every role — management CLI, worker service, coordinator.

mod cli;
mod clock;
mod coordinator;
mod mcp;
mod serve;
mod sys;
mod worker;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "ache-d",
    version,
    about = "Achestrator: private compute across your own machines"
)]
struct Cli {
    /// State directory (default: platform data dir; env ACHE_HOME).
    #[arg(long, global = true, env = "ACHE_HOME")]
    home: Option<PathBuf>,
    /// Machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new workspace on this machine (this machine becomes its coordinator).
    Init {
        /// Workspace display name.
        #[arg(long, default_value = "My workspace")]
        name: String,
        /// This device's display name.
        #[arg(long)]
        device: Option<String>,
        /// Address(es) to listen on. Default 127.0.0.1:7443 (this machine only). Use e.g.
        /// 0.0.0.0:7443 or a LAN/VPN IP to let other devices join.
        #[arg(long)]
        listen: Vec<String>,
        /// Address(es) other devices should use (host:port), written into invites.
        #[arg(long)]
        advertise: Vec<String>,
        /// Do not contribute this machine's compute.
        #[arg(long)]
        no_compute: bool,
    },
    /// Show this device's workspace membership and coordinator status.
    Status,
    /// Run the background service: coordinator (if hosted here) and worker (if enabled).
    Serve {
        /// Do not run the worker even if this device has the compute role.
        #[arg(long)]
        no_worker: bool,
        /// Override coordinator listen addresses for this run.
        #[arg(long)]
        listen: Vec<String>,
    },
    /// Owner: create a one-time invite for another device.
    Invite {
        /// Roles the new device may receive: manage, compute (comma separated).
        #[arg(long, default_value = "manage,compute")]
        roles: String,
        /// Validity in seconds (60..86400).
        #[arg(long, default_value_t = 600)]
        ttl: i64,
    },
    /// Join a workspace with an invite code from its owner.
    Join {
        /// Invite code (`ache1:...`). Omit with --resume.
        invite: Option<String>,
        /// This device's display name.
        #[arg(long)]
        name: Option<String>,
        /// Submit the request and exit without waiting for approval.
        #[arg(long)]
        no_wait: bool,
        /// Continue waiting for a previously submitted join request.
        #[arg(long)]
        resume: bool,
        /// Discard a pending join request on this device.
        #[arg(long)]
        abandon: bool,
    },
    /// Owner: list devices waiting for approval.
    Enrollments,
    /// Owner: approve a pending device (by enrollment id or device name).
    Approve {
        target: String,
        /// Roles to grant (subset of the invite's), e.g. "compute".
        #[arg(long)]
        roles: Option<String>,
    },
    /// Owner: reject a pending device.
    Reject { target: String },
    /// List devices and their roles.
    Devices,
    /// Owner: revoke a device (by id or name). Takes effect on its next request.
    Revoke { target: String },
    /// Owner: issue an mTLS identity for a third-party application (writes key/cert/CA files).
    App {
        name: String,
        /// Directory to write key.pem, cert.pem, ca.pem and connection.json into.
        #[arg(long)]
        out: PathBuf,
    },
    /// Renew this device's certificate now.
    Renew,
    /// List compute nodes with live status.
    Nodes,
    /// Show or change this machine's contribution policy (local only).
    Worker {
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        #[arg(long)]
        disable: bool,
        /// Concurrent attempts this machine accepts.
        #[arg(long)]
        slots: Option<u32>,
    },
    /// Upload files and submit a file.sha256.v1 job.
    Submit {
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Run only on this node (id or name).
        #[arg(long, conflicts_with = "pool")]
        node: Option<String>,
        /// Run on any of these nodes (comma separated ids or names).
        #[arg(long)]
        pool: Option<String>,
        /// Seconds the job may wait in the queue.
        #[arg(long, default_value_t = 3600)]
        queue_ttl: u64,
        /// Per-attempt run timeout in seconds.
        #[arg(long, default_value_t = 120)]
        timeout: u64,
        /// Wait until the job finishes.
        #[arg(long)]
        wait: bool,
        /// After --wait, download results here.
        #[arg(long, requires = "wait")]
        out: Option<PathBuf>,
    },
    /// List jobs.
    Jobs {
        #[arg(long, default_value_t = 20)]
        limit: u32,
    },
    /// Show a job and its shards.
    Job { job_id: String },
    /// Cancel a job.
    Cancel { job_id: String },
    /// Download verified results of a job.
    Fetch {
        job_id: String,
        #[arg(long, default_value = ".")]
        out: PathBuf,
    },
    /// Follow workspace events.
    Watch,
    /// Run the local stdio MCP server for agents (compute_* tools) under an owner policy.
    Mcp {
        /// Application identity directory written by `ache-d app <name> --out <dir>`.
        #[arg(long)]
        app: PathBuf,
        /// Owner-controlled policy file (presets, input roots, output root, targets).
        #[arg(long)]
        policy: PathBuf,
        /// Directory for plans and job references (default: <app>/mcp-state).
        #[arg(long)]
        state: Option<PathBuf>,
    },
    /// Internal: execute one template attempt (spawned by the worker).
    #[command(hide = true)]
    Runner {
        template: String,
        input: PathBuf,
        output: PathBuf,
    },
}

fn main() {
    let cli = Cli::parse();
    if let Cmd::Runner {
        template,
        input,
        output,
    } = &cli.cmd
    {
        std::process::exit(worker::runner::runner_main(template, input, output));
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let code = rt.block_on(cli::dispatch(cli));
    std::process::exit(code);
}
