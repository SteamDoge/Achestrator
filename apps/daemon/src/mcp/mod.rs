//! `ache-d mcp`: a local stdio MCP server that lets an agent use workspace compute under the
//! owner's presets (T11, ADR 0006). Tool contract: contracts/mcp/tools.v1.json.
//!
//! Transport: newline-delimited JSON-RPC 2.0 on stdin/stdout; logs go to stderr only. Both MCP
//! eras are served: the legacy `initialize` handshake (2024-11-05 … 2025-11-25) and the
//! stateless 2026-07-28 revision (`server/discover`, per-request `_meta` protocol version).
//! Requests run concurrently so `ping` and `notifications/cancelled` work during a long wait.

mod policy;
mod tools;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use tools::Tools;

const MODERN_VERSIONS: &[&str] = &["2026-07-28"];
const LEGACY_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const TOOLS_JSON: &str = include_str!("../../../../contracts/mcp/tools.v1.json");

const INSTRUCTIONS: &str = "Achestrator runs heavy steps on the user's own compute nodes under \
local presets. Flow: compute_list → compute_plan → (only if decision is allowed) compute_submit → \
compute_wait (repeat on timeout; never resubmit) → compute_fetch → read manifest.json. If a plan \
needs confirmation, is denied or is local_only, stop and explain the reasons to the user; nothing \
has been uploaded.";

pub struct Options {
    pub app_dir: PathBuf,
    pub policy: PathBuf,
    pub state: Option<PathBuf>,
}

/// Files written by `ache-d app <name> --out <dir>`.
#[derive(Deserialize)]
struct Connection {
    workspace_id: String,
    addresses: Vec<String>,
    #[serde(default)]
    principal_id: Option<String>,
}

pub async fn run(opts: Options) -> Result<()> {
    let read = |name: &str| {
        let p = opts.app_dir.join(name);
        std::fs::read_to_string(&p).with_context(|| format!("read {}", p.display()))
    };
    let conn: Connection =
        serde_json::from_str(&read("connection.json")?).context("parse connection.json")?;
    let (ca, cert, key) = (read("ca.pem")?, read("cert.pem")?, read("key.pem")?);
    let tls = ache_client::tls::workspace_client_config(&conn.workspace_id, &ca, &cert, &key)?;
    let api = ache_client::ApiClient::with_config(&conn.addresses, tls)?;
    // Fail fast on a broken policy; it is re-read on every tool call afterwards.
    let pol = policy::Policy::load(&opts.policy).map_err(anyhow::Error::msg)?;
    if pol.workspace_id != conn.workspace_id {
        bail!(
            "policy workspace_id {} does not match the application identity ({})",
            pol.workspace_id,
            conn.workspace_id
        );
    }
    let state = opts
        .state
        .clone()
        .unwrap_or_else(|| opts.app_dir.join("mcp-state"));
    ache_client::paths::create_private_dir(&state)?;
    tracing::info!(
        app = conn.principal_id.as_deref().unwrap_or("?"),
        state = %state.display(),
        "mcp server ready on stdio"
    );
    let tools = Arc::new(Tools::new(
        absolute(&opts.policy)?,
        state,
        conn.workspace_id,
        conn.addresses,
        api,
    ));
    serve(tools, tokio::io::stdin(), tokio::io::stdout()).await
}

fn absolute(p: &Path) -> Result<PathBuf> {
    Ok(if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()?.join(p)
    })
}

async fn serve(
    tools: Arc<Tools>,
    input: impl tokio::io::AsyncRead + Unpin,
    mut output: impl tokio::io::AsyncWrite + Unpin + Send + 'static,
) -> Result<()> {
    let (tx, mut rx) = mpsc::unbounded_channel::<Value>();
    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            let mut line = serde_json::to_vec(&msg).expect("json");
            line.push(b'\n');
            if output.write_all(&line).await.is_err() || output.flush().await.is_err() {
                break;
            }
        }
    });
    let inflight: Arc<Mutex<HashMap<String, tokio::task::AbortHandle>>> = Default::default();
    let mut lines = BufReader::new(input).lines();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                let _ = tx.send(error_response(
                    Value::Null,
                    -32700,
                    &format!("parse error: {e}"),
                    None,
                ));
                continue;
            }
        };
        let Some(method) = msg
            .get("method")
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            if !msg.is_object() {
                let _ = tx.send(error_response(Value::Null, -32600, "invalid request", None));
            }
            // Responses to server requests: we never send any, ignore.
            continue;
        };
        let params = msg.get("params").cloned().unwrap_or(Value::Null);
        let Some(id) = msg.get("id").cloned() else {
            if method == "notifications/cancelled" {
                if let Some(rid) = params.get("requestId") {
                    if let Some(h) = inflight.lock().unwrap().remove(&rid.to_string()) {
                        h.abort();
                    }
                }
            }
            continue;
        };
        let key = id.to_string();
        let (tools, tx2, inflight2, key2) =
            (tools.clone(), tx.clone(), inflight.clone(), key.clone());
        // Hold the map lock across spawn + insert so a fast task cannot remove its entry first.
        let mut map = inflight.lock().unwrap();
        let task = tokio::spawn(async move {
            let resp = handle(&tools, id, &method, params).await;
            inflight2.lock().unwrap().remove(&key2);
            let _ = tx2.send(resp);
        });
        map.insert(key, task.abort_handle());
        drop(map);
    }
    // stdin closed: the client is shutting us down. Abort in-flight calls; submissions are
    // idempotent per plan, so an interrupted submit is safe to repeat after a restart.
    for (_, h) in inflight.lock().unwrap().drain() {
        h.abort();
    }
    drop(tx);
    let _ = writer.await;
    Ok(())
}

async fn handle(tools: &Tools, id: Value, method: &str, params: Value) -> Value {
    // Stateless (2026-07-28) clients send the version with every request.
    if let Some(v) = params
        .get("_meta")
        .and_then(|m| m.get(META_VERSION))
        .and_then(Value::as_str)
    {
        if !MODERN_VERSIONS.contains(&v) && !LEGACY_VERSIONS.contains(&v) {
            return error_response(
                id,
                -32022,
                "Unsupported protocol version",
                Some(json!({"supported": supported_versions(), "requested": v})),
            );
        }
    }
    let result = match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("");
            let version = if LEGACY_VERSIONS.contains(&requested) {
                requested
            } else {
                LEGACY_VERSIONS[0]
            };
            json!({
                "protocolVersion": version,
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": server_info(),
                "instructions": INSTRUCTIONS,
            })
        }
        "server/discover" => json!({
            "resultType": "complete",
            "supportedVersions": supported_versions(),
            "capabilities": { "tools": { "listChanged": false } },
            "instructions": INSTRUCTIONS,
            "ttlMs": 0,
            "cacheScope": "private",
        }),
        "ping" => json!({}),
        "tools/list" => {
            let contract: Value =
                serde_json::from_str(TOOLS_JSON).expect("embedded tools contract");
            json!({ "tools": contract["tools"], "ttlMs": 0, "cacheScope": "private" })
        }
        "tools/call" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return error_response(id, -32602, "tools/call requires a tool name", None);
            };
            let args = params.get("arguments").cloned().unwrap_or(Value::Null);
            match tools.call(name, args).await {
                None => return error_response(id, -32602, &format!("Unknown tool: {name}"), None),
                Some(Ok(v)) => tool_result(v, false),
                Some(Err(e)) => {
                    tracing::debug!(tool = name, code = %e.code, "tool error");
                    tool_result(e.to_json(), true)
                }
            }
        }
        _ => return error_response(id, -32601, &format!("method not found: {method}"), None),
    };
    let mut result = result;
    result["resultType"] = "complete".into();
    result["_meta"] = json!({ "io.modelcontextprotocol/serverInfo": server_info() });
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn tool_result(v: Value, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&v).expect("json") }],
        "structuredContent": v,
        "isError": is_error,
    })
}

fn supported_versions() -> Vec<&'static str> {
    MODERN_VERSIONS
        .iter()
        .chain(LEGACY_VERSIONS)
        .copied()
        .collect()
}

fn server_info() -> Value {
    json!({ "name": "achestrator", "title": "Achestrator compute", "version": ache_client::AGENT_VERSION })
}

fn error_response(id: Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut e = json!({ "code": code, "message": message });
    if let Some(d) = data {
        e["data"] = d;
    }
    json!({ "jsonrpc": "2.0", "id": id, "error": e })
}

#[cfg(test)]
mod tests {
    #[test]
    fn embedded_contract_lists_seven_tools() {
        let v: serde_json::Value = serde_json::from_str(super::TOOLS_JSON).unwrap();
        let names: Vec<&str> = v["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "compute_list",
                "compute_plan",
                "compute_submit",
                "compute_status",
                "compute_wait",
                "compute_fetch",
                "compute_cancel"
            ]
        );
        for t in v["tools"].as_array().unwrap() {
            assert_eq!(t["inputSchema"]["type"], "object");
            assert_eq!(t["inputSchema"]["additionalProperties"], false);
        }
    }
}
