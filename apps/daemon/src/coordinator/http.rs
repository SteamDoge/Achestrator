//! `/v1` routes. Handlers authenticate from the TLS peer, validate DTOs at the boundary and
//! delegate to [`Store`] inside `spawn_blocking`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ache_client::api::{
    HEADER_EPOCH, HEADER_GENERATION, HEADER_IDEMPOTENCY, HEADER_LEASE, HEADER_SHARD,
};
use ache_domain::api::*;
use ache_domain::{ErrorCode, Role};
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use tokio::sync::{Notify, Semaphore};

use super::error::{AppError, AppResult};
use super::objects::ObjectStore;
use super::pki::Signer;
use super::store::{Principal, Store};
use super::tls_server::Peer;
use crate::clock::{rfc3339, Clock};

pub struct AppState {
    pub store: Arc<Mutex<Store>>,
    pub objects: ObjectStore,
    pub signer: Arc<Signer>,
    pub clock: Arc<dyn Clock>,
    pub workspace_id: String,
    pub workspace_name: String,
    pub advertise: Vec<String>,
    pub ca_fingerprint: String,
    pub quota_bytes: u64,
    pub disk_reserve_bytes: u64,
    pub work: Notify,
    pub events: Notify,
    pub transfers: Semaphore,
    pub limiter: RateLimiter,
}

pub type Shared = Arc<AppState>;

impl AppState {
    /// Runs a read-only closure against the store.
    pub async fn read<T: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce(&mut Store, i64) -> AppResult<T> + Send + 'static,
    ) -> AppResult<T> {
        let store = self.store.clone();
        let now = self.clock.now_ms();
        tokio::task::spawn_blocking(move || {
            let mut s = store
                .lock()
                .map_err(|_| AppError::internal("store poisoned"))?;
            f(&mut s, now)
        })
        .await
        .map_err(|e| AppError::internal(format!("task: {e}")))?
    }

    /// Runs a mutating closure and wakes long-pollers.
    pub async fn write<T: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce(&mut Store, i64) -> AppResult<T> + Send + 'static,
    ) -> AppResult<T> {
        let r = self.read(f).await;
        if r.is_ok() {
            self.work.notify_waiters();
            self.events.notify_waiters();
        }
        r
    }

    async fn caller(self: &Arc<Self>, peer: &Peer) -> AppResult<Principal> {
        let fp = peer.fingerprint.clone().ok_or_else(|| {
            AppError::new(
                ErrorCode::Unauthenticated,
                "a workspace client certificate is required",
            )
        })?;
        self.read(move |s, now| s.authenticate(&fp, now)).await
    }
}

/// Fixed-window limiter for unauthenticated endpoints, per remote IP.
#[derive(Default)]
pub struct RateLimiter {
    windows: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}

impl RateLimiter {
    const PER_MINUTE: u32 = 30;

    fn check(&self, ip: IpAddr) -> AppResult<()> {
        let mut w = self.windows.lock().expect("limiter");
        let now = Instant::now();
        if w.len() > 10_000 {
            w.retain(|_, (start, _)| now.duration_since(*start) < Duration::from_secs(60));
        }
        let e = w.entry(ip).or_insert((now, 0));
        if now.duration_since(e.0) >= Duration::from_secs(60) {
            *e = (now, 0);
        }
        e.1 += 1;
        if e.1 > Self::PER_MINUTE {
            return Err(AppError::new(
                ErrorCode::RateLimited,
                "too many requests; slow down",
            ));
        }
        Ok(())
    }
}

pub fn router(state: Shared) -> Router {
    Router::new()
        .route("/v1/info", get(info))
        .route("/v1/invites", post(create_invite))
        .route("/v1/enrollments", post(enroll).get(list_enrollments))
        .route("/v1/enrollments/{id}", get(get_enrollment))
        .route("/v1/enrollments/{id}/approve", post(approve))
        .route("/v1/enrollments/{id}/reject", post(reject))
        .route("/v1/principals", get(principals))
        .route("/v1/principals/{id}/revoke", post(revoke))
        .route("/v1/certs/renew", post(renew_cert))
        .route("/v1/apps", post(create_app))
        .route("/v1/nodes", get(nodes))
        .route("/v1/nodes/self/heartbeat", put(heartbeat))
        .route("/v1/blobs/{digest}", put(put_blob).get(get_blob))
        .route("/v1/jobs", post(submit_job).get(list_jobs))
        .route("/v1/jobs/{id}", get(job_detail))
        .route("/v1/jobs/{id}/cancel", post(cancel_job))
        .route("/v1/jobs/{id}/shards/{ordinal}/result", get(job_result))
        .route("/v1/events", get(events))
        .route("/v1/leases/claim", post(claim))
        .route("/v1/leases/{attempt}/renew", post(renew))
        .route("/v1/leases/{attempt}/complete", post(complete))
        .route("/v1/leases/{attempt}/fail", post(fail))
        .route("/v1/leases/{attempt}/input", get(lease_input))
        .route("/v1/leases/{attempt}/output", put(lease_output))
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .fallback(|| async { AppError::not_found("route") })
        .with_state(state)
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> AppResult<T> {
    serde_json::from_slice(body).map_err(|e| AppError::invalid(format!("invalid JSON body: {e}")))
}

fn check_id(id: &str) -> AppResult<()> {
    if ache_domain::is_valid_id(id) {
        Ok(())
    } else {
        Err(AppError::not_found("object"))
    }
}

// ---- workspace & identity -----------------------------------------------------------------------

async fn info(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
) -> AppResult<Json<InfoResponse>> {
    let p = st.caller(&peer).await?;
    let id = p.id.clone();
    let (meta, principal, used) = st
        .read(move |s, _| {
            let view = s
                .principals()?
                .into_iter()
                .find(|v| v.id == id)
                .ok_or_else(|| AppError::not_found("principal"))?;
            Ok((s.meta()?, view, s.used_bytes()?))
        })
        .await?;
    Ok(Json(InfoResponse {
        workspace_id: meta.workspace_id,
        workspace_name: meta.workspace_name,
        workspace_epoch: meta.epoch,
        api_major: ache_domain::API_MAJOR,
        api_minor: ache_domain::API_MINOR,
        features: ache_domain::FEATURES
            .iter()
            .map(|s| s.to_string())
            .collect(),
        server_time: rfc3339(st.clock.now_ms()),
        server_version: ache_client::AGENT_VERSION.to_string(),
        principal,
        limits: LimitsView {
            max_inputs_per_job: ache_domain::limits::MAX_INPUTS_PER_JOB as u32,
            max_artifact_bytes: ache_domain::limits::MAX_ARTIFACT_BYTES,
            max_job_input_bytes: ache_domain::limits::MAX_JOB_INPUT_BYTES,
            workspace_quota_bytes: st.quota_bytes,
            workspace_used_bytes: used,
        },
    }))
}

async fn create_invite(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
    body: Bytes,
) -> AppResult<Json<CreateInviteResponse>> {
    let p = st.caller(&peer).await?;
    p.require(Role::Owner)?;
    let req: CreateInviteRequest = parse(&body)?;
    if req.roles.is_empty() {
        return Err(AppError::invalid("an invite must grant at least one role"));
    }
    if st.advertise.is_empty() {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "the coordinator has no reachable address to put in an invite; configure --listen/--advertise",
        ));
    }
    let ttl_s = req
        .ttl_s
        .unwrap_or(ache_domain::limits::INVITE_DEFAULT_TTL_S)
        .clamp(60, ache_domain::limits::INVITE_MAX_TTL_S);
    let secret = ache_client::random_hex(16);
    let hash = ache_client::sha256_hex(secret.as_bytes());
    let now = st.clock.now_ms();
    let expires = now + ttl_s * 1000;
    let roles = req.roles;
    let owner = p.id.clone();
    st.write(move |s, now| s.create_invite(&hash, roles, &owner, now, expires))
        .await?;
    let payload = InvitePayload {
        v: 1,
        w: st.workspace_id.clone(),
        a: st.advertise.clone(),
        f: st.ca_fingerprint.clone(),
        s: secret,
        e: expires / 1000,
    };
    Ok(Json(CreateInviteResponse {
        invite: ache_client::invite::encode(&payload),
        expires_at: rfc3339(expires),
        roles,
        addresses: st.advertise.clone(),
        ca_fingerprint: st.ca_fingerprint.clone(),
    }))
}

async fn enroll(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
    body: Bytes,
) -> AppResult<(StatusCode, Json<EnrollmentView>)> {
    st.limiter.check(peer.addr.ip())?;
    let req: EnrollRequest = parse(&body)?;
    if req.workspace_id != st.workspace_id {
        return Err(AppError::new(
            ErrorCode::InviteInvalid,
            "invite is for a different workspace",
        ));
    }
    if !ache_domain::is_valid_display_name(&req.device_name) {
        return Err(AppError::invalid(
            "device_name must be 1-64 printable characters",
        ));
    }
    if req.invite_secret.len() != 32 || req.csr_pem.len() > 8192 {
        return Err(AppError::new(
            ErrorCode::InviteInvalid,
            "invite not recognised by this workspace",
        ));
    }
    let key_fp = super::pki::csr_key_fingerprint(&req.csr_pem)
        .map_err(|e| AppError::invalid(format!("{e:#}")))?;
    let hash = ache_client::sha256_hex(req.invite_secret.as_bytes());
    let view = st
        .write(move |s, now| s.enroll(&hash, &req.device_name, &req.csr_pem, &key_fp, now))
        .await?;
    tracing::info!(device = %view.device_name, "enrollment pending owner approval");
    Ok((StatusCode::CREATED, Json(view)))
}

async fn get_enrollment(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
    Path(id): Path<String>,
) -> AppResult<Json<EnrollmentView>> {
    // The enrollment id is a 128-bit bearer secret known only to the joining device (and the
    // owner). The response holds a certificate, which is public data.
    if peer.fingerprint.is_none() {
        st.limiter.check(peer.addr.ip())?;
    }
    check_id(&id)?;
    let mut v = st.read(move |s, now| s.enrollment(&id, now)).await?;
    if v.state == EnrollmentState::Approved {
        v.ca_pem = Some(st.signer.ca_pem.clone());
        v.workspace_name = Some(st.workspace_name.clone());
    }
    Ok(Json(v))
}

async fn list_enrollments(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
) -> AppResult<Json<EnrollmentList>> {
    let p = st.caller(&peer).await?;
    p.require(Role::Owner)?;
    let enrollments = st.read(|s, now| s.pending_enrollments(now)).await?;
    Ok(Json(EnrollmentList { enrollments }))
}

async fn approve(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
    Path(id): Path<String>,
    body: Bytes,
) -> AppResult<Json<EnrollmentView>> {
    let p = st.caller(&peer).await?;
    p.require(Role::Owner)?;
    check_id(&id)?;
    let req: ApproveRequest = if body.is_empty() {
        ApproveRequest::default()
    } else {
        parse(&body)?
    };
    let signer = st.signer.clone();
    let v = st
        .write(move |s, now| s.approve_enrollment(&id, req.roles, &signer, now))
        .await?;
    tracing::info!(device = %v.device_name, principal = ?v.principal_id, "device approved");
    Ok(Json(v))
}

async fn reject(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
    Path(id): Path<String>,
) -> AppResult<Json<EnrollmentView>> {
    let p = st.caller(&peer).await?;
    p.require(Role::Owner)?;
    check_id(&id)?;
    Ok(Json(
        st.write(move |s, now| s.reject_enrollment(&id, now))
            .await?,
    ))
}

async fn principals(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
) -> AppResult<Json<PrincipalList>> {
    let p = st.caller(&peer).await?;
    p.require_device_manage()?;
    Ok(Json(PrincipalList {
        principals: st.read(|s, _| s.principals()).await?,
    }))
}

async fn revoke(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
    Path(id): Path<String>,
) -> AppResult<Json<PrincipalView>> {
    let p = st.caller(&peer).await?;
    p.require(Role::Owner)?;
    check_id(&id)?;
    let v = st
        .write(move |s, now| s.revoke_principal(&p, &id, now))
        .await?;
    tracing::warn!(principal = %v.id, name = %v.name, "principal revoked");
    Ok(Json(v))
}

async fn create_app(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
    body: Bytes,
) -> AppResult<(StatusCode, Json<CreateAppResponse>)> {
    let p = st.caller(&peer).await?;
    p.require(Role::Owner)?;
    let req: CreateAppRequest = parse(&body)?;
    if req.csr_pem.len() > 8192 {
        return Err(AppError::invalid("CSR too large"));
    }
    let signer = st.signer.clone();
    let (principal, cert_pem) = st
        .write(move |s, now| s.create_app(&req.name, &req.csr_pem, &signer, now))
        .await?;
    tracing::info!(app = %principal.name, id = %principal.id, "application identity issued");
    Ok((
        StatusCode::CREATED,
        Json(CreateAppResponse {
            principal,
            cert_pem,
            ca_pem: st.signer.ca_pem.clone(),
            workspace_id: st.workspace_id.clone(),
            server_name: ache_client::coordinator_server_name(&st.workspace_id),
            addresses: st.advertise.clone(),
        }),
    ))
}

async fn renew_cert(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
    body: Bytes,
) -> AppResult<Json<RenewCertResponse>> {
    let p = st.caller(&peer).await?;
    let req: RenewCertRequest = parse(&body)?;
    let signer = st.signer.clone();
    Ok(Json(
        st.write(move |s, now| s.renew_certificate(&p, &req.csr_pem, &signer, now))
            .await?,
    ))
}

// ---- nodes ----------------------------------------------------------------------------------------

async fn nodes(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
) -> AppResult<Json<NodeList>> {
    let p = st.caller(&peer).await?;
    p.require_device_manage()?;
    let nodes = st.read(|s, now| s.nodes(now)).await?;
    Ok(Json(NodeList {
        nodes,
        server_time: rfc3339(st.clock.now_ms()),
    }))
}

async fn heartbeat(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
    body: Bytes,
) -> AppResult<Json<HeartbeatResponse>> {
    let p = st.caller(&peer).await?;
    let req: HeartbeatRequest = parse(&body)?;
    if req.boot_id.is_empty() || req.boot_id.len() > 64 || req.capabilities.templates.len() > 64 {
        return Err(AppError::invalid("invalid heartbeat"));
    }
    let applied = st.write(move |s, now| s.heartbeat(&p, &req, now)).await?;
    Ok(Json(HeartbeatResponse {
        server_time: rfc3339(st.clock.now_ms()),
        applied,
    }))
}

// ---- blobs ----------------------------------------------------------------------------------------

fn content_length(headers: &HeaderMap) -> AppResult<u64> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| AppError::invalid("Content-Length is required for uploads"))
}

async fn put_blob(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
    Path(digest): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> AppResult<Response> {
    let p = st.caller(&peer).await?;
    p.require(Role::Manage)?;
    if !ache_domain::is_valid_digest(&digest) {
        return Err(AppError::invalid("path must be a lowercase hex SHA-256"));
    }
    let len = content_length(&headers)?;
    if len > ache_domain::limits::MAX_ARTIFACT_BYTES {
        return Err(AppError::new(
            ErrorCode::PayloadTooLarge,
            "artifact exceeds 256 MiB",
        ));
    }
    check_space(&st, len).await?;
    let _permit = st
        .transfers
        .acquire()
        .await
        .map_err(|_| AppError::internal("closed"))?;
    // Always receive the full body, even for known content: holding a digest is not a read
    // right; uploading the bytes is.
    let ing = st
        .objects
        .ingest(body.into_data_stream(), len, Some(&digest))
        .await?;
    let owner = p.id.clone();
    let (d, size) = (ing.digest.clone(), ing.size);
    let created = st
        .write(move |s, now| s.register_upload(&owner, &d, size, now))
        .await?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        Json(BlobReceipt {
            digest: ing.digest,
            size: ing.size,
            created,
        }),
    )
        .into_response())
}

async fn check_space(st: &Shared, len: u64) -> AppResult<()> {
    let used = st.read(|s, _| s.used_bytes()).await?;
    if used.saturating_add(len) > st.quota_bytes {
        return Err(AppError::new(
            ErrorCode::QuotaExceeded,
            format!(
                "workspace storage quota of {} bytes would be exceeded",
                st.quota_bytes
            ),
        ));
    }
    if let Some(free) = crate::sys::free_space(
        st.objects
            .path_of(&"0".repeat(64))
            .parent()
            .unwrap_or(std::path::Path::new(".")),
    ) {
        if free < st.disk_reserve_bytes.saturating_add(len) {
            return Err(AppError::new(
                ErrorCode::QuotaExceeded,
                "coordinator disk is below its free-space reserve",
            ));
        }
    }
    Ok(())
}

async fn stream_object(st: &Shared, digest: &str, size: u64) -> AppResult<Response> {
    let path = st.objects.path_of(digest);
    let file = tokio::fs::File::open(&path).await.map_err(|_| {
        AppError::new(
            ErrorCode::Unavailable,
            "artifact bytes are missing on the coordinator",
        )
    })?;
    let stream = tokio_util::io::ReaderStream::with_capacity(file, 64 * 1024);
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, size.to_string()),
        ],
        Body::from_stream(stream),
    )
        .into_response())
}

async fn get_blob(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
    Path(digest): Path<String>,
) -> AppResult<Response> {
    let p = st.caller(&peer).await?;
    if !ache_domain::is_valid_digest(&digest) {
        return Err(AppError::not_found("blob"));
    }
    let d = digest.clone();
    let size = st
        .read(move |s, _| {
            if !s.can_read_blob(&p, &d)? {
                return Err(AppError::not_found("blob"));
            }
            s.blob_size(&d)?.ok_or_else(|| AppError::not_found("blob"))
        })
        .await?;
    stream_object(&st, &digest, size).await
}

// ---- jobs -----------------------------------------------------------------------------------------

async fn submit_job(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
    body: Bytes,
) -> AppResult<Response> {
    let p = st.caller(&peer).await?;
    let key = headers
        .get(HEADER_IDEMPOTENCY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let body_hash = ache_client::sha256_hex(&body);
    let req: SubmitJobRequest = parse(&body)?;
    let (resp, created) = st
        .write(move |s, now| s.create_job(&p, &req, &key, &body_hash, now))
        .await?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(resp)).into_response())
}

#[derive(Deserialize)]
struct ListQuery {
    cursor: Option<String>,
    limit: Option<u32>,
}

async fn list_jobs(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
    Query(q): Query<ListQuery>,
) -> AppResult<Json<JobList>> {
    let p = st.caller(&peer).await?;
    Ok(Json(
        st.read(move |s, _| s.list_jobs(&p, q.cursor.as_deref(), q.limit.unwrap_or(50)))
            .await?,
    ))
}

async fn job_detail(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
    Path(id): Path<String>,
) -> AppResult<Json<JobDetail>> {
    let p = st.caller(&peer).await?;
    check_id(&id)?;
    Ok(Json(
        st.read(move |s, now| s.job_detail(&p, &id, now)).await?,
    ))
}

async fn cancel_job(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
    Path(id): Path<String>,
) -> AppResult<Json<CancelResponse>> {
    let p = st.caller(&peer).await?;
    check_id(&id)?;
    Ok(Json(
        st.write(move |s, now| s.cancel_job(&p, &id, now)).await?,
    ))
}

async fn job_result(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
    Path((id, ordinal)): Path<(String, u32)>,
) -> AppResult<Response> {
    let p = st.caller(&peer).await?;
    check_id(&id)?;
    let (digest, size) = st
        .read(move |s, _| s.result_for_download(&p, &id, ordinal))
        .await?;
    stream_object(&st, &digest, size).await
}

#[derive(Deserialize)]
struct EventQuery {
    after: Option<i64>,
    wait_ms: Option<i64>,
}

async fn events(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
    Query(q): Query<EventQuery>,
) -> AppResult<Json<EventPage>> {
    let p = st.caller(&peer).await?;
    let after = q.after.unwrap_or(0);
    let wait = q
        .wait_ms
        .unwrap_or(ache_domain::limits::LONG_POLL_MS)
        .clamp(0, ache_domain::limits::LONG_POLL_MS);
    let deadline = Instant::now() + Duration::from_millis(wait as u64);
    let fp = peer.fingerprint.clone().unwrap_or_default();
    let mut first = Some(p);
    loop {
        let notified = st.events.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let (p0, fp2) = (first.take(), fp.clone());
        // Re-authenticate after the first pass so a revocation during the long poll takes effect.
        let page = st
            .read(move |s, now| {
                let p = match p0 {
                    Some(p) => p,
                    None => s.authenticate(&fp2, now)?,
                };
                s.events_after(&p, after, 500)
            })
            .await?;
        if !page.events.is_empty() || Instant::now() >= deadline {
            return Ok(Json(page));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        tokio::select! {
            _ = &mut notified => {}
            _ = tokio::time::sleep(remaining) => {}
        }
    }
}

// ---- leases ---------------------------------------------------------------------------------------

async fn claim(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
    body: Bytes,
) -> AppResult<Response> {
    let p = st.caller(&peer).await?;
    p.require(Role::Compute)?;
    let req: ClaimRequest = parse(&body)?;
    let wait = req
        .wait_ms
        .unwrap_or(ache_domain::limits::LONG_POLL_MS)
        .clamp(0, ache_domain::limits::LONG_POLL_MS);
    let deadline = Instant::now() + Duration::from_millis(wait as u64);
    let fp = peer.fingerprint.clone().unwrap_or_default();
    loop {
        let notified = st.work.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let (fp2, req2) = (fp.clone(), req.clone());
        // Re-authenticate on every pass so a revocation during the long poll takes effect.
        let lease = st
            .read(move |s, now| {
                let p = s.authenticate(&fp2, now)?;
                s.claim(&p, &req2, now)
            })
            .await?;
        if let Some(lease) = lease {
            st.events.notify_waiters();
            return Ok(Json(lease).into_response());
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
        // Wake on new work, or periodically for retry backoff windows.
        tokio::select! {
            _ = &mut notified => {}
            _ = tokio::time::sleep(remaining.min(Duration::from_secs(1))) => {}
        }
    }
}

async fn renew(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
    Path(attempt): Path<String>,
    body: Bytes,
) -> AppResult<Json<RenewResponse>> {
    let p = st.caller(&peer).await?;
    check_id(&attempt)?;
    let req: RenewRequest = parse(&body)?;
    Ok(Json(
        st.write(move |s, now| s.renew(&p, &attempt, &req, now))
            .await?,
    ))
}

async fn complete(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
    Path(attempt): Path<String>,
    body: Bytes,
) -> AppResult<Json<CompleteResponse>> {
    let p = st.caller(&peer).await?;
    check_id(&attempt)?;
    let req: CompleteRequest = parse(&body)?;
    Ok(Json(
        st.write(move |s, now| s.complete(&p, &attempt, &req, now))
            .await?,
    ))
}

async fn fail(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
    Path(attempt): Path<String>,
    body: Bytes,
) -> AppResult<Json<FailResponse>> {
    let p = st.caller(&peer).await?;
    check_id(&attempt)?;
    let req: FailRequest = parse(&body)?;
    Ok(Json(
        st.write(move |s, now| s.fail(&p, &attempt, &req, now))
            .await?,
    ))
}

fn proof_from(headers: &HeaderMap) -> AppResult<LeaseProof> {
    let h = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .ok_or_else(AppError::stale)
    };
    Ok(LeaseProof {
        workspace_epoch: h(HEADER_EPOCH)?,
        shard_id: h(HEADER_SHARD)?,
        generation: h(HEADER_GENERATION)?
            .parse()
            .map_err(|_| AppError::stale())?,
        lease_id: h(HEADER_LEASE)?,
    })
}

async fn lease_input(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
    Path(attempt): Path<String>,
    headers: HeaderMap,
) -> AppResult<Response> {
    let p = st.caller(&peer).await?;
    check_id(&attempt)?;
    let proof = proof_from(&headers)?;
    let (digest, size) = st
        .read(move |s, now| s.lease_input(&p, &attempt, &proof, now))
        .await?;
    let _permit = st
        .transfers
        .acquire()
        .await
        .map_err(|_| AppError::internal("closed"))?;
    stream_object(&st, &digest, size).await
}

async fn lease_output(
    State(st): State<Shared>,
    Extension(peer): Extension<Peer>,
    Path(attempt): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> AppResult<Response> {
    let p = st.caller(&peer).await?;
    check_id(&attempt)?;
    let proof = proof_from(&headers)?;
    let digest = headers
        .get("ache-digest")
        .and_then(|v| v.to_str().ok())
        .filter(|d| ache_domain::is_valid_digest(d))
        .map(str::to_string)
        .ok_or_else(|| {
            AppError::invalid("ache-digest header with the output SHA-256 is required")
        })?;
    let len = content_length(&headers)?;
    let (p2, a2, pr2) = (p.clone(), attempt.clone(), proof.clone());
    let limit = st
        .read(move |s, now| s.lease_output_limit(&p2, &a2, &pr2, now))
        .await?;
    if len > limit {
        return Err(AppError::new(
            ErrorCode::PayloadTooLarge,
            format!("output exceeds the template limit of {limit} bytes"),
        ));
    }
    check_space(&st, len).await?;
    let _permit = st
        .transfers
        .acquire()
        .await
        .map_err(|_| AppError::internal("closed"))?;
    let ing = st
        .objects
        .ingest(body.into_data_stream(), len, Some(&digest))
        .await?;
    let (d, size) = (ing.digest.clone(), ing.size);
    let created = st
        .write(move |s, now| s.record_output(&p, &attempt, &proof, &d, size, now))
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(BlobReceipt {
            digest: ing.digest,
            size: ing.size,
            created,
        }),
    )
        .into_response())
}
