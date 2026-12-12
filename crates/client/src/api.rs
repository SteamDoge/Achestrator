//! Typed HTTP client for `/v1`. Every request carries the device's mTLS identity; the
//! coordinator derives the principal from the certificate, never from request fields.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ache_domain::api::*;
use ache_domain::{ErrorBody, ErrorCode};
use futures_util::StreamExt;
use reqwest::{Client, RequestBuilder, Response, StatusCode};
use serde::de::DeserializeOwned;
use sha2::Digest;
use tokio::io::AsyncWriteExt;

use crate::identity::DeviceIdentity;

pub const HEADER_IDEMPOTENCY: &str = "idempotency-key";
pub const HEADER_LEASE: &str = "ache-lease";
pub const HEADER_GENERATION: &str = "ache-generation";
pub const HEADER_EPOCH: &str = "ache-epoch";
pub const HEADER_SHARD: &str = "ache-shard";

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("cannot reach coordinator ({0})")]
    Unreachable(String),
    #[error("{message} [{code}]")]
    Api {
        status: u16,
        code: ErrorCode,
        message: String,
        retryable: bool,
    },
    #[error("unexpected response from coordinator: {0}")]
    Protocol(String),
    #[error("{0}")]
    Local(String),
}

impl ApiError {
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            ApiError::Api { code, .. } => Some(*code),
            _ => None,
        }
    }

    /// Transport failures and server-declared retryable errors.
    pub fn is_retryable(&self) -> bool {
        match self {
            ApiError::Unreachable(_) => true,
            ApiError::Api { retryable, .. } => *retryable,
            _ => false,
        }
    }
}

impl From<std::io::Error> for ApiError {
    fn from(e: std::io::Error) -> Self {
        ApiError::Local(e.to_string())
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

pub struct ApiClient {
    http: Client,
    bases: Vec<String>,
    current: AtomicUsize,
}

impl ApiClient {
    /// Client authenticated as an enrolled device.
    pub fn new(identity: &DeviceIdentity) -> anyhow::Result<Self> {
        Self::with_config(&identity.meta.addresses, identity.client_config()?)
    }

    /// Unauthenticated client for the enrollment endpoints of the invite's workspace.
    pub fn for_enrollment(invite: &InvitePayload) -> anyhow::Result<Self> {
        Self::with_config(
            &invite.a,
            crate::tls::enrollment_client_config(&invite.w, &invite.f)?,
        )
    }

    pub fn with_config(addresses: &[String], tls: rustls::ClientConfig) -> anyhow::Result<Self> {
        anyhow::ensure!(!addresses.is_empty(), "no coordinator address configured");
        let http = Client::builder()
            .tls_backend_preconfigured(tls)
            .connect_timeout(Duration::from_secs(10))
            .pool_idle_timeout(Duration::from_secs(60))
            .no_proxy()
            .build()?;
        Ok(Self {
            http,
            bases: addresses.iter().map(|a| format!("https://{a}")).collect(),
            current: AtomicUsize::new(0),
        })
    }

    /// Address currently in use (after failover).
    pub fn current_address(&self) -> String {
        let i = self.current.load(Ordering::Relaxed) % self.bases.len();
        self.bases[i].trim_start_matches("https://").to_string()
    }

    /// Sends a request, failing over to the next address on connection errors only.
    async fn send(
        &self,
        build: impl Fn(&Client, &str) -> ApiResult<RequestBuilder>,
    ) -> ApiResult<Response> {
        let n = self.bases.len();
        let start = self.current.load(Ordering::Relaxed);
        let mut last = String::new();
        for k in 0..n {
            let i = (start + k) % n;
            let req = build(&self.http, &self.bases[i])?;
            match req.send().await {
                Ok(resp) => {
                    if k > 0 {
                        self.current.store(i, Ordering::Relaxed);
                    }
                    return Ok(resp);
                }
                Err(e) if e.is_connect() || (e.is_timeout() && !e.is_body()) => {
                    last = format!("{}: {}", self.bases[i], error_chain(&e));
                    continue;
                }
                Err(e) => return Err(ApiError::Unreachable(error_chain(&e))),
            }
        }
        Err(ApiError::Unreachable(last))
    }

    async fn json<T: DeserializeOwned>(resp: Response) -> ApiResult<T> {
        let resp = check(resp).await?;
        resp.json::<T>()
            .await
            .map_err(|e| ApiError::Protocol(e.to_string()))
    }

    async fn get_json<T: DeserializeOwned>(&self, path: &str, timeout: Duration) -> ApiResult<T> {
        let resp = self
            .send(|c, b| Ok(c.get(format!("{b}{path}")).timeout(timeout)))
            .await?;
        Self::json(resp).await
    }

    async fn post_json<B: serde::Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        timeout: Duration,
    ) -> ApiResult<T> {
        let resp = self
            .send(|c, b| Ok(c.post(format!("{b}{path}")).json(body).timeout(timeout)))
            .await?;
        Self::json(resp).await
    }

    // ---- workspace & identity ----------------------------------------------------------------

    pub async fn info(&self) -> ApiResult<InfoResponse> {
        self.get_json("/v1/info", SHORT).await
    }

    pub async fn create_invite(
        &self,
        req: &CreateInviteRequest,
    ) -> ApiResult<CreateInviteResponse> {
        self.post_json("/v1/invites", req, SHORT).await
    }

    pub async fn enroll(&self, req: &EnrollRequest) -> ApiResult<EnrollmentView> {
        self.post_json("/v1/enrollments", req, SHORT).await
    }

    pub async fn enrollment(&self, id: &str) -> ApiResult<EnrollmentView> {
        self.get_json(&format!("/v1/enrollments/{id}"), SHORT).await
    }

    pub async fn list_enrollments(&self) -> ApiResult<EnrollmentList> {
        self.get_json("/v1/enrollments", SHORT).await
    }

    pub async fn approve(&self, id: &str, req: &ApproveRequest) -> ApiResult<EnrollmentView> {
        self.post_json(&format!("/v1/enrollments/{id}/approve"), req, SHORT)
            .await
    }

    pub async fn reject(&self, id: &str) -> ApiResult<EnrollmentView> {
        self.post_json(&format!("/v1/enrollments/{id}/reject"), &(), SHORT)
            .await
    }

    pub async fn principals(&self) -> ApiResult<PrincipalList> {
        self.get_json("/v1/principals", SHORT).await
    }

    pub async fn revoke(&self, principal_id: &str) -> ApiResult<PrincipalView> {
        self.post_json(&format!("/v1/principals/{principal_id}/revoke"), &(), SHORT)
            .await
    }

    pub async fn create_app(&self, req: &CreateAppRequest) -> ApiResult<CreateAppResponse> {
        self.post_json("/v1/apps", req, SHORT).await
    }

    pub async fn renew_cert(&self, req: &RenewCertRequest) -> ApiResult<RenewCertResponse> {
        self.post_json("/v1/certs/renew", req, SHORT).await
    }

    // ---- nodes --------------------------------------------------------------------------------

    pub async fn nodes(&self) -> ApiResult<NodeList> {
        self.get_json("/v1/nodes", SHORT).await
    }

    pub async fn heartbeat(&self, req: &HeartbeatRequest) -> ApiResult<HeartbeatResponse> {
        let resp = self
            .send(|c, b| {
                Ok(c.put(format!("{b}/v1/nodes/self/heartbeat"))
                    .json(req)
                    .timeout(SHORT))
            })
            .await?;
        Self::json(resp).await
    }

    // ---- blobs --------------------------------------------------------------------------------

    /// Hashes `path`, then streams its bytes to `PUT /v1/blobs/{sha256}`.
    pub async fn upload_file(&self, path: &Path) -> ApiResult<BlobReceipt> {
        let (digest, size) = hash_file(path).await?;
        self.upload_file_as(path, &digest, size).await
    }

    pub async fn upload_file_as(
        &self,
        path: &Path,
        digest: &str,
        size: u64,
    ) -> ApiResult<BlobReceipt> {
        let url_path = format!("/v1/blobs/{digest}");
        self.put_file(&url_path, path, size, &[]).await
    }

    async fn put_file(
        &self,
        url_path: &str,
        path: &Path,
        size: u64,
        headers: &[(&str, String)],
    ) -> ApiResult<BlobReceipt> {
        let resp = self
            .send(|c, b| {
                let f = std::fs::File::open(path)?;
                let stream = tokio_util::io::ReaderStream::with_capacity(
                    tokio::fs::File::from_std(f),
                    64 * 1024,
                );
                let mut r = c
                    .put(format!("{b}{url_path}"))
                    .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                    .header(reqwest::header::CONTENT_LENGTH, size)
                    .body(reqwest::Body::wrap_stream(stream));
                for (k, v) in headers {
                    r = r.header(*k, v);
                }
                Ok(r)
            })
            .await?;
        Self::json(resp).await
    }

    /// Downloads a blob the caller has a reference to, verifying its digest.
    pub async fn download_blob(&self, digest: &str, dest: &Path) -> ApiResult<u64> {
        let resp = self
            .send(|c, b| Ok(c.get(format!("{b}/v1/blobs/{digest}"))))
            .await?;
        download_verified(resp, dest, Some(digest)).await
    }

    // ---- jobs ---------------------------------------------------------------------------------

    pub async fn submit_job(
        &self,
        req: &SubmitJobRequest,
        idempotency_key: &str,
    ) -> ApiResult<SubmitJobResponse> {
        // Serialise once so a retry resends byte-identical JSON (the server compares hashes).
        let body = serde_json::to_vec(req).map_err(|e| ApiError::Local(e.to_string()))?;
        let resp = self
            .send(|c, b| {
                Ok(c.post(format!("{b}/v1/jobs"))
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .header(HEADER_IDEMPOTENCY, idempotency_key)
                    .body(body.clone())
                    .timeout(SHORT))
            })
            .await?;
        Self::json(resp).await
    }

    pub async fn jobs(&self, cursor: Option<&str>, limit: u32) -> ApiResult<JobList> {
        let mut path = format!("/v1/jobs?limit={limit}");
        if let Some(c) = cursor {
            path.push_str(&format!("&cursor={c}"));
        }
        self.get_json(&path, SHORT).await
    }

    pub async fn job(&self, job_id: &str) -> ApiResult<JobDetail> {
        self.get_json(&format!("/v1/jobs/{job_id}"), SHORT).await
    }

    pub async fn cancel_job(&self, job_id: &str) -> ApiResult<CancelResponse> {
        self.post_json(&format!("/v1/jobs/{job_id}/cancel"), &(), SHORT)
            .await
    }

    /// Downloads a shard result into `dest`, verifying `expected_digest`.
    pub async fn download_result(
        &self,
        job_id: &str,
        ordinal: u32,
        expected_digest: &str,
        dest: &Path,
    ) -> ApiResult<u64> {
        let resp = self
            .send(|c, b| Ok(c.get(format!("{b}/v1/jobs/{job_id}/shards/{ordinal}/result"))))
            .await?;
        download_verified(resp, dest, Some(expected_digest)).await
    }

    pub async fn events(&self, after: i64, wait_ms: i64) -> ApiResult<EventPage> {
        let timeout = Duration::from_millis(wait_ms.max(0) as u64) + SHORT;
        self.get_json(
            &format!("/v1/events?after={after}&wait_ms={wait_ms}"),
            timeout,
        )
        .await
    }

    // ---- leases (worker) ------------------------------------------------------------------------

    /// Long-polls for work. `Ok(None)` means no work within the wait window.
    pub async fn claim(&self, req: &ClaimRequest) -> ApiResult<Option<Lease>> {
        let wait = req.wait_ms.unwrap_or(ache_domain::limits::LONG_POLL_MS);
        let timeout = Duration::from_millis(wait.max(0) as u64) + SHORT;
        let resp = self
            .send(|c, b| {
                Ok(c.post(format!("{b}/v1/leases/claim"))
                    .json(req)
                    .timeout(timeout))
            })
            .await?;
        if resp.status() == StatusCode::NO_CONTENT {
            return Ok(None);
        }
        Self::json(resp).await.map(Some)
    }

    pub async fn renew(&self, attempt_id: &str, req: &RenewRequest) -> ApiResult<RenewResponse> {
        self.post_json(&format!("/v1/leases/{attempt_id}/renew"), req, SHORT)
            .await
    }

    pub async fn complete(
        &self,
        attempt_id: &str,
        req: &CompleteRequest,
    ) -> ApiResult<CompleteResponse> {
        self.post_json(&format!("/v1/leases/{attempt_id}/complete"), req, SHORT)
            .await
    }

    pub async fn fail(&self, attempt_id: &str, req: &FailRequest) -> ApiResult<FailResponse> {
        self.post_json(&format!("/v1/leases/{attempt_id}/fail"), req, SHORT)
            .await
    }

    fn lease_headers(lease: &Lease) -> Vec<(&'static str, String)> {
        vec![
            (HEADER_LEASE, lease.lease_id.clone()),
            (HEADER_GENERATION, lease.generation.to_string()),
            (HEADER_EPOCH, lease.workspace_epoch.clone()),
            (HEADER_SHARD, lease.shard_id.clone()),
        ]
    }

    /// Downloads the input of the current attempt, verifying its digest.
    pub async fn lease_input(&self, lease: &Lease, dest: &Path) -> ApiResult<u64> {
        let headers = Self::lease_headers(lease);
        let resp = self
            .send(|c, b| {
                let mut r = c.get(format!("{b}/v1/leases/{}/input", lease.attempt_id));
                for (k, v) in &headers {
                    r = r.header(*k, v);
                }
                Ok(r)
            })
            .await?;
        download_verified(resp, dest, Some(&lease.input_digest)).await
    }

    /// Uploads the attempt output (staged; published only by `complete`).
    pub async fn lease_output(&self, lease: &Lease, path: &Path) -> ApiResult<BlobReceipt> {
        let (digest, size) = hash_file(path).await?;
        let mut headers = Self::lease_headers(lease);
        headers.push(("ache-digest", digest));
        self.put_file(
            &format!("/v1/leases/{}/output", lease.attempt_id),
            path,
            size,
            &headers,
        )
        .await
    }
}

const SHORT: Duration = Duration::from_secs(30);

async fn check(resp: Response) -> ApiResult<Response> {
    if resp.status().is_success() {
        return Ok(resp);
    }
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    match serde_json::from_str::<ErrorBody>(&text) {
        Ok(body) => Err(ApiError::Api {
            status,
            code: body.error.code,
            message: body.error.message,
            retryable: body.error.retryable,
        }),
        Err(_) => Err(ApiError::Protocol(format!(
            "HTTP {status}: {}",
            text.chars().take(200).collect::<String>()
        ))),
    }
}

/// Streams a response body into `dest` via a temp file, verifying the SHA-256 when given.
async fn download_verified(resp: Response, dest: &Path, expected: Option<&str>) -> ApiResult<u64> {
    let resp = check(resp).await?;
    let dir = dest.parent().unwrap_or(Path::new("."));
    tokio::fs::create_dir_all(dir).await?;
    let tmp = dir.join(format!(".download-{}", crate::random_hex(6)));
    let result = async {
        let mut file = tokio::fs::File::create(&tmp).await?;
        let mut hasher = sha2::Sha256::new();
        let mut total = 0u64;
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| ApiError::Unreachable(error_chain(&e)))?;
            hasher.update(&chunk);
            total += chunk.len() as u64;
            file.write_all(&chunk).await?;
        }
        file.flush().await?;
        file.sync_all().await?;
        drop(file);
        let got = hex::encode(hasher.finalize());
        if let Some(exp) = expected {
            if got != exp {
                return Err(ApiError::Local(format!(
                    "downloaded content digest {got} does not match expected {exp}"
                )));
            }
        }
        tokio::fs::rename(&tmp, dest).await?;
        Ok(total)
    }
    .await;
    if result.is_err() {
        let _ = tokio::fs::remove_file(&tmp).await;
    }
    result
}

/// Streaming SHA-256 of a file; returns (hex digest, size in bytes).
pub async fn hash_file(path: &Path) -> ApiResult<(String, u64)> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || -> std::io::Result<(String, u64)> {
        use std::io::Read;
        let mut f = std::fs::File::open(&path)?;
        let mut hasher = sha2::Sha256::new();
        let mut buf = vec![0u8; 256 * 1024];
        let mut total = 0u64;
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            total += n as u64;
        }
        Ok((hex::encode(hasher.finalize()), total))
    })
    .await
    .map_err(|e| ApiError::Local(e.to_string()))?
    .map_err(ApiError::from)
}

fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(inner) = src {
        let t = inner.to_string();
        if !s.contains(&t) {
            s.push_str(": ");
            s.push_str(&t);
        }
        src = inner.source();
    }
    s
}
