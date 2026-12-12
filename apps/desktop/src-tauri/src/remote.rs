//! Coordinator operations over mTLS with this device's identity (`ache-client`). Every function
//! here is independent of Tauri so it can be exercised from tests against a real workspace.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ache_client::paths::{write_atomic, Layout};
use ache_client::{ApiClient, DeviceIdentity};
use ache_domain::api::*;
use ache_domain::{JobState, Placement, Roles};
use serde::{Deserialize, Serialize};

use crate::error::{HostError, HostResult};

/// Caches one authenticated client per identity (reloaded when the certificate or the
/// coordinator addresses change, e.g. after a renewal or a fresh join).
pub struct Remote {
    layout: Layout,
    cache: Mutex<Option<(String, Arc<ApiClient>)>>,
}

impl Remote {
    pub fn new(home: PathBuf) -> Self {
        Self {
            layout: Layout::new(home),
            cache: Mutex::new(None),
        }
    }

    pub fn home(&self) -> &Path {
        &self.layout.home
    }

    pub fn enrolled(&self) -> bool {
        DeviceIdentity::exists(&self.layout)
    }

    pub fn identity(&self) -> HostResult<DeviceIdentity> {
        if !self.enrolled() {
            return Err(HostError::new(
                "not_enrolled",
                "this device is not in a workspace yet",
            ));
        }
        Ok(DeviceIdentity::load(&self.layout)?)
    }

    pub fn client(&self) -> HostResult<Arc<ApiClient>> {
        let id = self.identity()?;
        let key = format!(
            "{}|{}|{}",
            id.meta.device_id,
            id.meta.cert_not_after,
            id.meta.addresses.join(",")
        );
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((k, c)) = cache.as_ref() {
            if *k == key {
                return Ok(c.clone());
            }
        }
        let c = Arc::new(ApiClient::new(&id)?);
        *cache = Some((key, c.clone()));
        Ok(c)
    }

    // ---- workspace / devices --------------------------------------------------------------------

    pub async fn info(&self) -> HostResult<InfoResponse> {
        Ok(self.client()?.info().await?)
    }

    pub async fn nodes(&self) -> HostResult<NodeList> {
        Ok(self.client()?.nodes().await?)
    }

    pub async fn create_invite(
        &self,
        roles: &[String],
        ttl_s: Option<i64>,
    ) -> HostResult<CreateInviteResponse> {
        let roles = Roles::parse_text(&roles.join(","))
            .filter(|r| !r.is_empty())
            .ok_or_else(|| HostError::new("invalid_request", "choose at least one valid role"))?;
        Ok(self
            .client()?
            .create_invite(&CreateInviteRequest { roles, ttl_s })
            .await?)
    }

    pub async fn enrollments(&self) -> HostResult<Vec<EnrollmentItem>> {
        let list = self.client()?.list_enrollments().await?;
        Ok(list
            .enrollments
            .into_iter()
            .map(EnrollmentItem::from)
            .collect())
    }

    pub async fn approve(&self, enrollment_id: &str) -> HostResult<EnrollmentItem> {
        check_id(enrollment_id)?;
        let v = self
            .client()?
            .approve(enrollment_id, &ApproveRequest::default())
            .await?;
        Ok(v.into())
    }

    pub async fn reject(&self, enrollment_id: &str) -> HostResult<EnrollmentItem> {
        check_id(enrollment_id)?;
        Ok(self.client()?.reject(enrollment_id).await?.into())
    }

    pub async fn devices(&self) -> HostResult<PrincipalList> {
        Ok(self.client()?.principals().await?)
    }

    pub async fn revoke(&self, principal_id: &str) -> HostResult<PrincipalView> {
        check_id(principal_id)?;
        Ok(self.client()?.revoke(principal_id).await?)
    }

    // ---- jobs -----------------------------------------------------------------------------------

    pub async fn jobs(&self, limit: u32) -> HostResult<JobList> {
        Ok(self.client()?.jobs(None, limit.clamp(1, 200)).await?)
    }

    pub async fn job(&self, job_id: &str) -> HostResult<JobDetail> {
        check_id(job_id)?;
        Ok(self.client()?.job(job_id).await?)
    }

    pub async fn cancel(&self, job_id: &str) -> HostResult<CancelResponse> {
        check_id(job_id)?;
        Ok(self.client()?.cancel_job(job_id).await?)
    }

    pub async fn events(&self, after: i64, wait_ms: i64) -> HostResult<EventPage> {
        Ok(self
            .client()?
            .events(
                after.max(0),
                wait_ms.clamp(0, ache_domain::limits::LONG_POLL_MS),
            )
            .await?)
    }

    /// Hashes and uploads every file, then submits one `file.sha256.v1` job. Transport failures
    /// of the submit itself are retried with the same idempotency key and body, so one
    /// submission never creates two jobs.
    pub async fn submit(
        &self,
        req: &NewJobRequest,
        mut progress: impl FnMut(UploadProgress),
    ) -> HostResult<SubmitOutcome> {
        let key = req.idempotency_key.trim();
        if key.len() < 16
            || key.len() > 128
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(HostError::new("invalid_request", "invalid idempotency key"));
        }
        if req.files.is_empty() {
            return Err(HostError::new(
                "invalid_request",
                "choose at least one file",
            ));
        }
        let c = self.client()?;
        let info = c.info().await?;
        if info.api_major != ache_domain::API_MAJOR {
            return Err(HostError::new(
                "incompatible_version",
                format!(
                    "coordinator speaks API v{} but this app speaks v{}",
                    info.api_major,
                    ache_domain::API_MAJOR
                ),
            ));
        }
        let file_count = req.files.len() as u32;
        let mut inputs: Vec<String> = Vec::new();
        let mut names = Vec::new();
        let mut uploaded = 0u64;
        let mut skipped = 0u32;
        for (i, f) in req.files.iter().enumerate() {
            let path = PathBuf::from(f);
            let name = display_name(&path);
            let meta =
                std::fs::metadata(&path).map_err(|e| HostError::local(format!("{name}: {e}")))?;
            if !meta.is_file() {
                return Err(HostError::new(
                    "invalid_request",
                    format!("{name} is not a regular file"),
                ));
            }
            let mut report = |phase: UploadPhase, size: u64| {
                progress(UploadProgress {
                    file_index: i as u32,
                    file_count,
                    name: name.clone(),
                    phase,
                    size,
                })
            };
            report(UploadPhase::Hashing, meta.len());
            let (digest, size) = ache_client::api::hash_file(&path).await?;
            if inputs.contains(&digest) {
                skipped += 1;
                report(UploadPhase::Skipped, size);
                continue;
            }
            report(UploadPhase::Uploading, size);
            c.upload_file_as(&path, &digest, size).await?;
            report(UploadPhase::Done, size);
            uploaded += size;
            inputs.push(digest);
            names.push(name.chars().take(255).collect::<String>());
        }
        let body = SubmitJobRequest {
            template: ache_domain::template::FILE_SHA256_V1.into(),
            inputs,
            input_names: Some(names),
            placement: req.placement.clone(),
            queue_ttl_s: req.queue_ttl_s.unwrap_or(3600),
            run_timeout_s: req.run_timeout_s.unwrap_or(120),
        };
        body.validate()
            .map_err(|e| HostError::new("invalid_request", e))?;
        let mut attempt = 0;
        let resp = loop {
            match c.submit_job(&body, key).await {
                Ok(r) => break r,
                Err(e) if e.is_retryable() && attempt < 3 => {
                    tokio::time::sleep(Duration::from_secs(1 << attempt)).await;
                    attempt += 1;
                }
                Err(e) => return Err(e.into()),
            }
        };
        Ok(SubmitOutcome {
            job_id: resp.job_id,
            state: resp.state,
            input_count: body.inputs.len() as u32,
            skipped_duplicates: skipped,
            uploaded_bytes: uploaded,
        })
    }

    /// Downloads every available result into `dir` and writes `manifest.json`, the same layout
    /// as `ache-d fetch`. Partially successful jobs download what exists.
    pub async fn download(&self, job_id: &str, dir: &Path) -> HostResult<Manifest> {
        check_id(job_id)?;
        let c = self.client()?;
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
            &serde_json::to_vec_pretty(&m).map_err(HostError::local)?,
            false,
        )?;
        Ok(m)
    }
}

/// Ids are interpolated into URL paths; reject anything outside the protocol's id alphabet.
fn check_id(id: &str) -> HostResult<()> {
    if ache_domain::is_valid_id(id) {
        Ok(())
    } else {
        Err(HostError::new("invalid_request", "invalid id"))
    }
}

pub fn display_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

/// A pending or decided enrollment plus the short verification code the joining device shows.
#[derive(Debug, Clone, Serialize)]
pub struct EnrollmentItem {
    #[serde(flatten)]
    pub view: EnrollmentView,
    pub verification_code: String,
}

impl From<EnrollmentView> for EnrollmentItem {
    fn from(mut view: EnrollmentView) -> Self {
        // Certificates are not needed by the UI.
        view.cert_pem = None;
        view.ca_pem = None;
        Self {
            verification_code: ache_client::pki::short_code(&view.key_fingerprint),
            view,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct NewJobRequest {
    /// Absolute paths chosen in the file dialog.
    pub files: Vec<String>,
    pub placement: Placement,
    /// Generated once per submission by the UI and reused on retry.
    pub idempotency_key: String,
    #[serde(default)]
    pub queue_ttl_s: Option<u64>,
    #[serde(default)]
    pub run_timeout_s: Option<u64>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UploadPhase {
    Hashing,
    Uploading,
    Done,
    Skipped,
}

#[derive(Debug, Clone, Serialize)]
pub struct UploadProgress {
    pub file_index: u32,
    pub file_count: u32,
    pub name: String,
    pub phase: UploadPhase,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SubmitOutcome {
    pub job_id: String,
    pub state: JobState,
    pub input_count: u32,
    pub skipped_duplicates: u32,
    pub uploaded_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub ordinal: u32,
    pub input_name: Option<String>,
    pub input_digest: String,
    pub state: String,
    pub result_digest: Option<String>,
    pub result_file: Option<String>,
    /// For file.sha256.v1: the computed digest (result content without LF).
    pub value: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub job_id: String,
    pub state: String,
    pub template: String,
    pub entries: Vec<ManifestEntry>,
}

/// A file chosen for a new job, with its size for the upload summary.
#[derive(Debug, Clone, Serialize)]
pub struct PickedFile {
    pub path: String,
    pub name: String,
    pub size: u64,
}

pub fn describe_files(paths: Vec<PathBuf>) -> Vec<PickedFile> {
    paths
        .into_iter()
        .filter_map(|p| {
            let meta = std::fs::metadata(&p).ok().filter(|m| m.is_file())?;
            Some(PickedFile {
                name: display_name(&p),
                path: p.to_string_lossy().into_owned(),
                size: meta.len(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_checked_before_use_in_paths() {
        assert!(check_id("j-0123abcd").is_ok());
        assert_eq!(check_id("../x").unwrap_err().code, "invalid_request");
        assert!(check_id("").is_err());
    }

    #[test]
    fn enrollment_item_carries_code_and_drops_pems() {
        let v = EnrollmentView {
            enrollment_id: "e-1".into(),
            state: EnrollmentState::Pending,
            device_name: "laptop".into(),
            key_fingerprint: "abcdef0123456789ffff".into(),
            max_roles: Roles::empty(),
            created_at: "2026-01-01T00:00:00Z".into(),
            principal_id: None,
            roles: None,
            cert_pem: Some("x".into()),
            ca_pem: Some("y".into()),
            workspace_name: None,
        };
        let item = EnrollmentItem::from(v);
        assert_eq!(item.verification_code, "abcd-ef01-2345-6789");
        let json = serde_json::to_value(&item).unwrap();
        assert_eq!(json["enrollment_id"], "e-1");
        assert!(json.get("cert_pem").is_none());
    }

    #[test]
    fn new_job_request_parses_placement() {
        let r: NewJobRequest = serde_json::from_str(
            r#"{"files":["a"],"placement":{"mode":"pool","nodes":["n1","n2"]},"idempotency_key":"k"}"#,
        )
        .unwrap();
        assert_eq!(r.placement.targets(), vec!["n1", "n2"]);
    }

    #[tokio::test]
    async fn not_enrolled_is_a_stable_code() {
        let dir =
            std::env::temp_dir().join(format!("ache-desktop-test-{}", ache_client::random_hex(4)));
        let r = Remote::new(dir.clone());
        assert_eq!(r.nodes().await.unwrap_err().code, "not_enrolled");
        let _ = std::fs::remove_dir_all(dir);
    }
}
