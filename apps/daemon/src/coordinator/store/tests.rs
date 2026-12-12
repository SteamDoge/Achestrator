//! Store tests on real SQLite with explicit timestamps.

use super::*;
use crate::coordinator::pki::{create_ca, Signer};
use ache_domain::{JobState, Placement, ShardState};

/// A fixed instant before any certificate issued by the test CA expires.
const T0: i64 = 1_780_000_000_000;

struct Fx {
    store: Store,
    signer: Signer,
    owner: Principal,
}

fn fx() -> Fx {
    let ca = create_ca("wtest").unwrap();
    let signer = Signer::load("wtest", &ca.cert_pem, &ca.key_pem).unwrap();
    let mut store = Store::open_in_memory(LeaseConfig::default()).unwrap();
    let owner = Principal {
        id: "d-owner".into(),
        kind: PrincipalKind::Device,
        name: "owner".into(),
        roles: Roles::from_slice(&[Role::Owner, Role::Compute]),
    };
    let k = ache_client::pki::generate_key_and_csr("owner").unwrap();
    let issued = signer.issue_from_csr(&k.csr_pem, &owner.id).unwrap();
    store
        .init_workspace(
            &WorkspaceMeta {
                workspace_id: "wtest".into(),
                workspace_name: "test".into(),
                epoch: "ep1".into(),
            },
            &owner,
            &issued,
            T0,
        )
        .unwrap();
    assert_eq!(store.authenticate(&issued.fingerprint, T0).unwrap(), owner);
    Fx {
        store,
        signer,
        owner,
    }
}

impl Fx {
    /// Invite → enroll → approve; returns the principal and its cert fingerprint.
    fn add_device(&mut self, name: &str, roles: &[Role]) -> (Principal, String) {
        let secret = ache_client::random_hex(16);
        let hash = ache_client::sha256_hex(secret.as_bytes());
        let roles = Roles::from_slice(roles);
        self.store
            .create_invite(&hash, roles, &self.owner.id, T0, T0 + 600_000)
            .unwrap();
        let k = ache_client::pki::generate_key_and_csr(name).unwrap();
        let e = self
            .store
            .enroll(&hash, name, &k.csr_pem, &k.key_fingerprint, T0)
            .unwrap();
        assert_eq!(e.state, EnrollmentState::Pending);
        let e = self
            .store
            .approve_enrollment(&e.enrollment_id, None, &self.signer, T0)
            .unwrap();
        let der = ache_client::pki::first_cert_der(e.cert_pem.as_ref().unwrap()).unwrap();
        let fp = ache_client::pki::cert_fingerprint(&der);
        let p = self.store.authenticate(&fp, T0).unwrap();
        (p, fp)
    }

    fn heartbeat(&mut self, p: &Principal, slots: u32, now: i64) {
        let req = HeartbeatRequest {
            boot_id: format!("boot-{}", p.id),
            seq: now as u64,
            accepting: true,
            slots,
            active: 0,
            capabilities: Capabilities {
                templates: vec!["file.sha256.v1".into()],
                ..Default::default()
            },
        };
        assert!(self.store.heartbeat(p, &req, now).unwrap());
    }

    fn upload(&mut self, who: &Principal, content: &str) -> String {
        let d = ache_client::sha256_hex(content.as_bytes());
        self.store
            .register_upload(&who.id, &d, content.len() as u64, T0)
            .unwrap();
        d
    }

    fn submit(&mut self, inputs: Vec<String>, placement: Placement, key: &str) -> String {
        let req = SubmitJobRequest {
            template: "file.sha256.v1".into(),
            inputs,
            input_names: None,
            placement,
            queue_ttl_s: 3600,
            run_timeout_s: 60,
        };
        let body = serde_json::to_vec(&req).unwrap();
        let owner = self.owner.clone();
        self.store
            .create_job(&owner, &req, key, &ache_client::sha256_hex(&body), T0)
            .unwrap()
            .0
            .job_id
    }

    fn claim(&mut self, p: &Principal, rid: &str, now: i64) -> Option<Lease> {
        self.store
            .claim(
                p,
                &ClaimRequest {
                    request_id: rid.into(),
                    templates: vec!["file.sha256.v1".into()],
                    wait_ms: None,
                },
                now,
            )
            .unwrap()
    }

    fn finish(&mut self, p: &Principal, lease: &Lease, now: i64) -> AppResult<CompleteResponse> {
        let out = format!("{}\n", lease.input_digest);
        let d = ache_client::sha256_hex(out.as_bytes());
        self.store
            .record_output(p, &lease.attempt_id, &lease.proof(), &d, 65, now)?;
        self.store.complete(
            p,
            &lease.attempt_id,
            &CompleteRequest {
                proof: lease.proof(),
                result_digest: d,
                result_bytes: 65,
            },
            now,
        )
    }

    fn job(&mut self, id: &str, now: i64) -> JobDetail {
        let owner = self.owner.clone();
        self.store.job_detail(&owner, id, now).unwrap()
    }
}

#[test]
fn invite_is_single_use_and_roles_are_bounded() {
    let mut f = fx();
    let secret_hash = ache_client::sha256_hex(b"s1");
    f.store
        .create_invite(
            &secret_hash,
            Roles::from_slice(&[Role::Compute]),
            "d-owner",
            T0,
            T0 + 1000,
        )
        .unwrap();
    let k = ache_client::pki::generate_key_and_csr("a").unwrap();
    let e = f
        .store
        .enroll(&secret_hash, "a", &k.csr_pem, &k.key_fingerprint, T0)
        .unwrap();
    let again = f
        .store
        .enroll(&secret_hash, "b", &k.csr_pem, &k.key_fingerprint, T0);
    assert_eq!(again.unwrap_err().code, ErrorCode::InviteInvalid);
    // Cannot escalate beyond the invite.
    let err = f
        .store
        .approve_enrollment(
            &e.enrollment_id,
            Some(Roles::from_slice(&[Role::Owner])),
            &f.signer,
            T0,
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    // Expired invite.
    let h2 = ache_client::sha256_hex(b"s2");
    f.store
        .create_invite(
            &h2,
            Roles::from_slice(&[Role::Compute]),
            "d-owner",
            T0,
            T0 + 1000,
        )
        .unwrap();
    let err = f
        .store
        .enroll(&h2, "c", &k.csr_pem, &k.key_fingerprint, T0 + 1000)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InviteInvalid);
}

#[test]
fn revoke_blocks_auth_and_releases_leases() {
    let mut f = fx();
    let (w, fp) = f.add_device("worker", &[Role::Compute]);
    f.heartbeat(&w, 1, T0);
    let d = f.upload(&f.owner.clone(), "hello");
    let job = f.submit(vec![d], Placement::Auto, "k1");
    let lease = f.claim(&w, "r1", T0).unwrap();
    let owner = f.owner.clone();
    f.store.revoke_principal(&owner, &w.id, T0 + 1).unwrap();
    assert_eq!(
        f.store.authenticate(&fp, T0 + 2).unwrap_err().code,
        ErrorCode::Unauthenticated
    );
    // The shard went back to the queue and the old lease cannot publish.
    assert_eq!(f.job(&job, T0 + 2).shards[0].state, ShardState::Queued);
    assert_eq!(
        f.finish(&w, &lease, T0 + 3).unwrap_err().code,
        ErrorCode::LeaseStale
    );
    // Owner cannot revoke itself.
    assert!(f.store.revoke_principal(&owner, &owner.id, T0).is_err());
}

#[test]
fn idempotent_submission() {
    let mut f = fx();
    let d = f.upload(&f.owner.clone(), "x");
    let a = f.submit(vec![d.clone()], Placement::Auto, "same");
    let b = f.submit(vec![d.clone()], Placement::Auto, "same");
    assert_eq!(a, b);
    let req = SubmitJobRequest {
        template: "file.sha256.v1".into(),
        inputs: vec![d],
        input_names: None,
        placement: Placement::Auto,
        queue_ttl_s: 10,
        run_timeout_s: 60,
    };
    let owner = f.owner.clone();
    let err = f
        .store
        .create_job(&owner, &req, "same", "different-hash", T0)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::IdempotencyConflict);
}

#[test]
fn inputs_must_be_uploaded_by_submitter() {
    let mut f = fx();
    let (m, _) = f.add_device("mgr", &[Role::Manage]);
    let d = f.upload(&m, "secret");
    let req = SubmitJobRequest {
        template: "file.sha256.v1".into(),
        inputs: vec![d],
        input_names: None,
        placement: Placement::Auto,
        queue_ttl_s: 10,
        run_timeout_s: 60,
    };
    let owner = f.owner.clone();
    let err = f.store.create_job(&owner, &req, "k", "h", T0).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
}

#[test]
fn pinned_and_pool_placement_never_drift() {
    let mut f = fx();
    let (a, _) = f.add_device("a", &[Role::Compute]);
    let (b, _) = f.add_device("b", &[Role::Compute]);
    f.heartbeat(&a, 4, T0);
    f.heartbeat(&b, 4, T0);
    let d1 = f.upload(&f.owner.clone(), "1");
    let d2 = f.upload(&f.owner.clone(), "2");
    let job = f.submit(vec![d1, d2], Placement::Pinned { node: b.id.clone() }, "p");
    assert!(f.claim(&a, "a1", T0).is_none());
    let l1 = f.claim(&b, "b1", T0).unwrap();
    let l2 = f.claim(&b, "b2", T0).unwrap();
    assert_ne!(l1.shard_id, l2.shard_id);
    assert_eq!(l1.ordinal, 0);
    let d3 = f.upload(&f.owner.clone(), "3");
    let pool = f.submit(
        vec![d3],
        Placement::Pool {
            nodes: vec![a.id.clone()],
        },
        "q",
    );
    assert!(f.claim(&b, "b3", T0).is_none());
    let l3 = f.claim(&a, "a2", T0).unwrap();
    assert_eq!(l3.job_id, pool);
    f.finish(&b, &l1, T0 + 10).unwrap();
    f.finish(&b, &l2, T0 + 10).unwrap();
    let j = f.job(&job, T0 + 10);
    assert_eq!(j.summary.state, JobState::Succeeded);
    assert!(j
        .shards
        .iter()
        .all(|s| s.node.as_deref() == Some(b.id.as_str())));
}

#[test]
fn slots_limit_concurrent_leases_and_request_id_replays() {
    let mut f = fx();
    let (w, _) = f.add_device("w", &[Role::Compute]);
    f.heartbeat(&w, 1, T0);
    let d1 = f.upload(&f.owner.clone(), "1");
    let d2 = f.upload(&f.owner.clone(), "2");
    f.submit(vec![d1, d2], Placement::Auto, "k");
    let l = f.claim(&w, "r1", T0).unwrap();
    // Same request id replays the same lease (lost response).
    assert_eq!(
        f.claim(&w, "r1", T0 + 1).unwrap(),
        Lease {
            ttl_ms: l.ttl_ms - 1,
            ..l.clone()
        }
    );
    // Slot is full.
    assert!(f.claim(&w, "r2", T0 + 1).is_none());
}

#[test]
fn expiry_fences_old_generation_and_reassigns() {
    let mut f = fx();
    let (a, _) = f.add_device("a", &[Role::Compute]);
    let (b, _) = f.add_device("b", &[Role::Compute]);
    f.heartbeat(&a, 1, T0);
    f.heartbeat(&b, 1, T0);
    let d = f.upload(&f.owner.clone(), "x");
    let job = f.submit(vec![d], Placement::Auto, "k");
    let old = f.claim(&a, "a1", T0).unwrap();
    assert_eq!(old.generation, 1);
    // Renew keeps it alive, marks running.
    let r = f
        .store
        .renew(
            &a,
            &old.attempt_id,
            &RenewRequest {
                proof: old.proof(),
                running: true,
            },
            T0 + 10_000,
        )
        .unwrap();
    assert!(!r.cancel);
    assert_eq!(
        f.job(&job, T0 + 10_000).shards[0].state,
        ShardState::Running
    );
    // Lease expires without renewal.
    let late = T0 + 10_000 + ache_domain::limits::LEASE_TTL_MS;
    assert_eq!(f.store.sweep(late).unwrap(), 1);
    let j = f.job(&job, late);
    assert_eq!(j.shards[0].state, ShardState::Queued);
    assert_eq!(j.shards[0].error.as_ref().unwrap().code, "lease_expired");
    // Backoff before reassignment.
    let later = late + 60_001;
    let new = f.claim(&b, "b1", later).unwrap();
    assert_eq!(new.generation, 2);
    // Old holder cannot publish, renew or upload.
    assert_eq!(
        f.finish(&a, &old, later).unwrap_err().code,
        ErrorCode::LeaseStale
    );
    let rn = f.store.renew(
        &a,
        &old.attempt_id,
        &RenewRequest {
            proof: old.proof(),
            running: true,
        },
        later,
    );
    assert_eq!(rn.unwrap_err().code, ErrorCode::LeaseStale);
    // Wrong epoch is rejected even for the live lease.
    let mut bad = new.proof();
    bad.workspace_epoch = "other".into();
    assert!(f
        .store
        .lease_input(&b, &new.attempt_id, &bad, later)
        .is_err());
    // Current holder publishes; a retry of the same completion is a duplicate, not an error.
    let c = f.finish(&b, &new, later + 1).unwrap();
    assert_eq!(c.shard_state, ShardState::Succeeded);
    assert!(!c.duplicate);
    let published = f.job(&job, later + 2).shards[0]
        .result_digest
        .clone()
        .unwrap();
    let again = f.store.complete(
        &b,
        &new.attempt_id,
        &CompleteRequest {
            proof: new.proof(),
            result_digest: published,
            result_bytes: 65,
        },
        later + 2,
    );
    assert!(again.unwrap().duplicate);
    assert_eq!(f.job(&job, later + 2).summary.state, JobState::Succeeded);
}

#[test]
fn retry_budget_then_failed() {
    let mut f = fx();
    let (w, _) = f.add_device("w", &[Role::Compute]);
    let d = f.upload(&f.owner.clone(), "x");
    let job = f.submit(vec![d], Placement::Auto, "k");
    let mut now = T0;
    for i in 0..3 {
        f.heartbeat(&w, 1, now);
        let l = f.claim(&w, &format!("r{i}"), now).expect("claim");
        f.store
            .fail(
                &w,
                &l.attempt_id,
                &FailRequest {
                    proof: l.proof(),
                    code: "io".into(),
                    message: "disk".into(),
                    retryable: true,
                },
                now,
            )
            .unwrap();
        now += 120_000;
    }
    let j = f.job(&job, now);
    assert_eq!(j.summary.state, JobState::Failed);
    assert_eq!(j.shards[0].attempts, 3);
}

#[test]
fn non_retryable_failure_is_final_and_others_continue() {
    let mut f = fx();
    let (w, _) = f.add_device("w", &[Role::Compute]);
    f.heartbeat(&w, 2, T0);
    let d1 = f.upload(&f.owner.clone(), "1");
    let d2 = f.upload(&f.owner.clone(), "2");
    let job = f.submit(vec![d1, d2], Placement::Auto, "k");
    let l1 = f.claim(&w, "r1", T0).unwrap();
    let l2 = f.claim(&w, "r2", T0).unwrap();
    f.store
        .fail(
            &w,
            &l1.attempt_id,
            &FailRequest {
                proof: l1.proof(),
                code: "bad_input".into(),
                message: "x".into(),
                retryable: false,
            },
            T0,
        )
        .unwrap();
    assert_eq!(f.job(&job, T0).summary.state, JobState::Running);
    f.finish(&w, &l2, T0).unwrap();
    let j = f.job(&job, T0);
    assert_eq!(j.summary.state, JobState::Failed);
    assert_eq!(j.summary.counts.succeeded, 1);
}

#[test]
fn cancel_before_complete_wins_and_after_complete_keeps_result() {
    let mut f = fx();
    let (w, _) = f.add_device("w", &[Role::Compute]);
    f.heartbeat(&w, 2, T0);
    let d1 = f.upload(&f.owner.clone(), "1");
    let d2 = f.upload(&f.owner.clone(), "2");
    let d3 = f.upload(&f.owner.clone(), "3");
    let job = f.submit(vec![d1, d2, d3], Placement::Auto, "k");
    let l1 = f.claim(&w, "r1", T0).unwrap();
    let l2 = f.claim(&w, "r2", T0).unwrap();
    f.finish(&w, &l1, T0 + 1).unwrap();
    let owner = f.owner.clone();
    let c = f.store.cancel_job(&owner, &job, T0 + 2).unwrap();
    assert_eq!(c.state, JobState::Cancelling);
    // Renewal tells the worker to stop.
    let r = f
        .store
        .renew(
            &w,
            &l2.attempt_id,
            &RenewRequest {
                proof: l2.proof(),
                running: true,
            },
            T0 + 3,
        )
        .unwrap();
    assert!(r.cancel);
    // A completion arriving after the cancel does not publish.
    let late = f.finish(&w, &l2, T0 + 4).unwrap();
    assert_eq!(late.shard_state, ShardState::Cancelled);
    let j = f.job(&job, T0 + 4);
    assert_eq!(j.summary.state, JobState::Cancelled);
    assert_eq!(j.shards[0].state, ShardState::Succeeded);
    assert_eq!(j.shards[2].state, ShardState::Cancelled);
    // Repeated cancel returns the same terminal state.
    assert_eq!(
        f.store.cancel_job(&owner, &job, T0 + 5).unwrap().state,
        JobState::Cancelled
    );
}

#[test]
fn queue_deadline_fails_unclaimed_shards() {
    let mut f = fx();
    let d = f.upload(&f.owner.clone(), "x");
    let req = SubmitJobRequest {
        template: "file.sha256.v1".into(),
        inputs: vec![d],
        input_names: None,
        placement: Placement::Auto,
        queue_ttl_s: 5,
        run_timeout_s: 60,
    };
    let owner = f.owner.clone();
    let job = f
        .store
        .create_job(&owner, &req, "k", "h", T0)
        .unwrap()
        .0
        .job_id;
    let detail = f.job(&job, T0);
    assert!(detail
        .waiting_reasons
        .iter()
        .any(|r| r.starts_with("node_offline:")
            || r == "no_compute_nodes"
            || r.starts_with("node_")));
    f.store.sweep(T0 + 5_000).unwrap();
    let j = f.job(&job, T0 + 5_000);
    assert_eq!(j.summary.state, JobState::Failed);
    assert_eq!(j.shards[0].error.as_ref().unwrap().code, "queue_expired");
}

#[test]
fn worker_restart_and_coordinator_restart_release_leases() {
    let mut f = fx();
    let (w, _) = f.add_device("w", &[Role::Compute]);
    f.heartbeat(&w, 1, T0);
    let d = f.upload(&f.owner.clone(), "x");
    let job = f.submit(vec![d], Placement::Auto, "k");
    let l = f.claim(&w, "r1", T0).unwrap();
    // New boot id → old attempts lost.
    let req = HeartbeatRequest {
        boot_id: "new-boot".into(),
        seq: 1,
        accepting: true,
        slots: 1,
        active: 0,
        capabilities: Capabilities::default(),
    };
    f.store.heartbeat(&w, &req, T0 + 1).unwrap();
    assert_eq!(f.job(&job, T0 + 1).shards[0].state, ShardState::Queued);
    assert!(f.finish(&w, &l, T0 + 2).is_err());
    let l2 = f.claim(&w, "r2", T0 + 100_000).unwrap();
    assert_eq!(f.store.recover_after_restart(T0 + 100_001).unwrap(), 1);
    assert!(f.finish(&w, &l2, T0 + 100_002).is_err());
}

#[test]
fn events_and_cursor_expiry() {
    let mut f = fx();
    let owner = f.owner.clone();
    let start = f.store.event_watermark().unwrap();
    let d = f.upload(&owner, "x");
    let job = f.submit(vec![d], Placement::Auto, "k");
    let page = f.store.events_after(&owner, start, 100).unwrap();
    assert_eq!(page.events.len(), 1);
    assert_eq!(page.events[0].job_id.as_deref(), Some(job.as_str()));
    assert_eq!(page.next_cursor, page.events[0].id);
    // Cursor from the future (e.g. restored backup) is rejected.
    assert_eq!(
        f.store
            .events_after(&owner, page.next_cursor + 10, 100)
            .unwrap_err()
            .code,
        ErrorCode::CursorExpired
    );
    // After retention pruning, an old cursor is rejected.
    f.store
        .sweep(T0 + ache_domain::limits::EVENT_RETENTION_MS + 1)
        .unwrap();
    assert_eq!(
        f.store.events_after(&owner, start, 100).unwrap_err().code,
        ErrorCode::CursorExpired
    );
}

#[test]
fn compute_only_device_cannot_see_jobs() {
    let mut f = fx();
    let (w, _) = f.add_device("w", &[Role::Compute]);
    let err = f.store.list_jobs(&w, None, 10).unwrap_err();
    assert_eq!(err.code, ErrorCode::Forbidden);
    let (m, _) = f.add_device("m", &[Role::Manage]);
    let d = f.upload(&f.owner.clone(), "x");
    let job = f.submit(vec![d.clone()], Placement::Auto, "k");
    // Management devices of the same private workspace see all jobs.
    assert!(f.store.job_detail(&m, &job, T0).is_ok());
    assert!(f.store.can_read_blob(&f.owner.clone(), &d).unwrap());
    assert!(!f.store.can_read_blob(&w, &d).unwrap());
}

#[test]
fn apps_cannot_read_workspace_wide_management_lists() {
    let mk = |kind, roles: &[Role]| Principal {
        id: "x".into(),
        kind,
        name: "x".into(),
        roles: Roles::from_slice(roles),
    };
    assert!(mk(PrincipalKind::Device, &[Role::Manage])
        .require_device_manage()
        .is_ok());
    assert!(mk(PrincipalKind::Device, &[Role::Owner])
        .require_device_manage()
        .is_ok());
    assert!(mk(PrincipalKind::Device, &[Role::Compute])
        .require_device_manage()
        .is_err());
    // Applications carry `manage` for their own jobs only.
    let app = mk(PrincipalKind::App, &[Role::Manage]);
    assert!(app.require(Role::Manage).is_ok());
    assert!(app.require_device_manage().is_err());
}
