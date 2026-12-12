//! SQLite persistence for the coordinator. All writes run in short `IMMEDIATE` transactions on
//! one connection owned by the coordinator process; the coordinator lock file guarantees a
//! single writer per workspace. Functions take `now` (UTC ms) so tests control time.

mod jobs;
mod schema;

use ache_domain::api::*;
use ache_domain::{ErrorCode, Role, Roles};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

use super::error::{AppError, AppResult};
use super::pki::Signer;
use crate::clock::rfc3339;

/// Timing knobs; production uses the defaults from `ache_domain::limits`.
#[derive(Debug, Clone)]
pub struct LeaseConfig {
    pub lease_ttl_ms: i64,
    pub transfer_budget_ms: i64,
    pub node_lost_after_ms: i64,
}

impl Default for LeaseConfig {
    fn default() -> Self {
        Self {
            lease_ttl_ms: ache_domain::limits::LEASE_TTL_MS,
            transfer_budget_ms: ache_domain::limits::TRANSFER_BUDGET_MS,
            node_lost_after_ms: ache_domain::limits::NODE_LOST_AFTER_MS,
        }
    }
}

/// An authenticated caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub id: String,
    pub kind: PrincipalKind,
    pub name: String,
    pub roles: Roles,
}

impl Principal {
    pub fn require(&self, role: Role) -> AppResult<()> {
        if self.roles.has(role) {
            Ok(())
        } else {
            Err(AppError::forbidden())
        }
    }

    /// Workspace-wide management reads (node and principal lists) are for management devices.
    /// Applications hold `manage` only to submit and manage their own jobs (ADR 0006 §3).
    pub fn require_device_manage(&self) -> AppResult<()> {
        if self.sees_all() {
            Ok(())
        } else {
            Err(AppError::forbidden())
        }
    }

    /// Private workspace: management devices see every job; apps and others only their own.
    pub fn can_view_owner(&self, owner: &str) -> bool {
        self.id == owner || (self.kind == PrincipalKind::Device && self.roles.has(Role::Manage))
    }

    fn sees_all(&self) -> bool {
        self.kind == PrincipalKind::Device && self.roles.has(Role::Manage)
    }
}

pub struct Store {
    conn: Connection,
    pub cfg: LeaseConfig,
}

#[derive(Debug, Clone)]
pub struct WorkspaceMeta {
    pub workspace_id: String,
    pub workspace_name: String,
    pub epoch: String,
}

impl Store {
    pub fn open(path: &std::path::Path, cfg: LeaseConfig) -> AppResult<Self> {
        let conn = Connection::open(path)?;
        Self::configure(conn, cfg)
    }

    #[cfg(test)]
    pub fn open_in_memory(cfg: LeaseConfig) -> AppResult<Self> {
        Self::configure(Connection::open_in_memory()?, cfg)
    }

    fn configure(mut conn: Connection, cfg: LeaseConfig) -> AppResult<Self> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.pragma_update(None, "foreign_keys", true)?;
        // WAL is only valid on a local filesystem; the coordinator directory must be local.
        let _: String = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        schema::migrate(&mut conn)?;
        Ok(Self { conn, cfg })
    }

    pub(crate) fn tx(&mut self) -> AppResult<rusqlite::Transaction<'_>> {
        Ok(self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?)
    }

    // ---- workspace --------------------------------------------------------------------------

    /// Initialises an empty database. Fails if a workspace already exists.
    pub fn init_workspace(
        &mut self,
        meta: &WorkspaceMeta,
        owner: &Principal,
        owner_cert: &super::pki::Issued,
        now: i64,
    ) -> AppResult<()> {
        let tx = self.tx()?;
        let exists: Option<String> = tx
            .query_row("SELECT value FROM meta WHERE key='workspace_id'", [], |r| {
                r.get(0)
            })
            .optional()?;
        if exists.is_some() {
            return Err(AppError::new(
                ErrorCode::Conflict,
                "workspace already initialised",
            ));
        }
        for (k, v) in [
            ("workspace_id", meta.workspace_id.as_str()),
            ("workspace_name", meta.workspace_name.as_str()),
            ("workspace_epoch", meta.epoch.as_str()),
        ] {
            tx.execute(
                "INSERT INTO meta(key, value) VALUES (?1, ?2)",
                params![k, v],
            )?;
        }
        tx.execute(
            "INSERT INTO meta(key, value) VALUES ('created_at', ?1)",
            params![now.to_string()],
        )?;
        insert_principal(&tx, owner, now)?;
        insert_cert(&tx, &owner.id, owner_cert, now)?;
        if owner.roles.has(Role::Compute) {
            tx.execute(
                "INSERT INTO nodes(principal_id) VALUES (?1)",
                params![owner.id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn meta(&self) -> AppResult<WorkspaceMeta> {
        let get = |k: &str| -> AppResult<String> {
            self.conn
                .query_row("SELECT value FROM meta WHERE key=?1", params![k], |r| {
                    r.get(0)
                })
                .optional()?
                .ok_or_else(|| AppError::internal("workspace not initialised"))
        };
        Ok(WorkspaceMeta {
            workspace_id: get("workspace_id")?,
            workspace_name: get("workspace_name")?,
            epoch: get("workspace_epoch")?,
        })
    }

    // ---- principals & certificates --------------------------------------------------------------

    /// Maps a client certificate fingerprint to an active principal.
    pub fn authenticate(&self, cert_fingerprint: &str, now: i64) -> AppResult<Principal> {
        let row = self
            .conn
            .query_row(
                "SELECT p.id, p.kind, p.name, p.roles, p.revoked_at, c.not_after
                 FROM certificates c JOIN principals p ON p.id = c.principal_id
                 WHERE c.fingerprint = ?1",
                params![cert_fingerprint],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Option<i64>>(4)?,
                        r.get::<_, i64>(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((id, kind, name, roles, revoked, not_after)) = row else {
            return Err(AppError::new(
                ErrorCode::Unauthenticated,
                "certificate is not registered in this workspace",
            ));
        };
        if revoked.is_some() {
            return Err(AppError::new(
                ErrorCode::Unauthenticated,
                "this identity has been revoked",
            ));
        }
        if not_after <= now {
            return Err(AppError::new(
                ErrorCode::Unauthenticated,
                "certificate expired",
            ));
        }
        Ok(Principal {
            id,
            kind: PrincipalKind::parse(&kind).unwrap_or(PrincipalKind::Device),
            name,
            roles: Roles::parse_text(&roles).unwrap_or_default(),
        })
    }

    pub fn principals(&self) -> AppResult<Vec<PrincipalView>> {
        let mut st = self.conn.prepare(
            "SELECT p.id, p.kind, p.name, p.roles, p.created_at, p.revoked_at,
                    (SELECT MAX(not_after) FROM certificates c WHERE c.principal_id = p.id)
             FROM principals p ORDER BY p.created_at, p.id",
        )?;
        let rows = st.query_map([], |r| {
            Ok(PrincipalView {
                id: r.get(0)?,
                kind: PrincipalKind::parse(&r.get::<_, String>(1)?)
                    .unwrap_or(PrincipalKind::Device),
                name: r.get(2)?,
                roles: Roles::parse_text(&r.get::<_, String>(3)?).unwrap_or_default(),
                created_at: rfc3339(r.get(4)?),
                revoked_at: r.get::<_, Option<i64>>(5)?.map(rfc3339),
                cert_not_after: r.get::<_, Option<i64>>(6)?.map(rfc3339),
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn principal_view(&self, id: &str) -> AppResult<PrincipalView> {
        self.principals()?
            .into_iter()
            .find(|p| p.id == id)
            .ok_or_else(|| AppError::not_found("principal"))
    }

    /// Revokes a principal: all its certificates stop authenticating immediately and its active
    /// leases are released for other nodes.
    pub fn revoke_principal(
        &mut self,
        actor: &Principal,
        id: &str,
        now: i64,
    ) -> AppResult<PrincipalView> {
        if actor.id == id {
            return Err(AppError::new(
                ErrorCode::Conflict,
                "an owner cannot revoke the identity it is using",
            ));
        }
        let tx = self.tx()?;
        let roles: Option<(String, Option<i64>)> = tx
            .query_row(
                "SELECT roles, revoked_at FROM principals WHERE id=?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((roles, revoked)) = roles else {
            return Err(AppError::not_found("principal"));
        };
        if revoked.is_none() {
            if Roles::parse_text(&roles)
                .unwrap_or_default()
                .has(Role::Owner)
            {
                let owners: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM principals WHERE revoked_at IS NULL AND (',' || roles || ',') LIKE '%,owner,%'",
                    [],
                    |r| r.get(0),
                )?;
                if owners <= 1 {
                    return Err(AppError::new(
                        ErrorCode::Conflict,
                        "cannot revoke the last owner",
                    ));
                }
            }
            tx.execute(
                "UPDATE principals SET revoked_at=?2 WHERE id=?1",
                params![id, now],
            )?;
            jobs::end_active_attempts_of_node(&tx, id, "node_revoked", now)?;
        }
        tx.commit()?;
        self.principal_view(id)
    }

    /// Registers an application principal (role `manage`, sees only its own jobs and blobs)
    /// and issues its certificate.
    pub fn create_app(
        &mut self,
        name: &str,
        csr_pem: &str,
        signer: &Signer,
        now: i64,
    ) -> AppResult<(PrincipalView, String)> {
        if !ache_domain::is_valid_display_name(name) {
            return Err(AppError::invalid(
                "app name must be 1-64 printable characters",
            ));
        }
        let principal = Principal {
            id: ache_client::random_id("app"),
            kind: PrincipalKind::App,
            name: name.to_string(),
            roles: Roles::from_slice(&[Role::Manage]),
        };
        let issued = signer
            .issue_from_csr(csr_pem, &principal.id)
            .map_err(|e| AppError::invalid(format!("{e:#}")))?;
        let tx = self.tx()?;
        if device_name_taken(&tx, name, None)? {
            return Err(AppError::new(
                ErrorCode::Conflict,
                "a device or app with this name already exists",
            ));
        }
        insert_principal(&tx, &principal, now)?;
        insert_cert(&tx, &principal.id, &issued, now)?;
        tx.commit()?;
        Ok((self.principal_view(&principal.id)?, issued.cert_pem))
    }

    /// Issues a fresh certificate for the caller's own principal (renewal over mTLS).
    pub fn renew_certificate(
        &mut self,
        caller: &Principal,
        csr_pem: &str,
        signer: &Signer,
        now: i64,
    ) -> AppResult<RenewCertResponse> {
        let issued = signer
            .issue_from_csr(csr_pem, &caller.id)
            .map_err(|e| AppError::invalid(format!("{e:#}")))?;
        let tx = self.tx()?;
        insert_cert(&tx, &caller.id, &issued, now)?;
        tx.commit()?;
        Ok(RenewCertResponse {
            cert_pem: issued.cert_pem,
            not_after: rfc3339(issued.not_after_ms),
        })
    }

    // ---- invites & enrollment --------------------------------------------------------------------

    pub fn create_invite(
        &mut self,
        secret_hash: &str,
        roles: Roles,
        created_by: &str,
        now: i64,
        expires_at: i64,
    ) -> AppResult<()> {
        self.conn.execute(
            "INSERT INTO invites(secret_hash, roles, created_by, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![secret_hash, roles.to_text(), created_by, now, expires_at],
        )?;
        Ok(())
    }

    /// Consumes an invite exactly once and records a pending enrollment.
    pub fn enroll(
        &mut self,
        secret_hash: &str,
        device_name: &str,
        csr_pem: &str,
        key_fingerprint: &str,
        now: i64,
    ) -> AppResult<EnrollmentView> {
        let tx = self.tx()?;
        let invite: Option<(String, i64, Option<i64>)> = tx
            .query_row(
                "SELECT roles, expires_at, consumed_at FROM invites WHERE secret_hash=?1",
                params![secret_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let invalid = |m: &str| AppError::new(ErrorCode::InviteInvalid, m);
        let Some((roles, expires_at, consumed)) = invite else {
            return Err(invalid("invite not recognised by this workspace"));
        };
        if consumed.is_some() {
            return Err(invalid("invite has already been used"));
        }
        if expires_at <= now {
            return Err(invalid("invite has expired; ask the owner for a new one"));
        }
        if device_name_taken(&tx, device_name, None)? {
            return Err(AppError::new(
                ErrorCode::Conflict,
                "a device with this name already exists in the workspace",
            ));
        }
        let changed = tx.execute(
            "UPDATE invites SET consumed_at=?2 WHERE secret_hash=?1 AND consumed_at IS NULL",
            params![secret_hash, now],
        )?;
        if changed != 1 {
            return Err(invalid("invite has already been used"));
        }
        let id = format!("e-{}", ache_client::random_hex(16));
        tx.execute(
            "INSERT INTO enrollments(id, invite_hash, device_name, csr_pem, key_fingerprint,
                                     max_roles, state, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', ?7)",
            params![
                id,
                secret_hash,
                device_name,
                csr_pem,
                key_fingerprint,
                roles,
                now
            ],
        )?;
        tx.commit()?;
        self.enrollment(&id, now)
    }

    pub fn enrollment(&self, id: &str, now: i64) -> AppResult<EnrollmentView> {
        let mut v = self
            .conn
            .query_row(
                "SELECT id, state, device_name, key_fingerprint, max_roles, created_at,
                        principal_id, roles, cert_pem
                 FROM enrollments WHERE id=?1",
                params![id],
                enrollment_from_row,
            )
            .optional()?
            .ok_or_else(|| AppError::not_found("enrollment"))?;
        if v.state == EnrollmentState::Pending && self.enrollment_expired(id, now)? {
            v.state = EnrollmentState::Expired;
        }
        Ok(v)
    }

    fn enrollment_expired(&self, id: &str, now: i64) -> AppResult<bool> {
        let created: i64 = self.conn.query_row(
            "SELECT created_at FROM enrollments WHERE id=?1",
            params![id],
            |r| r.get(0),
        )?;
        Ok(created + ache_domain::limits::ENROLLMENT_TTL_S * 1000 <= now)
    }

    pub fn pending_enrollments(&self, now: i64) -> AppResult<Vec<EnrollmentView>> {
        let mut st = self.conn.prepare(
            "SELECT id, state, device_name, key_fingerprint, max_roles, created_at,
                    principal_id, roles, NULL
             FROM enrollments WHERE state='pending' AND created_at > ?1 ORDER BY created_at",
        )?;
        let cutoff = now - ache_domain::limits::ENROLLMENT_TTL_S * 1000;
        let rows = st.query_map(params![cutoff], enrollment_from_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn approve_enrollment(
        &mut self,
        id: &str,
        roles: Option<Roles>,
        signer: &Signer,
        now: i64,
    ) -> AppResult<EnrollmentView> {
        let current = self.enrollment(id, now)?;
        if current.state != EnrollmentState::Pending {
            return Err(AppError::new(
                ErrorCode::Conflict,
                format!("enrollment is {}", current.state.as_str()),
            ));
        }
        let roles = roles.unwrap_or(current.max_roles);
        if roles.is_empty() || !roles.is_subset_of(&current.max_roles) {
            return Err(AppError::invalid(
                "granted roles must be a non-empty subset of the invite's roles",
            ));
        }
        let csr_pem: String = self.conn.query_row(
            "SELECT csr_pem FROM enrollments WHERE id=?1",
            params![id],
            |r| r.get(0),
        )?;
        let principal = Principal {
            id: ache_client::random_id("d"),
            kind: PrincipalKind::Device,
            name: current.device_name.clone(),
            roles,
        };
        let issued = signer
            .issue_from_csr(&csr_pem, &principal.id)
            .map_err(|e| AppError::invalid(format!("{e:#}")))?;
        let tx = self.tx()?;
        if device_name_taken(&tx, &principal.name, Some(id))? {
            return Err(AppError::new(
                ErrorCode::Conflict,
                "a device with this name already exists in the workspace",
            ));
        }
        insert_principal(&tx, &principal, now)?;
        insert_cert(&tx, &principal.id, &issued, now)?;
        let changed = tx.execute(
            "UPDATE enrollments SET state='approved', principal_id=?2, roles=?3, cert_pem=?4,
                    decided_at=?5
             WHERE id=?1 AND state='pending'",
            params![id, principal.id, roles.to_text(), issued.cert_pem, now],
        )?;
        if changed != 1 {
            return Err(AppError::new(
                ErrorCode::Conflict,
                "enrollment already decided",
            ));
        }
        if roles.has(Role::Compute) {
            tx.execute(
                "INSERT INTO nodes(principal_id) VALUES (?1)",
                params![principal.id],
            )?;
        }
        tx.commit()?;
        self.enrollment(id, now)
    }

    pub fn reject_enrollment(&mut self, id: &str, now: i64) -> AppResult<EnrollmentView> {
        let changed = self.conn.execute(
            "UPDATE enrollments SET state='rejected', decided_at=?2 WHERE id=?1 AND state='pending'",
            params![id, now],
        )?;
        if changed != 1 {
            let v = self.enrollment(id, now)?;
            return Err(AppError::new(
                ErrorCode::Conflict,
                format!("enrollment is {}", v.state.as_str()),
            ));
        }
        self.enrollment(id, now)
    }

    // ---- nodes ----------------------------------------------------------------------------------

    pub fn heartbeat(
        &mut self,
        node: &Principal,
        req: &HeartbeatRequest,
        now: i64,
    ) -> AppResult<bool> {
        node.require(Role::Compute)?;
        let tx = self.tx()?;
        let prev: Option<(Option<String>, Option<i64>)> = tx
            .query_row(
                "SELECT boot_id, seq FROM nodes WHERE principal_id=?1",
                params![node.id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((Some(boot), Some(seq))) = &prev {
            if *boot == req.boot_id && *seq >= req.seq as i64 {
                return Ok(false);
            }
        }
        let rebooted = matches!(&prev, Some((Some(boot), _)) if *boot != req.boot_id);
        let info = serde_json::to_string(&req.capabilities)?;
        tx.execute(
            "INSERT INTO nodes(principal_id, boot_id, seq, accepting, slots, active, info, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(principal_id) DO UPDATE SET boot_id=excluded.boot_id, seq=excluded.seq,
               accepting=excluded.accepting, slots=excluded.slots, active=excluded.active,
               info=excluded.info, last_seen=excluded.last_seen",
            params![
                node.id,
                req.boot_id,
                req.seq as i64,
                req.accepting,
                req.slots.min(256),
                req.active,
                info,
                now
            ],
        )?;
        if rebooted {
            // A new boot id means the previous worker process and its runners are gone.
            jobs::end_active_attempts_of_node(&tx, &node.id, "worker_restarted", now)?;
        }
        tx.commit()?;
        Ok(true)
    }

    pub fn nodes(&self, now: i64) -> AppResult<Vec<NodeView>> {
        let mut st = self.conn.prepare(
            "SELECT p.id, p.name, p.roles, p.revoked_at, n.accepting, n.slots, n.info, n.last_seen,
                    (SELECT COUNT(*) FROM attempts a WHERE a.node = p.id AND a.state='active')
             FROM principals p JOIN nodes n ON n.principal_id = p.id
             WHERE p.revoked_at IS NULL
             ORDER BY p.created_at, p.id",
        )?;
        let lost = self.cfg.node_lost_after_ms;
        let rows = st.query_map([], |r| {
            let last_seen: Option<i64> = r.get(7)?;
            let info: Option<String> = r.get(6)?;
            let online = last_seen.is_some_and(|t| now - t <= lost);
            let accepting: bool = r.get(4)?;
            let slots: u32 = r.get(5)?;
            let active: u32 = r.get(8)?;
            let mut not_ready = Vec::new();
            if last_seen.is_none() {
                not_ready.push("never_connected".to_string());
            } else if !online {
                not_ready.push("offline".to_string());
            }
            if online && !accepting {
                not_ready.push("paused".to_string());
            }
            if online && accepting && slots == 0 {
                not_ready.push("no_slots".to_string());
            }
            if online && accepting && slots > 0 && active >= slots {
                not_ready.push("busy".to_string());
            }
            Ok(NodeView {
                id: r.get(0)?,
                name: r.get(1)?,
                roles: Roles::parse_text(&r.get::<_, String>(2)?).unwrap_or_default(),
                online,
                accepting,
                slots,
                active_leases: active,
                last_seen: last_seen.map(rfc3339),
                capabilities: info.and_then(|s| serde_json::from_str(&s).ok()),
                not_ready,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    // ---- blobs ----------------------------------------------------------------------------------

    pub fn used_bytes(&self) -> AppResult<u64> {
        let n: i64 = self
            .conn
            .query_row("SELECT COALESCE(SUM(size), 0) FROM blobs", [], |r| r.get(0))?;
        Ok(n as u64)
    }

    pub fn blob_size(&self, digest: &str) -> AppResult<Option<u64>> {
        Ok(self
            .conn
            .query_row(
                "SELECT size FROM blobs WHERE digest=?1",
                params![digest],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .map(|s| s as u64))
    }

    /// Registers stored bytes and gives `owner` an upload reference (read + submit right).
    pub fn register_upload(
        &mut self,
        owner: &str,
        digest: &str,
        size: u64,
        now: i64,
    ) -> AppResult<bool> {
        let tx = self.tx()?;
        let created = tx.execute(
            "INSERT OR IGNORE INTO blobs(digest, size, created_at) VALUES (?1, ?2, ?3)",
            params![digest, size as i64, now],
        )? == 1;
        add_ref(&tx, digest, owner, "upload", None, None, now)?;
        tx.commit()?;
        Ok(created)
    }

    /// A principal may read a blob it uploaded, or a result of a job it can view.
    pub fn can_read_blob(&self, p: &Principal, digest: &str) -> AppResult<bool> {
        let own: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM blob_refs WHERE digest=?1 AND owner=?2 AND purpose IN ('upload','result'))",
            params![digest, p.id],
            |r| r.get(0),
        )?;
        if own {
            return Ok(true);
        }
        if p.sees_all() {
            let any_result: bool = self.conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM blob_refs WHERE digest=?1 AND purpose IN ('result','input'))",
                params![digest],
                |r| r.get(0),
            )?;
            return Ok(any_result);
        }
        Ok(false)
    }
}

pub(crate) fn add_ref(
    tx: &rusqlite::Transaction<'_>,
    digest: &str,
    owner: &str,
    purpose: &str,
    job_id: Option<&str>,
    attempt_id: Option<&str>,
    now: i64,
) -> AppResult<()> {
    tx.execute(
        "INSERT OR IGNORE INTO blob_refs(digest, owner, purpose, job_id, attempt_id, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![digest, owner, purpose, job_id, attempt_id, now],
    )?;
    Ok(())
}

fn insert_principal(tx: &rusqlite::Transaction<'_>, p: &Principal, now: i64) -> AppResult<()> {
    tx.execute(
        "INSERT INTO principals(id, kind, name, roles, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![p.id, p.kind.as_str(), p.name, p.roles.to_text(), now],
    )?;
    Ok(())
}

fn insert_cert(
    tx: &rusqlite::Transaction<'_>,
    principal_id: &str,
    issued: &super::pki::Issued,
    now: i64,
) -> AppResult<()> {
    tx.execute(
        "INSERT INTO certificates(fingerprint, principal_id, serial, not_after, issued_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            issued.fingerprint,
            principal_id,
            issued.serial_hex,
            issued.not_after_ms,
            now
        ],
    )?;
    Ok(())
}

/// A name is taken by an active principal or by another pending enrollment.
fn device_name_taken(
    tx: &rusqlite::Transaction<'_>,
    name: &str,
    except_enrollment: Option<&str>,
) -> AppResult<bool> {
    Ok(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM principals WHERE name=?1 AND revoked_at IS NULL)
             OR EXISTS(SELECT 1 FROM enrollments WHERE device_name=?1 AND state='pending'
                       AND id <> COALESCE(?2, ''))",
        params![name, except_enrollment],
        |r| r.get(0),
    )?)
}

fn enrollment_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<EnrollmentView> {
    Ok(EnrollmentView {
        enrollment_id: r.get(0)?,
        state: EnrollmentState::parse(&r.get::<_, String>(1)?).unwrap_or(EnrollmentState::Expired),
        device_name: r.get(2)?,
        key_fingerprint: r.get(3)?,
        max_roles: Roles::parse_text(&r.get::<_, String>(4)?).unwrap_or_default(),
        created_at: rfc3339(r.get(5)?),
        principal_id: r.get(6)?,
        roles: r
            .get::<_, Option<String>>(7)?
            .and_then(|s| Roles::parse_text(&s)),
        cert_pem: r.get(8)?,
        ca_pem: None,
        workspace_name: None,
    })
}

#[cfg(test)]
mod tests;
