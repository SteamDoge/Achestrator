//! Numbered migrations tracked in `PRAGMA user_version`. Never edit a released migration;
//! append a new one.

use rusqlite::Connection;

use crate::coordinator::error::{AppError, AppResult};

const MIGRATIONS: &[&str] = &[
    // 1: initial schema (T01–T03).
    r#"
CREATE TABLE meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE principals (
  id         TEXT PRIMARY KEY,
  kind       TEXT NOT NULL CHECK (kind IN ('device', 'app')),
  name       TEXT NOT NULL,
  roles      TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER
);

CREATE TABLE certificates (
  fingerprint  TEXT PRIMARY KEY,
  principal_id TEXT NOT NULL REFERENCES principals(id),
  serial       TEXT NOT NULL,
  not_after    INTEGER NOT NULL,
  issued_at    INTEGER NOT NULL
);
CREATE INDEX certificates_principal ON certificates(principal_id);

CREATE TABLE invites (
  secret_hash TEXT PRIMARY KEY,
  roles       TEXT NOT NULL,
  created_by  TEXT NOT NULL REFERENCES principals(id),
  created_at  INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL,
  consumed_at INTEGER
);

CREATE TABLE enrollments (
  id              TEXT PRIMARY KEY,
  invite_hash     TEXT NOT NULL UNIQUE REFERENCES invites(secret_hash),
  device_name     TEXT NOT NULL,
  csr_pem         TEXT NOT NULL,
  key_fingerprint TEXT NOT NULL,
  max_roles       TEXT NOT NULL,
  state           TEXT NOT NULL CHECK (state IN ('pending', 'approved', 'rejected', 'expired')),
  principal_id    TEXT REFERENCES principals(id),
  roles           TEXT,
  cert_pem        TEXT,
  created_at      INTEGER NOT NULL,
  decided_at      INTEGER
);

CREATE TABLE nodes (
  principal_id TEXT PRIMARY KEY REFERENCES principals(id),
  boot_id      TEXT,
  seq          INTEGER,
  accepting    INTEGER NOT NULL DEFAULT 0,
  slots        INTEGER NOT NULL DEFAULT 0,
  active       INTEGER NOT NULL DEFAULT 0,
  info         TEXT,
  last_seen    INTEGER
);

CREATE TABLE blobs (
  digest     TEXT PRIMARY KEY,
  size       INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE blob_refs (
  id         INTEGER PRIMARY KEY,
  digest     TEXT NOT NULL REFERENCES blobs(digest),
  owner      TEXT NOT NULL,
  purpose    TEXT NOT NULL CHECK (purpose IN ('upload', 'input', 'output', 'result')),
  job_id     TEXT,
  attempt_id TEXT,
  created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX blob_refs_unique
  ON blob_refs(digest, owner, purpose, COALESCE(job_id, ''), COALESCE(attempt_id, ''));
CREATE INDEX blob_refs_owner ON blob_refs(owner, digest);

CREATE TABLE jobs (
  id               TEXT PRIMARY KEY,
  owner            TEXT NOT NULL REFERENCES principals(id),
  template         TEXT NOT NULL,
  placement        TEXT NOT NULL,
  placement_mode   TEXT NOT NULL CHECK (placement_mode IN ('auto', 'pinned', 'pool')),
  state            TEXT NOT NULL,
  cancel_requested INTEGER NOT NULL DEFAULT 0,
  queue_deadline   INTEGER NOT NULL,
  run_timeout_s    INTEGER NOT NULL,
  created_at       INTEGER NOT NULL,
  finished_at      INTEGER,
  revision         INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX jobs_owner ON jobs(owner);

CREATE TABLE job_targets (
  job_id TEXT NOT NULL REFERENCES jobs(id),
  node   TEXT NOT NULL,
  PRIMARY KEY (job_id, node)
);

CREATE TABLE shards (
  id            TEXT PRIMARY KEY,
  job_id        TEXT NOT NULL REFERENCES jobs(id),
  ordinal       INTEGER NOT NULL,
  input_digest  TEXT NOT NULL REFERENCES blobs(digest),
  input_name    TEXT,
  state         TEXT NOT NULL,
  generation    INTEGER NOT NULL DEFAULT 0,
  attempts      INTEGER NOT NULL DEFAULT 0,
  not_before    INTEGER NOT NULL DEFAULT 0,
  node          TEXT,
  result_digest TEXT,
  result_bytes  INTEGER,
  error_code    TEXT,
  error_message TEXT,
  UNIQUE (job_id, ordinal)
);
CREATE INDEX shards_queue ON shards(state, not_before);

CREATE TABLE attempts (
  id            TEXT PRIMARY KEY,
  shard_id      TEXT NOT NULL REFERENCES shards(id),
  generation    INTEGER NOT NULL,
  node          TEXT NOT NULL REFERENCES principals(id),
  lease_id      TEXT NOT NULL,
  request_id    TEXT NOT NULL,
  state         TEXT NOT NULL CHECK (state IN ('active', 'succeeded', 'failed', 'lost', 'cancelled')),
  started_at    INTEGER NOT NULL,
  expires_at    INTEGER NOT NULL,
  hard_deadline INTEGER NOT NULL,
  ended_at      INTEGER,
  exit_code     TEXT,
  exit_message  TEXT,
  output_digest TEXT,
  output_bytes  INTEGER,
  UNIQUE (shard_id, generation),
  UNIQUE (node, request_id)
);
CREATE INDEX attempts_active ON attempts(state, expires_at);

CREATE TABLE events (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  kind       TEXT NOT NULL,
  job_id     TEXT,
  owner      TEXT,
  revision   INTEGER,
  state      TEXT,
  created_at INTEGER NOT NULL
);

CREATE TABLE idempotency (
  principal  TEXT NOT NULL,
  operation  TEXT NOT NULL,
  key        TEXT NOT NULL,
  body_hash  TEXT NOT NULL,
  result     TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (principal, operation, key)
);
"#,
];

pub fn migrate(conn: &mut Connection) -> AppResult<()> {
    let current: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let target = MIGRATIONS.len() as i64;
    if current > target {
        return Err(AppError::internal(format!(
            "database schema v{current} is newer than this build (v{target}); upgrade ache-d"
        )));
    }
    for (i, sql) in MIGRATIONS.iter().enumerate().skip(current as usize) {
        let tx = conn.transaction()?;
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "user_version", (i + 1) as i64)?;
        tx.commit()?;
    }
    Ok(())
}
