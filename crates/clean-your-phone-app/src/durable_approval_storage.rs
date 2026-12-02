//! Durable SQLite storage primitives for session context, approval records, and one-time challenges.
//!
//! This module is deliberately storage-only. It does not authenticate operators, verify trusted
//! evidence, or issue an approval grant. Persisted approval payloads are always returned as
//! untrusted serialized data; a future Gate C integrity layer must authenticate them before use.
//! The existing process-local approval services are not wired to this store in this phase.

use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use clean_your_phone_core::{LocalOperator, LocalOperatorId, LocalOperatorSession, SessionId};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::approval::{ApprovalStatus, PlanApprovalRecord};

const SCHEMA_VERSION: i64 = 1;
const DEFAULT_MAX_SESSIONS: usize = 1_024;
const DEFAULT_MAX_APPROVALS: usize = 1_024;
const MAX_SESSION_JSON_BYTES: usize = 8 * 1024;
const MAX_APPROVAL_JSON_BYTES: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum DurableApprovalStoreError {
    #[error("SQLite storage error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("record serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("storage mutex is unavailable")]
    Unavailable,
    #[error("database schema is newer than this application supports")]
    UnsupportedSchema,
    #[error("storage limits must be greater than zero")]
    InvalidCapacity,
    #[error("serialized record exceeds its configured size bound")]
    RecordTooLarge,
    #[error("session is invalid, expired, revoked, or does not match its operator")]
    InvalidSession,
    #[error("session identifier already exists")]
    DuplicateSession,
    #[error("session store reached its configured capacity")]
    SessionStoreFull,
    #[error("session was not found or belongs to another operator")]
    SessionNotFoundOrMismatch,
    #[error("approval record is invalid or does not match a persisted active session")]
    InvalidApproval,
    #[error("approval identifier already exists")]
    DuplicateApproval,
    #[error("approval store reached its configured capacity")]
    ApprovalStoreFull,
    #[error("approval was not found, is invalidated, or is expired")]
    ApprovalUnavailable,
    #[error("challenge identifier has already been consumed")]
    ChallengeAlreadyConsumed,
    #[error("challenge identifier is invalid")]
    InvalidChallengeId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredSessionSnapshot {
    pub session_id: String,
    pub operator_id: String,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub revoked_at_unix_ms: Option<u64>,
    /// Opaque serialized context; it does not contain authentication credentials.
    pub operator_json: String,
    pub session_json: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoredApprovalState {
    Unverified,
    Invalidated,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredApprovalSnapshot {
    pub approval_id: String,
    pub session_id: String,
    pub operator_id: String,
    pub plan_digest_sha256: String,
    pub approved_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub state: StoredApprovalState,
    /// JSON is intentionally opaque and must not be deserialized as trusted approval evidence.
    pub record_json: String,
}

#[derive(Clone)]
pub struct SqliteDurableApprovalStore {
    connection: Arc<Mutex<Connection>>,
    max_sessions: usize,
    max_approvals: usize,
}

impl SqliteDurableApprovalStore {
    /// Opens or creates a database at an explicit path. Path permissions and OS-key protection
    /// are outside this storage-only phase and must be supplied by the later Gate C layer.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, DurableApprovalStoreError> {
        Self::open_with_limits(path, DEFAULT_MAX_SESSIONS, DEFAULT_MAX_APPROVALS)
    }

    /// Opens a database with explicit positive row limits. Limits reject new records without eviction.
    pub fn open_with_limits(
        path: impl AsRef<Path>,
        max_sessions: usize,
        max_approvals: usize,
    ) -> Result<Self, DurableApprovalStoreError> {
        if max_sessions == 0 || max_approvals == 0 {
            return Err(DurableApprovalStoreError::InvalidCapacity);
        }
        Self::from_connection(Connection::open(path)?, max_sessions, max_approvals)
    }

    /// In-memory SQLite is useful for deterministic host-only tests.
    pub fn open_in_memory() -> Result<Self, DurableApprovalStoreError> {
        Self::from_connection(
            Connection::open_in_memory()?,
            DEFAULT_MAX_SESSIONS,
            DEFAULT_MAX_APPROVALS,
        )
    }

    fn from_connection(
        connection: Connection,
        max_sessions: usize,
        max_approvals: usize,
    ) -> Result<Self, DurableApprovalStoreError> {
        connection.busy_timeout(std::time::Duration::from_secs(5))?;
        connection.pragma_update(None, "foreign_keys", "ON")?;
        initialize_schema(&connection)?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
            max_sessions,
            max_approvals,
        })
    }

    /// Stores a validated session context. This is attribution/context only, not authentication.
    /// Existing IDs are never overwritten.
    pub fn store_session(
        &self,
        operator: &LocalOperator,
        session: &LocalOperatorSession,
        now_unix_ms: u64,
    ) -> Result<(), DurableApprovalStoreError> {
        session
            .validate_for(operator, now_unix_ms)
            .map_err(|_| DurableApprovalStoreError::InvalidSession)?;
        let operator_json = serde_json::to_string(operator)?;
        let session_json = serde_json::to_string(session)?;
        if operator_json.len() > MAX_SESSION_JSON_BYTES
            || session_json.len() > MAX_SESSION_JSON_BYTES
        {
            return Err(DurableApprovalStoreError::RecordTooLarge);
        }
        let connection = self
            .connection
            .lock()
            .map_err(|_| DurableApprovalStoreError::Unavailable)?;
        let tx = connection.unchecked_transaction()?;
        let count: i64 = tx.query_row("SELECT COUNT(*) FROM sessions", [], |row| row.get(0))?;
        if usize::try_from(count).unwrap_or(usize::MAX) >= self.max_sessions {
            return Err(DurableApprovalStoreError::SessionStoreFull);
        }
        let result = tx.execute(
            "INSERT INTO sessions (session_id, operator_id, issued_at_ms, expires_at_ms, revoked_at_ms, operator_json, session_json)
             VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6)",
            params![
                session.id().as_str(),
                operator.id().as_str(),
                to_i64(session.issued_at_unix_ms())?,
                to_i64(session.expires_at_unix_ms())?,
                operator_json,
                session_json
            ],
        );
        match result {
            Ok(_) => {
                tx.commit()?;
                Ok(())
            }
            Err(rusqlite::Error::SqliteFailure(error, _))
                if error.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(DurableApprovalStoreError::DuplicateSession)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Reads persisted session context without treating it as authenticated identity.
    pub fn load_session_snapshot(
        &self,
        session_id: &SessionId,
    ) -> Result<StoredSessionSnapshot, DurableApprovalStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| DurableApprovalStoreError::Unavailable)?;
        connection.query_row(
            "SELECT session_id, operator_id, issued_at_ms, expires_at_ms, revoked_at_ms, operator_json, session_json
             FROM sessions WHERE session_id = ?1",
            [session_id.as_str()],
            |row| {
                Ok(StoredSessionSnapshot {
                    session_id: row.get(0)?,
                    operator_id: row.get(1)?,
                    issued_at_unix_ms: from_i64(row.get(2)?),
                    expires_at_unix_ms: from_i64(row.get(3)?),
                    revoked_at_unix_ms: row.get::<_, Option<i64>>(4)?.map(from_i64),
                    operator_json: row.get(5)?,
                    session_json: row.get(6)?,
                })
            },
        ).map_err(Into::into)
    }

    /// Revokes a stored session transactionally. Revoked rows are retained permanently in this
    /// schema; no cleanup/retention job silently deletes lifecycle evidence.
    pub fn revoke_session(
        &self,
        session_id: &SessionId,
        operator_id: &LocalOperatorId,
        revoked_at_unix_ms: u64,
    ) -> Result<(), DurableApprovalStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| DurableApprovalStoreError::Unavailable)?;
        let tx = connection.unchecked_transaction()?;
        let changed = tx.execute(
            "UPDATE sessions SET revoked_at_ms = ?1
             WHERE session_id = ?2 AND operator_id = ?3 AND revoked_at_ms IS NULL
               AND ?1 >= issued_at_ms",
            params![
                to_i64(revoked_at_unix_ms)?,
                session_id.as_str(),
                operator_id.as_str()
            ],
        )?;
        if changed == 1 {
            tx.execute(
                "UPDATE approvals SET state = 'invalidated', invalidated_at_ms = ?1
                 WHERE session_id = ?2 AND state = 'unverified'",
                params![to_i64(revoked_at_unix_ms)?, session_id.as_str()],
            )?;
            tx.commit()?;
            Ok(())
        } else {
            Err(DurableApprovalStoreError::SessionNotFoundOrMismatch)
        }
    }

    /// Persists an approval record only when its session exists and matches the stored operator
    /// and time window. The record is marked UNVERIFIED and cannot be used as a grant.
    pub fn store_approval_record(
        &self,
        record: &PlanApprovalRecord,
    ) -> Result<(), DurableApprovalStoreError> {
        if record.status != ApprovalStatus::Approved
            || !valid_identifier(&record.approval_id)
            || record.plan_digest_sha256.len() != 64
            || !record
                .plan_digest_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || record.approved_item_count == 0
            || record
                .confirmation_challenge_id
                .as_deref()
                .is_none_or(|id| !valid_identifier(id))
            || record.expires_at_unix_ms <= record.approved_at_unix_ms
        {
            return Err(DurableApprovalStoreError::InvalidApproval);
        }
        let record_json = serde_json::to_string(record)?;
        if record_json.len() > MAX_APPROVAL_JSON_BYTES {
            return Err(DurableApprovalStoreError::RecordTooLarge);
        }
        let connection = self
            .connection
            .lock()
            .map_err(|_| DurableApprovalStoreError::Unavailable)?;
        let tx = connection.unchecked_transaction()?;
        let count: i64 = tx.query_row("SELECT COUNT(*) FROM approvals", [], |row| row.get(0))?;
        if usize::try_from(count).unwrap_or(usize::MAX) >= self.max_approvals {
            return Err(DurableApprovalStoreError::ApprovalStoreFull);
        }
        let session = tx
            .query_row(
                "SELECT issued_at_ms, expires_at_ms, revoked_at_ms
             FROM sessions WHERE session_id = ?1 AND operator_id = ?2",
                params![record.session_id.as_str(), record.operator_id.as_str()],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((issued, expires, revoked)) = session else {
            return Err(DurableApprovalStoreError::InvalidApproval);
        };
        if revoked.is_some()
            || to_i64(record.session_issued_at_unix_ms)? != issued
            || to_i64(record.session_expires_at_unix_ms)? != expires
            || to_i64(record.approved_at_unix_ms)? < issued
            || to_i64(record.approved_at_unix_ms)? >= expires
            || to_i64(record.expires_at_unix_ms)? > expires
        {
            return Err(DurableApprovalStoreError::InvalidApproval);
        }
        let result = tx.execute(
            "INSERT INTO approvals
             (approval_id, session_id, operator_id, plan_digest, approved_at_ms, expires_at_ms, state, confirmation_challenge_id, record_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'unverified', ?7, ?8)",
            params![
                record.approval_id,
                record.session_id.as_str(),
                record.operator_id.as_str(),
                record.plan_digest_sha256,
                to_i64(record.approved_at_unix_ms)?,
                to_i64(record.expires_at_unix_ms)?,
                record.confirmation_challenge_id,
                record_json
            ],
        );
        match result {
            Ok(_) => {
                tx.commit()?;
                Ok(())
            }
            Err(rusqlite::Error::SqliteFailure(error, _))
                if error.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(DurableApprovalStoreError::DuplicateApproval)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Atomically consumes a confirmation challenge ID exactly once, linked to an existing,
    /// non-invalidated approval. This does not prove that a trusted UI issued the challenge.
    pub fn consume_confirmation_challenge(
        &self,
        challenge_id: &str,
        approval_id: &str,
        consumed_at_unix_ms: u64,
    ) -> Result<(), DurableApprovalStoreError> {
        if challenge_id.is_empty()
            || challenge_id.len() > 128
            || !challenge_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(DurableApprovalStoreError::InvalidChallengeId);
        }
        let connection = self
            .connection
            .lock()
            .map_err(|_| DurableApprovalStoreError::Unavailable)?;
        let tx = connection.unchecked_transaction()?;
        let approval = tx.query_row(
            "SELECT expires_at_ms, state, session_id, confirmation_challenge_id FROM approvals WHERE approval_id = ?1",
            [approval_id],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?, row.get::<_, Option<String>>(3)?)),
        ).optional()?;
        let Some((expires, state, session_id, expected_challenge_id)) = approval else {
            return Err(DurableApprovalStoreError::ApprovalUnavailable);
        };
        let session_active = tx.query_row(
            "SELECT revoked_at_ms IS NULL AND issued_at_ms <= ?1 AND expires_at_ms > ?1 FROM sessions WHERE session_id = ?2",
            params![to_i64(consumed_at_unix_ms)?, session_id],
            |row| row.get::<_, bool>(0),
        ).optional()?.unwrap_or(false);
        if state != "unverified"
            || expected_challenge_id.as_deref() != Some(challenge_id)
            || to_i64(consumed_at_unix_ms)? >= expires
            || !session_active
        {
            return Err(DurableApprovalStoreError::ApprovalUnavailable);
        }
        match tx.execute(
            "INSERT INTO consumed_challenges (challenge_id, approval_id, consumed_at_ms)
             VALUES (?1, ?2, ?3)",
            params![challenge_id, approval_id, to_i64(consumed_at_unix_ms)?],
        ) {
            Ok(_) => {
                tx.commit()?;
                Ok(())
            }
            Err(rusqlite::Error::SqliteFailure(error, _))
                if error.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(DurableApprovalStoreError::ChallengeAlreadyConsumed)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Invalidates an approval without deleting its payload or associated challenge history.
    pub fn invalidate_approval(
        &self,
        approval_id: &str,
        invalidated_at_unix_ms: u64,
    ) -> Result<(), DurableApprovalStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| DurableApprovalStoreError::Unavailable)?;
        let changed = connection.execute(
            "UPDATE approvals SET state = 'invalidated', invalidated_at_ms = ?1
             WHERE approval_id = ?2 AND state = 'unverified' AND ?1 >= approved_at_ms",
            params![to_i64(invalidated_at_unix_ms)?, approval_id],
        )?;
        if changed == 1 {
            Ok(())
        } else {
            Err(DurableApprovalStoreError::ApprovalUnavailable)
        }
    }

    /// Reads an opaque snapshot. Consumers must not treat the serialized payload as trusted.
    pub fn load_approval_snapshot(
        &self,
        approval_id: &str,
    ) -> Result<StoredApprovalSnapshot, DurableApprovalStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| DurableApprovalStoreError::Unavailable)?;
        connection.query_row(
            "SELECT approval_id, session_id, operator_id, plan_digest, approved_at_ms, expires_at_ms, state, record_json
             FROM approvals WHERE approval_id = ?1",
            [approval_id],
            |row| {
                let state: String = row.get(6)?;
                Ok(StoredApprovalSnapshot {
                    approval_id: row.get(0)?,
                    session_id: row.get(1)?,
                    operator_id: row.get(2)?,
                    plan_digest_sha256: row.get(3)?,
                    approved_at_unix_ms: from_i64(row.get(4)?),
                    expires_at_unix_ms: from_i64(row.get(5)?),
                    state: if state == "invalidated" { StoredApprovalState::Invalidated } else { StoredApprovalState::Unverified },
                    record_json: row.get(7)?,
                })
            },
        ).map_err(Into::into)
    }

    pub fn consumed_challenge_count(&self) -> Result<usize, DurableApprovalStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| DurableApprovalStoreError::Unavailable)?;
        let count: i64 =
            connection.query_row("SELECT COUNT(*) FROM consumed_challenges", [], |row| {
                row.get(0)
            })?;
        usize::try_from(count).map_err(|_| DurableApprovalStoreError::UnsupportedSchema)
    }
}

fn initialize_schema(connection: &Connection) -> Result<(), DurableApprovalStoreError> {
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version > SCHEMA_VERSION {
        return Err(DurableApprovalStoreError::UnsupportedSchema);
    }
    if version == 0 {
        let tx = connection.unchecked_transaction()?;
        tx.execute_batch(
            "CREATE TABLE sessions (
                session_id TEXT PRIMARY KEY NOT NULL,
                operator_id TEXT NOT NULL,
                issued_at_ms INTEGER NOT NULL CHECK (issued_at_ms >= 0),
                expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > issued_at_ms),
                revoked_at_ms INTEGER CHECK (revoked_at_ms IS NULL OR revoked_at_ms >= issued_at_ms),
                operator_json TEXT NOT NULL,
                session_json TEXT NOT NULL
             );
             CREATE TABLE approvals (
                approval_id TEXT PRIMARY KEY NOT NULL,
                session_id TEXT NOT NULL REFERENCES sessions(session_id),
                operator_id TEXT NOT NULL,
                plan_digest TEXT NOT NULL CHECK (length(plan_digest) = 64),
                approved_at_ms INTEGER NOT NULL CHECK (approved_at_ms >= 0),
                expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > approved_at_ms),
                state TEXT NOT NULL CHECK (state IN ('unverified', 'invalidated')),
                confirmation_challenge_id TEXT,
                invalidated_at_ms INTEGER,
                record_json TEXT NOT NULL
             );
             CREATE TABLE consumed_challenges (
                challenge_id TEXT PRIMARY KEY NOT NULL,
                approval_id TEXT NOT NULL REFERENCES approvals(approval_id),
                consumed_at_ms INTEGER NOT NULL CHECK (consumed_at_ms >= 0)
             );
             CREATE INDEX approvals_session_idx ON approvals(session_id);
             PRAGMA user_version = 1;",
        )?;
        tx.commit()?;
    }
    Ok(())
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn to_i64(value: u64) -> Result<i64, DurableApprovalStoreError> {
    i64::try_from(value).map_err(|_| DurableApprovalStoreError::UnsupportedSchema)
}

fn from_i64(value: i64) -> u64 {
    u64::try_from(value).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval::PlanApprovalRecord;
    use clean_your_phone_core::{DeviceId, LocalOperatorId};

    fn fixture() -> (
        SqliteDurableApprovalStore,
        LocalOperator,
        LocalOperatorSession,
    ) {
        let store = SqliteDurableApprovalStore::open_in_memory().unwrap();
        let operator = LocalOperator::new(
            LocalOperatorId::new("operator-1").unwrap(),
            "Local operator",
        )
        .unwrap();
        let session = LocalOperatorSession::new(
            SessionId::new("session-1").unwrap(),
            operator.id().clone(),
            100,
            1_000,
        )
        .unwrap();
        store.store_session(&operator, &session, 200).unwrap();
        (store, operator, session)
    }

    fn approval(session: &LocalOperatorSession, operator: &LocalOperator) -> PlanApprovalRecord {
        PlanApprovalRecord {
            approval_id: "approval-1".into(),
            plan_id: "plan-1".into(),
            plan_digest_sha256: "a".repeat(64),
            device_id: DeviceId::new("test-device").unwrap(),
            operator_id: operator.id().clone(),
            session_id: session.id().clone(),
            session_issued_at_unix_ms: session.issued_at_unix_ms(),
            session_expires_at_unix_ms: session.expires_at_unix_ms(),
            approved_at_unix_ms: 200,
            expires_at_unix_ms: 900,
            approved_item_count: 1,
            authenticated_principal_id: Some("not-verified-here".into()),
            confirmation_challenge_id: Some("challenge-1".into()),
            confirmed_at_unix_ms: Some(200),
            status: ApprovalStatus::Approved,
        }
    }

    #[test]
    fn session_context_can_be_loaded_after_reopening_the_database() {
        let path = std::env::temp_dir().join(format!(
            "clean-your-phone-approval-store-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        {
            let store = SqliteDurableApprovalStore::open(&path).unwrap();
            let operator = LocalOperator::new(
                LocalOperatorId::new("operator-1").unwrap(),
                "Local operator",
            )
            .unwrap();
            let session = LocalOperatorSession::new(
                SessionId::new("session-persist").unwrap(),
                operator.id().clone(),
                100,
                1_000,
            )
            .unwrap();
            store.store_session(&operator, &session, 200).unwrap();
        }
        {
            let store = SqliteDurableApprovalStore::open(&path).unwrap();
            let snapshot = store
                .load_session_snapshot(&SessionId::new("session-persist").unwrap())
                .unwrap();
            assert_eq!(snapshot.operator_id, "operator-1");
            assert_eq!(snapshot.issued_at_unix_ms, 100);
            assert!(snapshot.session_json.contains("session-persist"));
        }
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn approval_snapshot_is_always_marked_unverified() {
        let (store, operator, session) = fixture();
        store
            .store_approval_record(&approval(&session, &operator))
            .unwrap();
        let snapshot = store.load_approval_snapshot("approval-1").unwrap();
        assert_eq!(snapshot.state, StoredApprovalState::Unverified);
        assert!(snapshot.record_json.contains("not-verified-here"));
    }

    #[test]
    fn challenge_consumption_is_atomic_and_replay_is_rejected() {
        let (store, operator, session) = fixture();
        store
            .store_approval_record(&approval(&session, &operator))
            .unwrap();
        assert!(matches!(
            store.consume_confirmation_challenge("wrong-challenge", "approval-1", 299),
            Err(DurableApprovalStoreError::ApprovalUnavailable)
        ));
        store
            .consume_confirmation_challenge("challenge-1", "approval-1", 300)
            .unwrap();
        assert_eq!(store.consumed_challenge_count().unwrap(), 1);
        assert!(matches!(
            store.consume_confirmation_challenge("challenge-1", "approval-1", 301),
            Err(DurableApprovalStoreError::ChallengeAlreadyConsumed)
        ));
        assert_eq!(store.consumed_challenge_count().unwrap(), 1);
    }

    #[test]
    fn consumed_challenge_survives_database_reopen() {
        let path = std::env::temp_dir().join(format!(
            "clean-your-phone-challenge-store-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        {
            let store = SqliteDurableApprovalStore::open(&path).unwrap();
            let operator = LocalOperator::new(
                LocalOperatorId::new("operator-1").unwrap(),
                "Local operator",
            )
            .unwrap();
            let session = LocalOperatorSession::new(
                SessionId::new("session-durable").unwrap(),
                operator.id().clone(),
                100,
                1_000,
            )
            .unwrap();
            store.store_session(&operator, &session, 200).unwrap();
            store
                .store_approval_record(&approval(&session, &operator))
                .unwrap();
            store
                .consume_confirmation_challenge("challenge-1", "approval-1", 300)
                .unwrap();
        }
        {
            let store = SqliteDurableApprovalStore::open(&path).unwrap();
            assert_eq!(store.consumed_challenge_count().unwrap(), 1);
            assert!(matches!(
                store.consume_confirmation_challenge("challenge-1", "approval-1", 301),
                Err(DurableApprovalStoreError::ChallengeAlreadyConsumed)
            ));
        }
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn revoking_session_blocks_future_challenge_consumption() {
        let (store, operator, session) = fixture();
        store
            .store_approval_record(&approval(&session, &operator))
            .unwrap();
        store
            .revoke_session(session.id(), operator.id(), 250)
            .unwrap();
        assert_eq!(
            store.load_approval_snapshot("approval-1").unwrap().state,
            StoredApprovalState::Invalidated
        );
        assert!(matches!(
            store.consume_confirmation_challenge("challenge-2", "approval-1", 300),
            Err(DurableApprovalStoreError::ApprovalUnavailable)
        ));
    }

    #[test]
    fn invalidation_retains_payload_and_marks_snapshot() {
        let (store, operator, session) = fixture();
        store
            .store_approval_record(&approval(&session, &operator))
            .unwrap();
        store.invalidate_approval("approval-1", 250).unwrap();
        assert_eq!(
            store.load_approval_snapshot("approval-1").unwrap().state,
            StoredApprovalState::Invalidated
        );
    }

    #[test]
    fn duplicate_session_and_approval_ids_are_not_overwritten() {
        let (store, operator, session) = fixture();
        assert!(matches!(
            store.store_session(&operator, &session, 200),
            Err(DurableApprovalStoreError::DuplicateSession)
        ));
        store
            .store_approval_record(&approval(&session, &operator))
            .unwrap();
        assert!(matches!(
            store.store_approval_record(&approval(&session, &operator)),
            Err(DurableApprovalStoreError::DuplicateApproval)
        ));
    }

    #[test]
    fn configured_capacity_rejects_new_rows_without_eviction() {
        let store = SqliteDurableApprovalStore::open_with_limits(":memory:", 1, 1).unwrap();
        let operator = LocalOperator::new(
            LocalOperatorId::new("operator-1").unwrap(),
            "Local operator",
        )
        .unwrap();
        let session = LocalOperatorSession::new(
            SessionId::new("session-1").unwrap(),
            operator.id().clone(),
            100,
            1_000,
        )
        .unwrap();
        store.store_session(&operator, &session, 200).unwrap();
        let second_session = LocalOperatorSession::new(
            SessionId::new("session-2").unwrap(),
            operator.id().clone(),
            100,
            1_000,
        )
        .unwrap();
        assert!(matches!(
            store.store_session(&operator, &second_session, 200),
            Err(DurableApprovalStoreError::SessionStoreFull)
        ));
        store
            .store_approval_record(&approval(&session, &operator))
            .unwrap();
        let mut second_approval = approval(&session, &operator);
        second_approval.approval_id = "approval-2".into();
        second_approval.confirmation_challenge_id = Some("challenge-2".into());
        assert!(matches!(
            store.store_approval_record(&second_approval),
            Err(DurableApprovalStoreError::ApprovalStoreFull)
        ));
        assert_eq!(
            store.load_approval_snapshot("approval-1").unwrap().state,
            StoredApprovalState::Unverified
        );
    }

    #[test]
    fn invalid_approval_binding_is_rejected() {
        let (store, operator, session) = fixture();
        let mut record = approval(&session, &operator);
        record.session_id = SessionId::new("missing-session").unwrap();
        assert!(matches!(
            store.store_approval_record(&record),
            Err(DurableApprovalStoreError::InvalidApproval)
        ));
    }
}
