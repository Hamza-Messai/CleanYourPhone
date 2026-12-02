//! SQLite-backed persistence for signed-knowledge trust and reviewed community-pack lifecycle.
//! Stores public keys, revocation state, exact verified data-only payloads, review decisions,
//! and activation history. It never stores private keys or performs network/device I/O.

use clean_your_phone_knowledge::{
    KeyRevocationStatement, KeyRole, KeyRotationStatement, Keyring, KnowledgePack, KnowledgeSource,
    PinnedKey, RootRotationStatement, SignatureError, SignedKnowledgePack,
    SignedKnowledgeRepositoryIndex, SignedSourceRevocationSnapshot, SourceKind,
    SourceRevocationStatement, TrustLevel, ValidationStatus, VerifiedKnowledgePack,
    verify_signed_pack,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::Serialize;
use std::{path::Path, sync::Mutex};
use thiserror::Error;

const SCHEMA: i64 = 9;
const MAX_CACHED_REPOSITORY_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_CACHED_ETAG_BYTES: usize = 1024;
const MAX_COMMUNITY_SOURCES: i64 = 256;
const MAX_STORED_COMMUNITY_PACKS: i64 = 128;
const MAX_STORED_COMMUNITY_PACK_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum TrustStoreError {
    #[error("SQLite error: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("trust store lock is poisoned")]
    LockPoisoned,
    #[error("invalid initial root key set: {0}")]
    InvalidRoots(String),
    #[error(
        "production trust database does not match the compiled root and signed rotation lineage"
    )]
    ProductionRootMismatch,
    #[error("signature verification error: {0}")]
    Verification(#[from] SignatureError),
    #[error("unsupported trust store schema: {0}")]
    UnsupportedSchema(i64),
    #[error("persisted trust state is invalid")]
    InvalidState,
    #[error("knowledge source is revoked at or before this sequence")]
    SourceRevoked,
    #[error("revocation snapshot sequence did not advance")]
    SnapshotRollback,
    #[error("no verified revocation snapshot is available")]
    MissingSnapshot,
    #[error("verified revocation snapshot is stale or expired")]
    StaleSnapshot,
    #[error("snapshot conflicts with an existing source revocation")]
    SnapshotConflict,
    #[error("local clock moved backwards relative to the last trust check")]
    ClockRollback,
    #[error("signed repository index sequence did not advance")]
    RepositoryIndexRollback,
    #[error("signed repository index is stale or expired")]
    StaleRepositoryIndex,
    #[error("repository response cache metadata is invalid")]
    InvalidRepositoryCache,
    #[error("cached repository response failed integrity or binding checks")]
    InvalidCachedRepositoryResponse,
    #[error("knowledge source is not registered")]
    KnowledgeSourceNotRegistered,
    #[error(
        "only explicitly registered community repositories are accepted in this lifecycle phase"
    )]
    UnsupportedKnowledgeSource,
    #[error("knowledge source is disabled")]
    KnowledgeSourceDisabled,
    #[error("knowledge pack version was not found")]
    KnowledgePackNotFound,
    #[error("knowledge pack has not been explicitly approved")]
    KnowledgePackNotReviewed,
    #[error("knowledge pack was explicitly rejected")]
    KnowledgePackRejected,
    #[error("knowledge pack is expired or not yet valid")]
    KnowledgePackExpired,
    #[error("knowledge pack is revoked or its source is revoked")]
    KnowledgePackRevoked,
    #[error("review metadata is invalid")]
    InvalidKnowledgeReview,
    #[error("community knowledge storage capacity has been reached")]
    KnowledgeStoreCapacity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct RevocationSnapshotStatus {
    pub sequence: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct RepositoryIndexStatus {
    pub sequence: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RepositoryRefreshKind {
    Revocations,
    Index,
}

impl RepositoryRefreshKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Revocations => "revocations",
            Self::Index => "index",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RepositoryRefreshAttempt {
    pub consecutive_failures: u32,
    pub last_attempt_at_unix: u64,
    pub next_attempt_at_unix: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CachedRepositoryResponse {
    pub etag: String,
    pub body: Vec<u8>,
    pub body_sha256: String,
    pub binding_sha256: String,
    pub sequence: u64,
    pub expires_at_unix: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KnowledgeReviewDecision {
    Approved,
    Rejected,
}
impl KnowledgeReviewDecision {
    fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Rejected => "rejected",
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KnowledgeReviewStatus {
    Pending,
    Approved,
    Rejected,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KnowledgeSourceStatus {
    pub source_id: String,
    pub display_name: String,
    pub source_version: String,
    pub homepage: Option<String>,
    pub enabled: bool,
    pub registered_at_unix: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KnowledgeActivationAction {
    Activate,
    Deactivate,
    Rollback,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KnowledgePackActivationRecord {
    pub pack_version: String,
    pub payload_sha256: String,
    pub action: KnowledgeActivationAction,
    pub occurred_at_unix: u64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KnowledgePackReviewRecord {
    pub decision: KnowledgeReviewDecision,
    pub notes: Option<String>,
    pub reviewer_label: Option<String>,
    pub reviewed_at_unix: u64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KnowledgePackLifecycleRecord {
    pub source_id: String,
    pub pack_id: String,
    pub pack_version: String,
    pub sequence: u64,
    pub payload_sha256: String,
    pub verified_at_unix: u64,
    pub expires_at_unix: u64,
    pub review_status: KnowledgeReviewStatus,
    pub reviewer_label: Option<String>,
    pub reviewed_at_unix: Option<u64>,
    pub active: bool,
    pub source_enabled: bool,
}
fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub struct SqliteTrustStore {
    connection: Mutex<Connection>,
}

fn lifecycle_record_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<KnowledgePackLifecycleRecord> {
    let status: String = row.get(7)?;
    Ok(KnowledgePackLifecycleRecord {
        source_id: row.get(0)?,
        pack_id: row.get(1)?,
        pack_version: row.get(2)?,
        sequence: to_u64(row.get(3)?).map_err(|_| rusqlite::Error::InvalidQuery)?,
        payload_sha256: row.get(4)?,
        verified_at_unix: to_u64(row.get(5)?).map_err(|_| rusqlite::Error::InvalidQuery)?,
        expires_at_unix: to_u64(row.get(6)?).map_err(|_| rusqlite::Error::InvalidQuery)?,
        review_status: match status.as_str() {
            "pending" => KnowledgeReviewStatus::Pending,
            "approved" => KnowledgeReviewStatus::Approved,
            "rejected" => KnowledgeReviewStatus::Rejected,
            _ => return Err(rusqlite::Error::InvalidQuery),
        },
        reviewer_label: row.get(8)?,
        reviewed_at_unix: row
            .get::<_, Option<i64>>(9)?
            .map(to_u64)
            .transpose()
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        active: row.get::<_, i64>(10)? == 1,
        source_enabled: row.get::<_, i64>(11)? == 1,
    })
}

fn contains_compiled_root_anchors(persisted: &[PinnedKey], expected: &[PinnedKey]) -> bool {
    !expected.is_empty()
        && expected.iter().all(|wanted| {
            persisted.iter().any(|actual| {
                actual.key_id == wanted.key_id
                    && actual.public_key_hex == wanted.public_key_hex
                    && actual.role == KeyRole::Root
                    && actual.valid_from_sequence == wanted.valid_from_sequence
            })
        })
        && persisted
            .iter()
            .any(|key| key.role == KeyRole::Root && key.revoked_at_sequence.is_none())
}

impl SqliteTrustStore {
    /// Initial roots are used only when creating an empty database. Existing roots are immutable
    /// through this parameter and can change only through a root-authorized rotation workflow.
    pub fn open(path: impl AsRef<Path>, roots: Vec<PinnedKey>) -> Result<Self, TrustStoreError> {
        Self::initialize(Connection::open(path)?, roots)
    }

    pub fn open_in_memory(roots: Vec<PinnedKey>) -> Result<Self, TrustStoreError> {
        Self::initialize(Connection::open_in_memory()?, roots)
    }

    /// Opens the trust store using the compiled, fingerprint-checked production root bundle.
    /// Existing databases are never rewritten: they must already contain every compiled
    /// production root as a byte-for-byte matching root in the signed rotation lineage, with at least one active successor root, or opening fails closed.
    pub fn open_production(path: impl AsRef<Path>) -> Result<Self, TrustStoreError> {
        let expected = clean_your_phone_knowledge::production_root_keys()?;
        let store = Self::open(path, expected.clone())?;
        let persisted = store.public_keys()?;
        if !contains_compiled_root_anchors(&persisted, &expected)
            || store.verify_root_rotation_lineage(&expected).is_err()
        {
            return Err(TrustStoreError::ProductionRootMismatch);
        }
        Ok(store)
    }

    fn initialize(mut db: Connection, roots: Vec<PinnedKey>) -> Result<Self, TrustStoreError> {
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.pragma_update(None, "synchronous", "FULL")?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS trust_meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS signing_keys(
               key_id TEXT PRIMARY KEY, public_key_hex TEXT NOT NULL,
               role TEXT NOT NULL CHECK(role IN ('root','release')),
               valid_from INTEGER NOT NULL CHECK(valid_from > 0),
               revoked_at INTEGER NULL CHECK(revoked_at IS NULL OR revoked_at > 0));
             CREATE TABLE IF NOT EXISTS source_sequences(
               source_id TEXT PRIMARY KEY, sequence INTEGER NOT NULL CHECK(sequence > 0),
               payload_sha256 TEXT NOT NULL, accepted_at INTEGER NOT NULL CHECK(accepted_at > 0));
             CREATE TABLE IF NOT EXISTS revocation_log(
               key_id TEXT PRIMARY KEY, effective_sequence INTEGER NOT NULL,
               statement_digest TEXT NOT NULL);",
        )?;
        let version: Option<String> = db
            .query_row("SELECT v FROM trust_meta WHERE k='schema'", [], |r| {
                r.get(0)
            })
            .optional()?;
        match version {
            Some(v) => {
                let mut version = v
                    .parse::<i64>()
                    .map_err(|_| TrustStoreError::UnsupportedSchema(-1))?;
                if version == 1 {
                    db.execute_batch(
                        "CREATE TABLE IF NOT EXISTS source_revocations(
                           source_id TEXT PRIMARY KEY,
                           effective_sequence INTEGER NOT NULL CHECK(effective_sequence > 0),
                           root_key_id TEXT NOT NULL,
                           issued_at INTEGER NOT NULL CHECK(issued_at > 0),
                           reason TEXT NOT NULL,
                           signature_hex TEXT NOT NULL,
                           statement_digest TEXT NOT NULL);
                         UPDATE trust_meta SET v='2' WHERE k='schema';",
                    )?;
                    version = 2;
                }
                if version == 2 {
                    db.execute_batch(
                        "CREATE TABLE IF NOT EXISTS revocation_snapshot_state(
                           singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                           sequence INTEGER NOT NULL CHECK(sequence > 0),
                           issued_at INTEGER NOT NULL CHECK(issued_at > 0),
                           expires_at INTEGER NOT NULL CHECK(expires_at > issued_at));
                         UPDATE trust_meta SET v='3' WHERE k='schema';",
                    )?;
                    version = 3;
                }
                if version == 3 {
                    db.execute_batch(
                        "ALTER TABLE revocation_snapshot_state ADD COLUMN last_checked_at INTEGER NOT NULL DEFAULT 0 CHECK(last_checked_at >= 0);
                         UPDATE revocation_snapshot_state SET last_checked_at=issued_at;
                         UPDATE trust_meta SET v='4' WHERE k='schema';"
                    )?;
                    version = 4;
                }
                if version == 4 {
                    db.execute_batch(
                        "CREATE TABLE IF NOT EXISTS repository_index_state(
                           singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                           sequence INTEGER NOT NULL CHECK(sequence > 0),
                           index_sha256 TEXT NOT NULL,
                           issued_at INTEGER NOT NULL CHECK(issued_at > 0),
                           expires_at INTEGER NOT NULL CHECK(expires_at > issued_at),
                           last_checked_at INTEGER NOT NULL CHECK(last_checked_at >= issued_at));
                         UPDATE trust_meta SET v='5' WHERE k='schema';",
                    )?;
                    version = 5;
                }
                if version == 5 {
                    db.execute_batch(
                        "CREATE TABLE IF NOT EXISTS repository_response_cache(
                           repository_origin TEXT NOT NULL,
                           relative_path TEXT NOT NULL,
                           etag TEXT NOT NULL,
                           body BLOB NOT NULL,
                           body_sha256 TEXT NOT NULL,
                           binding_sha256 TEXT NOT NULL,
                           sequence INTEGER NOT NULL CHECK(sequence > 0),
                           expires_at INTEGER NOT NULL CHECK(expires_at > 0),
                           stored_at INTEGER NOT NULL CHECK(stored_at > 0),
                           PRIMARY KEY(repository_origin,relative_path));
                         UPDATE trust_meta SET v='6' WHERE k='schema';",
                    )?;
                    version = 6;
                }
                if version == 6 {
                    db.execute_batch(
                        "CREATE TABLE IF NOT EXISTS repository_refresh_state(
                           kind TEXT PRIMARY KEY CHECK(kind IN ('revocations','index')),
                           consecutive_failures INTEGER NOT NULL CHECK(consecutive_failures > 0),
                           last_attempt_at INTEGER NOT NULL CHECK(last_attempt_at > 0),
                           next_attempt_at INTEGER NOT NULL CHECK(next_attempt_at >= last_attempt_at));
                         UPDATE trust_meta SET v='7' WHERE k='schema';"
                    )?;
                    version = 7;
                }
                if version == 7 {
                    db.execute_batch(
                        "CREATE TABLE IF NOT EXISTS root_rotation_log(
                           effective_sequence INTEGER PRIMARY KEY CHECK(effective_sequence > 0),
                           statement_json TEXT NOT NULL,
                           statement_sha256 TEXT NOT NULL);
                         UPDATE trust_meta SET v='8' WHERE k='schema';",
                    )?;
                    version = 8;
                }
                if version == 8 {
                    db.execute_batch(
                        "CREATE TABLE IF NOT EXISTS knowledge_sources(
                           source_id TEXT PRIMARY KEY, display_name TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind='community_repository'),
                           source_version TEXT NOT NULL, homepage TEXT NULL, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
                           registered_at INTEGER NOT NULL CHECK(registered_at > 0));
                         CREATE TABLE IF NOT EXISTS knowledge_pack_versions(
                           source_id TEXT NOT NULL, pack_id TEXT NOT NULL, pack_version TEXT NOT NULL,
                           sequence INTEGER NOT NULL CHECK(sequence > 0), payload_sha256 TEXT NOT NULL,
                           payload_json TEXT NOT NULL, signed_manifest_json TEXT NOT NULL,
                           verified_at INTEGER NOT NULL CHECK(verified_at > 0), expires_at INTEGER NOT NULL CHECK(expires_at > verified_at),
                           review_status TEXT NOT NULL CHECK(review_status IN ('pending','approved','rejected')) DEFAULT 'pending',
                           review_notes TEXT NULL, reviewer_label TEXT NULL, reviewed_at INTEGER NULL,
                           PRIMARY KEY(source_id,pack_id,pack_version,payload_sha256), UNIQUE(source_id,sequence));
                         CREATE TABLE IF NOT EXISTS knowledge_pack_review_history(
                           id INTEGER PRIMARY KEY AUTOINCREMENT,source_id TEXT NOT NULL,pack_id TEXT NOT NULL,pack_version TEXT NOT NULL,
                           payload_sha256 TEXT NOT NULL,decision TEXT NOT NULL CHECK(decision IN ('approved','rejected')),
                           notes TEXT NULL,reviewer_label TEXT NULL,reviewed_at INTEGER NOT NULL CHECK(reviewed_at > 0));
                         CREATE TABLE IF NOT EXISTS knowledge_pack_active(
                           source_id TEXT NOT NULL, pack_id TEXT NOT NULL, pack_version TEXT NOT NULL, payload_sha256 TEXT NOT NULL,
                           activated_at INTEGER NOT NULL CHECK(activated_at > 0), PRIMARY KEY(source_id,pack_id));
                         CREATE TABLE IF NOT EXISTS knowledge_pack_activation_history(
                           id INTEGER PRIMARY KEY AUTOINCREMENT, source_id TEXT NOT NULL, pack_id TEXT NOT NULL,
                           pack_version TEXT NOT NULL, payload_sha256 TEXT NOT NULL,
                           action TEXT NOT NULL CHECK(action IN ('activate','deactivate','rollback')),
                           occurred_at INTEGER NOT NULL CHECK(occurred_at > 0));
                         UPDATE trust_meta SET v='9' WHERE k='schema';"
                    )?;
                    version = 9;
                }
                if version != SCHEMA {
                    return Err(TrustStoreError::UnsupportedSchema(version));
                }
            }
            None => {
                if roots.is_empty()
                    || roots
                        .iter()
                        .any(|k| k.role != KeyRole::Root || k.revoked_at_sequence.is_some())
                {
                    return Err(TrustStoreError::InvalidRoots(
                        "an empty database requires active root public keys only".into(),
                    ));
                }
                Keyring::new(roots.clone()).map_err(TrustStoreError::Verification)?;
                let tx = db.transaction()?;
                for key in &roots {
                    insert_key(&tx, key)?;
                }
                tx.execute(
                    "INSERT INTO trust_meta(k,v) VALUES('schema',?1)",
                    [SCHEMA.to_string()],
                )?;
                tx.execute_batch(
                    "CREATE TABLE source_revocations(
                       source_id TEXT PRIMARY KEY,
                       effective_sequence INTEGER NOT NULL CHECK(effective_sequence > 0),
                       root_key_id TEXT NOT NULL,
                       issued_at INTEGER NOT NULL CHECK(issued_at > 0),
                       reason TEXT NOT NULL,
                       signature_hex TEXT NOT NULL,
                       statement_digest TEXT NOT NULL);
                     CREATE TABLE revocation_snapshot_state(
                       singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                       sequence INTEGER NOT NULL CHECK(sequence > 0),
                       issued_at INTEGER NOT NULL CHECK(issued_at > 0),
                       expires_at INTEGER NOT NULL CHECK(expires_at > issued_at),
                       last_checked_at INTEGER NOT NULL CHECK(last_checked_at >= issued_at));
                     CREATE TABLE repository_index_state(
                       singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                       sequence INTEGER NOT NULL CHECK(sequence > 0),
                       index_sha256 TEXT NOT NULL,
                       issued_at INTEGER NOT NULL CHECK(issued_at > 0),
                       expires_at INTEGER NOT NULL CHECK(expires_at > issued_at),
                       last_checked_at INTEGER NOT NULL CHECK(last_checked_at >= issued_at));
                     CREATE TABLE repository_response_cache(
                       repository_origin TEXT NOT NULL, relative_path TEXT NOT NULL,
                       etag TEXT NOT NULL, body BLOB NOT NULL, body_sha256 TEXT NOT NULL,
                       binding_sha256 TEXT NOT NULL, sequence INTEGER NOT NULL CHECK(sequence > 0),
                       expires_at INTEGER NOT NULL CHECK(expires_at > 0), stored_at INTEGER NOT NULL CHECK(stored_at > 0),
                       PRIMARY KEY(repository_origin,relative_path));
                     CREATE TABLE repository_refresh_state(
                       kind TEXT PRIMARY KEY CHECK(kind IN ('revocations','index')),
                       consecutive_failures INTEGER NOT NULL CHECK(consecutive_failures > 0),
                       last_attempt_at INTEGER NOT NULL CHECK(last_attempt_at > 0),
                       next_attempt_at INTEGER NOT NULL CHECK(next_attempt_at >= last_attempt_at));
                     CREATE TABLE root_rotation_log(
                       effective_sequence INTEGER PRIMARY KEY CHECK(effective_sequence > 0),
                       statement_json TEXT NOT NULL,
                       statement_sha256 TEXT NOT NULL);
                     CREATE TABLE knowledge_sources(
                       source_id TEXT PRIMARY KEY, display_name TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind='community_repository'),
                       source_version TEXT NOT NULL, homepage TEXT NULL, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
                       registered_at INTEGER NOT NULL CHECK(registered_at > 0));
                     CREATE TABLE knowledge_pack_versions(
                       source_id TEXT NOT NULL, pack_id TEXT NOT NULL, pack_version TEXT NOT NULL,
                       sequence INTEGER NOT NULL CHECK(sequence > 0), payload_sha256 TEXT NOT NULL,
                       payload_json TEXT NOT NULL, signed_manifest_json TEXT NOT NULL,
                       verified_at INTEGER NOT NULL CHECK(verified_at > 0), expires_at INTEGER NOT NULL CHECK(expires_at > verified_at),
                       review_status TEXT NOT NULL CHECK(review_status IN ('pending','approved','rejected')) DEFAULT 'pending',
                       review_notes TEXT NULL, reviewer_label TEXT NULL, reviewed_at INTEGER NULL,
                       PRIMARY KEY(source_id,pack_id,pack_version,payload_sha256), UNIQUE(source_id,sequence));
                     CREATE TABLE knowledge_pack_review_history(
                       id INTEGER PRIMARY KEY AUTOINCREMENT,source_id TEXT NOT NULL,pack_id TEXT NOT NULL,pack_version TEXT NOT NULL,
                       payload_sha256 TEXT NOT NULL,decision TEXT NOT NULL CHECK(decision IN ('approved','rejected')),
                       notes TEXT NULL,reviewer_label TEXT NULL,reviewed_at INTEGER NOT NULL CHECK(reviewed_at > 0));
                     CREATE TABLE knowledge_pack_active(
                       source_id TEXT NOT NULL, pack_id TEXT NOT NULL, pack_version TEXT NOT NULL, payload_sha256 TEXT NOT NULL,
                       activated_at INTEGER NOT NULL CHECK(activated_at > 0), PRIMARY KEY(source_id,pack_id));
                     CREATE TABLE knowledge_pack_activation_history(
                       id INTEGER PRIMARY KEY AUTOINCREMENT, source_id TEXT NOT NULL, pack_id TEXT NOT NULL,
                       pack_version TEXT NOT NULL, payload_sha256 TEXT NOT NULL,
                       action TEXT NOT NULL CHECK(action IN ('activate','deactivate','rollback')),
                       occurred_at INTEGER NOT NULL CHECK(occurred_at > 0));"
                )?;
                tx.commit()?;
            }
        }
        let store = Self {
            connection: Mutex::new(db),
        };
        store.load_keyring()?;
        Ok(store)
    }

    /// Applies a root-authorized root rotation and records its signed statement atomically.
    pub fn apply_root_rotation(
        &self,
        statement: &RootRotationStatement,
    ) -> Result<(), TrustStoreError> {
        self.apply_root_rotation_if_new(statement).map(|_| ())
    }

    /// Idempotently accepts a previously recorded statement only when its complete signed
    /// content matches the durable record. Returns false for an exact replay and never treats
    /// a conflicting statement at the same effective sequence as a harmless duplicate.
    pub fn apply_root_rotation_if_new(
        &self,
        statement: &RootRotationStatement,
    ) -> Result<bool, TrustStoreError> {
        let mut db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let digest = sha256(&statement.signing_bytes()?);
        let existing: Option<(String, String)> = tx.query_row(
            "SELECT statement_json,statement_sha256 FROM root_rotation_log WHERE effective_sequence=?1",
            params![to_i64(statement.effective_sequence)?],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional()?;
        if let Some((json, stored_digest)) = existing {
            let stored: RootRotationStatement =
                serde_json::from_str(&json).map_err(|_| TrustStoreError::InvalidState)?;
            if stored != *statement || stored_digest != digest {
                return Err(TrustStoreError::InvalidState);
            }
            tx.commit()?;
            return Ok(false);
        }

        let current = load_keyring(&tx)?;
        let updated = current.apply_root_rotation(statement)?;
        let previous: Option<i64> = tx.query_row(
            "SELECT MAX(effective_sequence) FROM root_rotation_log",
            [],
            |row| row.get(0),
        )?;
        if previous.is_some_and(|sequence| {
            u64::try_from(sequence).map_or(true, |value| {
                statement.sequence < value || statement.effective_sequence <= value
            })
        }) {
            return Err(TrustStoreError::InvalidState);
        }
        let old = current
            .keys()
            .find(|key| key.key_id == statement.old_root_key_id)
            .ok_or(TrustStoreError::InvalidState)?;
        let changed = tx.execute(
            "UPDATE signing_keys SET revoked_at=?1 WHERE key_id=?2 AND role='root' AND revoked_at IS NULL",
            params![to_i64(statement.effective_sequence)?, old.key_id],
        )?;
        if changed != 1 {
            return Err(TrustStoreError::InvalidState);
        }
        let new_root = updated
            .keys()
            .find(|key| key.key_id == statement.new_root.key_id)
            .ok_or(TrustStoreError::InvalidState)?;
        insert_key(&tx, new_root)?;
        let json = serde_json::to_string(statement).map_err(|_| TrustStoreError::InvalidState)?;
        tx.execute(
            "INSERT INTO root_rotation_log(effective_sequence,statement_json,statement_sha256) VALUES(?1,?2,?3)",
            params![to_i64(statement.effective_sequence)?, json, digest],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Replays the signed root-rotation chain from compiled roots and compares the result
    /// with persisted root rows. This prevents an unrecorded database root from becoming trusted.
    fn verify_root_rotation_lineage(
        &self,
        compiled_roots: &[PinnedKey],
    ) -> Result<(), TrustStoreError> {
        let mut ring = Keyring::new(compiled_roots.to_vec())?;
        let db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let mut query = db.prepare(
            "SELECT effective_sequence,statement_json,statement_sha256 FROM root_rotation_log ORDER BY effective_sequence"
        )?;
        let rows = query.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        let mut previous = 0_u64;
        for row in rows {
            let (effective, json, digest) = row?;
            let statement: RootRotationStatement =
                serde_json::from_str(&json).map_err(|_| TrustStoreError::InvalidState)?;
            let effective = to_u64(effective)?;
            if effective <= previous
                || statement.sequence < previous
                || statement.effective_sequence != effective
                || sha256(&statement.signing_bytes()?) != digest
            {
                return Err(TrustStoreError::InvalidState);
            }
            ring = ring.apply_root_rotation(&statement)?;
            previous = effective;
        }
        let mut expected: Vec<_> = ring
            .keys()
            .filter(|key| key.role == KeyRole::Root)
            .cloned()
            .collect();
        let mut actual: Vec<_> = read_keys(&db)?
            .into_iter()
            .filter(|key| key.role == KeyRole::Root)
            .collect();
        expected.sort_by(|a, b| a.key_id.cmp(&b.key_id));
        actual.sort_by(|a, b| a.key_id.cmp(&b.key_id));
        if expected != actual {
            return Err(TrustStoreError::InvalidState);
        }
        Ok(())
    }

    /// Verifies a root-signed repository index and durably advances its anti-rollback
    /// checkpoint in one SQLite transaction. It never activates or trusts listed packs.
    pub fn accept_repository_index(
        &self,
        index: &SignedKnowledgeRepositoryIndex,
        now_unix: u64,
    ) -> Result<RepositoryIndexStatus, TrustStoreError> {
        let mut db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let tx = db.transaction()?;
        let ring = load_keyring(&tx)?;
        let previous: Option<(i64, i64)> = tx
            .query_row(
                "SELECT sequence,last_checked_at FROM repository_index_state WHERE singleton=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let high = if let Some((sequence, last_checked)) = previous {
            if now_unix < to_u64(last_checked)? {
                return Err(TrustStoreError::ClockRollback);
            }
            let accepted = to_u64(sequence)?;
            if index.sequence <= accepted {
                return Err(TrustStoreError::RepositoryIndexRollback);
            }
            Some(accepted)
        } else {
            None
        };
        if now_unix < index.issued_at_unix
            || now_unix >= index.expires_at_unix
            || now_unix.saturating_sub(index.issued_at_unix) > 86_400
        {
            return Err(TrustStoreError::StaleRepositoryIndex);
        }
        index.verify(&ring, now_unix, high)?;
        let bytes = index.signing_bytes()?;
        let digest = sha256(&bytes);
        tx.execute(
            "INSERT INTO repository_index_state(singleton,sequence,index_sha256,issued_at,expires_at,last_checked_at)
             VALUES(1,?1,?2,?3,?4,?5)
             ON CONFLICT(singleton) DO UPDATE SET sequence=excluded.sequence,index_sha256=excluded.index_sha256,
               issued_at=excluded.issued_at,expires_at=excluded.expires_at,last_checked_at=excluded.last_checked_at
             WHERE excluded.sequence > repository_index_state.sequence",
            params![to_i64(index.sequence)?, digest, to_i64(index.issued_at_unix)?, to_i64(index.expires_at_unix)?, to_i64(now_unix)?]
        )?;
        let status = RepositoryIndexStatus {
            sequence: index.sequence,
            issued_at_unix: index.issued_at_unix,
            expires_at_unix: index.expires_at_unix,
        };
        tx.commit()?;
        Ok(status)
    }

    /// Persists a bounded repository representation only after the caller has verified its
    /// signature/index binding. The body digest is recomputed here before the transaction.
    // Keep the signed-cache tuple explicit at the call boundary; each field has independent validation.
    #[allow(clippy::too_many_arguments)]
    pub fn store_verified_repository_response(
        &self,
        origin: &str,
        path: &str,
        etag: &str,
        body: &[u8],
        binding_sha256: &str,
        sequence: u64,
        expires_at_unix: u64,
        now_unix: u64,
    ) -> Result<(), TrustStoreError> {
        validate_cache_metadata(
            origin,
            path,
            etag,
            binding_sha256,
            sequence,
            expires_at_unix,
            now_unix,
        )?;
        if body.is_empty() || body.len() > MAX_CACHED_REPOSITORY_RESPONSE_BYTES {
            return Err(TrustStoreError::InvalidRepositoryCache);
        }
        let body_sha256 = sha256(body);
        let db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        db.execute(
            "INSERT INTO repository_response_cache(repository_origin,relative_path,etag,body,body_sha256,binding_sha256,sequence,expires_at,stored_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)
             ON CONFLICT(repository_origin,relative_path) DO UPDATE SET etag=excluded.etag,body=excluded.body,
               body_sha256=excluded.body_sha256,binding_sha256=excluded.binding_sha256,sequence=excluded.sequence,
               expires_at=excluded.expires_at,stored_at=excluded.stored_at",
            params![origin,path,etag,body,body_sha256,binding_sha256,to_i64(sequence)?,to_i64(expires_at_unix)?,to_i64(now_unix)?]
        )?;
        Ok(())
    }

    /// Removes a stale validator when a server changes representation without issuing a new ETag.
    pub fn clear_repository_response_cache(
        &self,
        origin: &str,
        path: &str,
    ) -> Result<(), TrustStoreError> {
        let db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        db.execute(
            "DELETE FROM repository_response_cache WHERE repository_origin=?1 AND relative_path=?2",
            params![origin, path],
        )?;
        Ok(())
    }

    /// Returns the latest integrity-checked, unexpired validator for an origin/path pair.
    /// Its signed binding must still be checked by the caller before reuse after a 304.
    pub fn latest_cached_repository_response(
        &self,
        origin: &str,
        path: &str,
        now_unix: u64,
    ) -> Result<Option<CachedRepositoryResponse>, TrustStoreError> {
        if origin.len() > 2048
            || !origin.starts_with("https://")
            || path.is_empty()
            || path.starts_with('/')
            || path.split('/').any(|s| {
                s.is_empty()
                    || s == "."
                    || s == ".."
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            })
        {
            return Err(TrustStoreError::InvalidRepositoryCache);
        }
        let db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let row:Option<(String,Vec<u8>,String,String,i64,i64)>=db.query_row(
            "SELECT etag,body,body_sha256,binding_sha256,sequence,expires_at FROM repository_response_cache WHERE repository_origin=?1 AND relative_path=?2",
            params![origin,path],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))
        ).optional()?;
        let Some((etag, body, body_sha256, binding_sha256, sequence, expires_at)) = row else {
            return Ok(None);
        };
        if now_unix >= to_u64(expires_at)? {
            return Ok(None);
        }
        if body.is_empty()
            || body.len() > MAX_CACHED_REPOSITORY_RESPONSE_BYTES
            || sha256(&body) != body_sha256
            || etag.is_empty()
            || etag.len() > MAX_CACHED_ETAG_BYTES
            || etag.bytes().any(|b| b.is_ascii_control())
        {
            return Err(TrustStoreError::InvalidCachedRepositoryResponse);
        }
        Ok(Some(CachedRepositoryResponse {
            etag,
            body,
            body_sha256,
            binding_sha256,
            sequence: to_u64(sequence)?,
            expires_at_unix: to_u64(expires_at)?,
        }))
    }

    /// Loads an integrity-checked, unexpired response by its exact conditional validator.
    /// The caller must still compare the stored signed binding with current trusted metadata.
    pub fn load_cached_repository_response(
        &self,
        origin: &str,
        path: &str,
        expected_etag: &str,
        now_unix: u64,
    ) -> Result<CachedRepositoryResponse, TrustStoreError> {
        if origin.len() > 2048
            || !origin.starts_with("https://")
            || path.is_empty()
            || path.starts_with('/')
            || path.split('/').any(|segment| {
                segment.is_empty()
                    || segment == "."
                    || segment == ".."
                    || !segment
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
            })
            || expected_etag.is_empty()
            || expected_etag.len() > MAX_CACHED_ETAG_BYTES
            || expected_etag.bytes().any(|b| b.is_ascii_control())
        {
            return Err(TrustStoreError::InvalidRepositoryCache);
        }
        let db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let row:Option<(String,Vec<u8>,String,String,i64,i64)>=db.query_row(
            "SELECT etag,body,body_sha256,binding_sha256,sequence,expires_at FROM repository_response_cache WHERE repository_origin=?1 AND relative_path=?2",
            params![origin,path],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))
        ).optional()?;
        let (etag, body, body_sha256, binding_sha256, sequence, expires_at) =
            row.ok_or(TrustStoreError::InvalidCachedRepositoryResponse)?;
        if etag != expected_etag
            || body.is_empty()
            || body.len() > MAX_CACHED_REPOSITORY_RESPONSE_BYTES
            || sha256(&body) != body_sha256
            || now_unix >= to_u64(expires_at)?
        {
            return Err(TrustStoreError::InvalidCachedRepositoryResponse);
        }
        Ok(CachedRepositoryResponse {
            etag,
            body,
            body_sha256,
            binding_sha256,
            sequence: to_u64(sequence)?,
            expires_at_unix: to_u64(expires_at)?,
        })
    }

    /// Loads a cached response only when its signed-index binding and sequence still match.
    /// Integrity, expiry, and ETag checks are performed by the lower-level cache accessor.
    pub fn load_verified_repository_response(
        &self,
        origin: &str,
        path: &str,
        expected_etag: &str,
        expected_binding_sha256: &str,
        expected_sequence: u64,
        now_unix: u64,
    ) -> Result<CachedRepositoryResponse, TrustStoreError> {
        if !valid_sha256(expected_binding_sha256) || expected_sequence == 0 {
            return Err(TrustStoreError::InvalidRepositoryCache);
        }
        let cached = self.load_cached_repository_response(
            origin,
            path,
            expected_etag,
            now_unix,
        )?;
        if cached.binding_sha256 != expected_binding_sha256
            || cached.sequence != expected_sequence
        {
            return Err(TrustStoreError::InvalidCachedRepositoryResponse);
        }
        Ok(cached)
    }

    /// Checks a cached index against the already persisted anti-rollback checkpoint without
    /// advancing it. This is the only path that may authorize reuse after an HTTP 304.
    pub fn confirm_cached_repository_index(
        &self,
        index: &SignedKnowledgeRepositoryIndex,
        now_unix: u64,
    ) -> Result<RepositoryIndexStatus, TrustStoreError> {
        let db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let ring = Keyring::new(read_keys(&db)?).map_err(TrustStoreError::Verification)?;
        let row: Option<(i64,String,i64,i64,i64)> = db.query_row(
            "SELECT sequence,index_sha256,issued_at,expires_at,last_checked_at FROM repository_index_state WHERE singleton=1",
            [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))
        ).optional()?;
        let (sequence, digest, issued, expires, last_checked) =
            row.ok_or(TrustStoreError::InvalidCachedRepositoryResponse)?;
        if now_unix < to_u64(last_checked)? {
            return Err(TrustStoreError::ClockRollback);
        }
        if now_unix < index.issued_at_unix
            || now_unix >= index.expires_at_unix
            || index.expires_at_unix <= index.issued_at_unix
            || index.expires_at_unix - index.issued_at_unix > 86_400
        {
            return Err(TrustStoreError::StaleRepositoryIndex);
        }
        index.verify(&ring, now_unix, None)?;
        if index.sequence != to_u64(sequence)?
            || index.issued_at_unix != to_u64(issued)?
            || index.expires_at_unix != to_u64(expires)?
            || sha256(&index.signing_bytes()?) != digest
        {
            return Err(TrustStoreError::InvalidCachedRepositoryResponse);
        }
        Ok(RepositoryIndexStatus {
            sequence: index.sequence,
            issued_at_unix: index.issued_at_unix,
            expires_at_unix: index.expires_at_unix,
        })
    }

    /// Returns the persisted revocation freshness checkpoint without mutating it.
    pub fn revocation_snapshot_status(
        &self,
    ) -> Result<Option<RevocationSnapshotStatus>, TrustStoreError> {
        let db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let row: Option<(i64, i64, i64)> = db.query_row(
            "SELECT sequence,issued_at,expires_at FROM revocation_snapshot_state WHERE singleton=1",
            [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        ).optional()?;
        row.map(|(sequence, issued, expires)| {
            Ok(RevocationSnapshotStatus {
                sequence: to_u64(sequence)?,
                issued_at_unix: to_u64(issued)?,
                expires_at_unix: to_u64(expires)?,
            })
        })
        .transpose()
    }

    pub fn repository_index_status(
        &self,
    ) -> Result<Option<RepositoryIndexStatus>, TrustStoreError> {
        let db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let row: Option<(i64, i64, i64)> = db.query_row(
            "SELECT sequence,issued_at,expires_at FROM repository_index_state WHERE singleton=1",
            [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        ).optional()?;
        row.map(|(sequence, issued, expires)| {
            Ok(RepositoryIndexStatus {
                sequence: to_u64(sequence)?,
                issued_at_unix: to_u64(issued)?,
                expires_at_unix: to_u64(expires)?,
            })
        })
        .transpose()
    }

    /// Returns the persisted retry checkpoint for one metadata refresh stream.
    pub fn repository_refresh_attempt(
        &self,
        kind: RepositoryRefreshKind,
    ) -> Result<Option<RepositoryRefreshAttempt>, TrustStoreError> {
        let db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let row: Option<(i64, i64, i64)> = db.query_row(
            "SELECT consecutive_failures,last_attempt_at,next_attempt_at FROM repository_refresh_state WHERE kind=?1",
            [kind.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).optional()?;
        row.map(|(failures, last, next)| {
            let failures = u32::try_from(failures).map_err(|_| TrustStoreError::InvalidState)?;
            Ok(RepositoryRefreshAttempt {
                consecutive_failures: failures,
                last_attempt_at_unix: to_u64(last)?,
                next_attempt_at_unix: to_u64(next)?,
            })
        })
        .transpose()
    }

    /// Records a failed refresh and schedules deterministic capped exponential backoff.
    /// The first retry is after 30 seconds; delays cap at six hours. Raw error text is not stored.
    pub fn record_repository_refresh_failure(
        &self,
        kind: RepositoryRefreshKind,
        attempted_at_unix: u64,
    ) -> Result<RepositoryRefreshAttempt, TrustStoreError> {
        if attempted_at_unix == 0 {
            return Err(TrustStoreError::InvalidState);
        }
        let mut db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let previous: Option<(i64, i64)> = tx.query_row(
            "SELECT consecutive_failures,last_attempt_at FROM repository_refresh_state WHERE kind=?1",
            [kind.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional()?;
        let previous_failures = if let Some((failures, last_attempt)) = previous {
            if attempted_at_unix < to_u64(last_attempt)? {
                return Err(TrustStoreError::ClockRollback);
            }
            u32::try_from(failures).map_err(|_| TrustStoreError::InvalidState)?
        } else {
            0
        };
        let failures = previous_failures.saturating_add(1).min(32);
        let exponent = failures.saturating_sub(1).min(10);
        let delay = 30_u64.saturating_mul(1_u64 << exponent).min(6 * 60 * 60);
        let next_attempt = attempted_at_unix
            .checked_add(delay)
            .ok_or(TrustStoreError::InvalidState)?;
        tx.execute(
            "INSERT INTO repository_refresh_state(kind,consecutive_failures,last_attempt_at,next_attempt_at)
             VALUES(?1,?2,?3,?4)
             ON CONFLICT(kind) DO UPDATE SET consecutive_failures=excluded.consecutive_failures,
               last_attempt_at=excluded.last_attempt_at,next_attempt_at=excluded.next_attempt_at",
            params![kind.as_str(), i64::from(failures), to_i64(attempted_at_unix)?, to_i64(next_attempt)?],
        )?;
        tx.commit()?;
        Ok(RepositoryRefreshAttempt {
            consecutive_failures: failures,
            last_attempt_at_unix: attempted_at_unix,
            next_attempt_at_unix: next_attempt,
        })
    }

    /// Clears retry state only after a refresh has been accepted successfully.
    pub fn clear_repository_refresh_failure(
        &self,
        kind: RepositoryRefreshKind,
    ) -> Result<(), TrustStoreError> {
        let db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        db.execute(
            "DELETE FROM repository_refresh_state WHERE kind=?1",
            [kind.as_str()],
        )?;
        Ok(())
    }

    /// Verifies the exact payload and advances its source sequence in the same transaction.
    pub fn verify_and_accept(
        &self,
        signed: &SignedKnowledgePack,
        payload: &[u8],
        now: u64,
        client: &str,
    ) -> Result<VerifiedKnowledgePack, TrustStoreError> {
        let mut db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let tx = db.transaction()?;
        let ring = load_keyring(&tx)?;
        let snapshot_state: Option<(i64, i64, i64, i64)> = tx.query_row(
            "SELECT sequence,issued_at,expires_at,last_checked_at FROM revocation_snapshot_state WHERE singleton=1",
            [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        ).optional()?;
        let (snapshot_sequence, snapshot_issued, snapshot_expires, last_checked) =
            snapshot_state.ok_or(TrustStoreError::MissingSnapshot)?;
        let snapshot_issued = to_u64(snapshot_issued)?;
        let snapshot_expires = to_u64(snapshot_expires)?;
        if now < to_u64(last_checked)? {
            return Err(TrustStoreError::ClockRollback);
        }
        if snapshot_expires <= snapshot_issued
            || snapshot_expires - snapshot_issued > 86_400
            || now < snapshot_issued
            || now >= snapshot_expires
            || now - snapshot_issued > 86_400
        {
            return Err(TrustStoreError::StaleSnapshot);
        }
        let _snapshot_sequence = to_u64(snapshot_sequence)?;
        let high: Option<i64> = tx
            .query_row(
                "SELECT sequence FROM source_sequences WHERE source_id=?1",
                [&signed.manifest.source_id],
                |r| r.get(0),
            )
            .optional()?;
        let revoked_at: Option<i64> = tx
            .query_row(
                "SELECT effective_sequence FROM source_revocations WHERE source_id=?1",
                [&signed.manifest.source_id],
                |r| r.get(0),
            )
            .optional()?;
        if revoked_at
            .map(to_u64)
            .transpose()?
            .is_some_and(|sequence| signed.manifest.sequence >= sequence)
        {
            return Err(TrustStoreError::SourceRevoked);
        }
        let verified = verify_signed_pack(
            signed,
            payload,
            &ring,
            now,
            client,
            high.map(to_u64).transpose()?,
        )?;
        let changed = tx.execute(
            "INSERT INTO source_sequences(source_id,sequence,payload_sha256,accepted_at)
             VALUES(?1,?2,?3,?4)
             ON CONFLICT(source_id) DO UPDATE SET sequence=excluded.sequence,
               payload_sha256=excluded.payload_sha256, accepted_at=excluded.accepted_at
             WHERE excluded.sequence > source_sequences.sequence",
            params![
                signed.manifest.source_id,
                to_i64(signed.manifest.sequence)?,
                verified.payload_sha256,
                to_i64(now)?
            ],
        )?;
        if changed != 1 {
            return Err(TrustStoreError::InvalidState);
        }
        tx.execute(
            "UPDATE revocation_snapshot_state SET last_checked_at=?1 WHERE singleton=1",
            [to_i64(now)?],
        )?;
        tx.commit()?;
        Ok(verified)
    }

    pub fn knowledge_sources(&self) -> Result<Vec<KnowledgeSourceStatus>, TrustStoreError> {
        let db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let mut query=db.prepare("SELECT source_id,display_name,source_version,homepage,enabled,registered_at FROM knowledge_sources ORDER BY source_id")?;
        let rows = query.query_map([], |row| {
            Ok(KnowledgeSourceStatus {
                source_id: row.get(0)?,
                display_name: row.get(1)?,
                source_version: row.get(2)?,
                homepage: row.get(3)?,
                enabled: row.get::<_, i64>(4)? == 1,
                registered_at_unix: to_u64(row.get(5)?)
                    .map_err(|_| rusqlite::Error::InvalidQuery)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(TrustStoreError::from)
    }

    pub fn knowledge_pack_activation_history(
        &self,
        source_id: &str,
        pack_id: &str,
    ) -> Result<Vec<KnowledgePackActivationRecord>, TrustStoreError> {
        let db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let mut query = db.prepare(
            "SELECT pack_version,payload_sha256,action,occurred_at
             FROM knowledge_pack_activation_history
             WHERE source_id=?1 AND pack_id=?2 ORDER BY id",
        )?;
        let rows = query.query_map(params![source_id, pack_id], |row| {
            let action: String = row.get(2)?;
            Ok(KnowledgePackActivationRecord {
                pack_version: row.get(0)?,
                payload_sha256: row.get(1)?,
                action: match action.as_str() {
                    "activate" => KnowledgeActivationAction::Activate,
                    "deactivate" => KnowledgeActivationAction::Deactivate,
                    "rollback" => KnowledgeActivationAction::Rollback,
                    _ => return Err(rusqlite::Error::InvalidQuery),
                },
                occurred_at_unix: to_u64(row.get(3)?).map_err(|_| rusqlite::Error::InvalidQuery)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(TrustStoreError::from)
    }

    pub fn knowledge_pack_review_history(
        &self,
        source_id: &str,
        pack_id: &str,
        pack_version: &str,
        payload_sha256: &str,
    ) -> Result<Vec<KnowledgePackReviewRecord>, TrustStoreError> {
        if !valid_sha256(payload_sha256) {
            return Err(TrustStoreError::InvalidKnowledgeReview);
        }
        let db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let mut query=db.prepare("SELECT decision,notes,reviewer_label,reviewed_at FROM knowledge_pack_review_history WHERE source_id=?1 AND pack_id=?2 AND pack_version=?3 AND payload_sha256=?4 ORDER BY id")?;
        let rows = query.query_map(
            params![source_id, pack_id, pack_version, payload_sha256],
            |row| {
                let decision: String = row.get(0)?;
                Ok(KnowledgePackReviewRecord {
                    decision: match decision.as_str() {
                        "approved" => KnowledgeReviewDecision::Approved,
                        "rejected" => KnowledgeReviewDecision::Rejected,
                        _ => return Err(rusqlite::Error::InvalidQuery),
                    },
                    notes: row.get(1)?,
                    reviewer_label: row.get(2)?,
                    reviewed_at_unix: to_u64(row.get(3)?)
                        .map_err(|_| rusqlite::Error::InvalidQuery)?,
                })
            },
        )?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(TrustStoreError::from)
    }

    pub fn knowledge_pack_lifecycle_records(
        &self,
        source_id: Option<&str>,
    ) -> Result<Vec<KnowledgePackLifecycleRecord>, TrustStoreError> {
        let db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let mut records = Vec::new();
        if let Some(source) = source_id {
            let mut query=db.prepare("SELECT p.source_id,p.pack_id,p.pack_version,p.sequence,p.payload_sha256,p.verified_at,p.expires_at,p.review_status,p.reviewer_label,p.reviewed_at,
                EXISTS(SELECT 1 FROM knowledge_pack_active a WHERE a.source_id=p.source_id AND a.pack_id=p.pack_id AND a.pack_version=p.pack_version AND a.payload_sha256=p.payload_sha256),s.enabled
                FROM knowledge_pack_versions p JOIN knowledge_sources s ON s.source_id=p.source_id WHERE p.source_id=?1 ORDER BY p.pack_id,p.sequence")?;
            let rows = query.query_map([source], lifecycle_record_from_row)?;
            records.extend(rows.collect::<Result<Vec<_>, _>>()?);
        } else {
            let mut query=db.prepare("SELECT p.source_id,p.pack_id,p.pack_version,p.sequence,p.payload_sha256,p.verified_at,p.expires_at,p.review_status,p.reviewer_label,p.reviewed_at,
                EXISTS(SELECT 1 FROM knowledge_pack_active a WHERE a.source_id=p.source_id AND a.pack_id=p.pack_id AND a.pack_version=p.pack_version AND a.payload_sha256=p.payload_sha256),s.enabled
                FROM knowledge_pack_versions p JOIN knowledge_sources s ON s.source_id=p.source_id ORDER BY p.source_id,p.pack_id,p.sequence")?;
            let rows = query.query_map([], lifecycle_record_from_row)?;
            records.extend(rows.collect::<Result<Vec<_>, _>>()?);
        }
        Ok(records)
    }

    /// Registers a community source. Imported metadata cannot promote itself to an official source;
    /// this lifecycle currently accepts only explicitly registered community repositories.
    pub fn register_community_source(
        &self,
        source: &KnowledgeSource,
        now_unix: u64,
    ) -> Result<(), TrustStoreError> {
        source
            .validate()
            .map_err(|_| TrustStoreError::InvalidKnowledgeReview)?;
        if source.kind != SourceKind::CommunityRepository
            || source.trust != TrustLevel::Unverified
            || source.validation != ValidationStatus::SchemaValid
        {
            return Err(TrustStoreError::UnsupportedKnowledgeSource);
        }
        let db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let source_count: i64 =
            db.query_row("SELECT COUNT(*) FROM knowledge_sources", [], |row| {
                row.get(0)
            })?;
        let already_registered: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM knowledge_sources WHERE source_id=?1)",
            [&source.source_id],
            |row| row.get(0),
        )?;
        if !already_registered && source_count >= MAX_COMMUNITY_SOURCES {
            return Err(TrustStoreError::KnowledgeStoreCapacity);
        }
        let existing: Option<(String,String,String,Option<String>)> = db.query_row(
            "SELECT display_name,kind,source_version,homepage FROM knowledge_sources WHERE source_id=?1",
            [&source.source_id], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))
        ).optional()?;
        if let Some((name, kind, version, homepage)) = existing {
            if name != source.display_name
                || kind != "community_repository"
                || version != source.version
                || homepage != source.homepage
            {
                return Err(TrustStoreError::InvalidKnowledgeReview);
            }
            return Ok(());
        }
        db.execute(
            "INSERT INTO knowledge_sources(source_id,display_name,kind,source_version,homepage,enabled,registered_at)
             VALUES(?1,?2,'community_repository',?3,?4,1,?5)",
            params![source.source_id,source.display_name,source.version,source.homepage,to_i64(now_unix)?]
        )?;
        Ok(())
    }

    /// Disabling a source immediately deactivates all of its packs. Re-enabling never
    /// reactivates packs automatically and cannot override a signed source revocation.
    pub fn set_community_source_enabled(
        &self,
        source_id: &str,
        enabled: bool,
        now_unix: u64,
    ) -> Result<(), TrustStoreError> {
        let mut db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let kind: Option<String> = tx
            .query_row(
                "SELECT kind FROM knowledge_sources WHERE source_id=?1",
                [source_id],
                |row| row.get(0),
            )
            .optional()?;
        if kind.is_none() {
            return Err(TrustStoreError::KnowledgeSourceNotRegistered);
        }
        if kind.as_deref() != Some("community_repository") {
            return Err(TrustStoreError::UnsupportedKnowledgeSource);
        }
        if enabled {
            let revoked: Option<i64> = tx
                .query_row(
                    "SELECT effective_sequence FROM source_revocations WHERE source_id=?1",
                    [source_id],
                    |row| row.get(0),
                )
                .optional()?;
            if revoked.is_some() {
                return Err(TrustStoreError::KnowledgePackRevoked);
            }
        } else {
            let mut query = tx.prepare("SELECT pack_id,pack_version,payload_sha256 FROM knowledge_pack_active WHERE source_id=?1")?;
            let rows = query.query_map([source_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            let active = rows.collect::<Result<Vec<_>, _>>()?;
            drop(query);
            for (pack_id, pack_version, digest) in active {
                tx.execute(
                    "INSERT INTO knowledge_pack_activation_history(source_id,pack_id,pack_version,payload_sha256,action,occurred_at)
                     VALUES(?1,?2,?3,?4,'deactivate',?5)",
                    params![source_id,pack_id,pack_version,digest,to_i64(now_unix)?]
                )?;
            }
            tx.execute(
                "DELETE FROM knowledge_pack_active WHERE source_id=?1",
                [source_id],
            )?;
        }
        tx.execute(
            "UPDATE knowledge_sources SET enabled=?1 WHERE source_id=?2",
            params![if enabled { 1 } else { 0 }, source_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Verifies a signed pack against the durable root/key/revocation state and stores its exact
    /// payload as pending review in the same transaction as source anti-rollback advancement.
    pub fn verify_and_store_community_pack(
        &self,
        signed: &SignedKnowledgePack,
        payload: &[u8],
        now_unix: u64,
        client_version: &str,
    ) -> Result<VerifiedKnowledgePack, TrustStoreError> {
        let mut db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ring = load_keyring(&tx)?;
        let source_id = &signed.manifest.source_id;
        let source: Option<(String,String,Option<String>,i64)> = tx.query_row(
            "SELECT display_name,kind,homepage,enabled FROM knowledge_sources WHERE source_id=?1",
            [source_id], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))
        ).optional()?;
        let (display_name, kind, homepage, enabled) =
            source.ok_or(TrustStoreError::KnowledgeSourceNotRegistered)?;
        if kind != "community_repository" {
            return Err(TrustStoreError::UnsupportedKnowledgeSource);
        }
        if enabled != 1 {
            return Err(TrustStoreError::KnowledgeSourceDisabled);
        }

        let snapshot: Option<(i64,i64,i64,i64)> = tx.query_row(
            "SELECT sequence,issued_at,expires_at,last_checked_at FROM revocation_snapshot_state WHERE singleton=1",
            [], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))
        ).optional()?;
        let (snapshot_sequence, snapshot_issued, snapshot_expires, last_checked) =
            snapshot.ok_or(TrustStoreError::MissingSnapshot)?;
        let snapshot_issued = to_u64(snapshot_issued)?;
        let snapshot_expires = to_u64(snapshot_expires)?;
        if now_unix < to_u64(last_checked)? {
            return Err(TrustStoreError::ClockRollback);
        }
        if snapshot_expires <= snapshot_issued
            || snapshot_expires - snapshot_issued > 86_400
            || now_unix < snapshot_issued
            || now_unix >= snapshot_expires
            || now_unix - snapshot_issued > 86_400
        {
            return Err(TrustStoreError::StaleSnapshot);
        }
        let _ = to_u64(snapshot_sequence)?;
        let high: Option<i64> = tx
            .query_row(
                "SELECT sequence FROM source_sequences WHERE source_id=?1",
                [source_id],
                |row| row.get(0),
            )
            .optional()?;
        let revoked_at: Option<i64> = tx
            .query_row(
                "SELECT effective_sequence FROM source_revocations WHERE source_id=?1",
                [source_id],
                |row| row.get(0),
            )
            .optional()?;
        if revoked_at
            .map(to_u64)
            .transpose()?
            .is_some_and(|sequence| signed.manifest.sequence >= sequence)
        {
            return Err(TrustStoreError::SourceRevoked);
        }
        let mut verified = verify_signed_pack(
            signed,
            payload,
            &ring,
            now_unix,
            client_version,
            high.map(to_u64).transpose()?,
        )?;
        verified.pack.source.kind = SourceKind::CommunityRepository;
        verified.pack.source.display_name = display_name.clone();
        verified.pack.source.homepage = homepage.clone();
        verified.pack.source.trust = TrustLevel::Unverified;
        verified.pack.source.validation = ValidationStatus::SignatureValid;
        let profile_source_id = verified.pack.source.source_id.clone();
        let profile_source_version = verified.pack.source.version.clone();
        let profile_observed_at = verified.pack.source.updated_at_unix_ms;
        for profile in &mut verified.pack.profiles {
            profile.source.source_id = profile_source_id.clone();
            profile.source.source_version = profile_source_version.clone();
            profile.source.observed_at_unix_ms = profile_observed_at;
            profile.source.trust = TrustLevel::Unverified;
            profile.source.validation = ValidationStatus::SignatureValid;
        }
        for package in &mut verified.pack.packages {
            for evidence in &mut package.evidence {
                evidence.trust = TrustLevel::Unverified;
                evidence.validation = ValidationStatus::SignatureValid;
            }
        }
        let payload_json =
            std::str::from_utf8(payload).map_err(|_| TrustStoreError::InvalidState)?;
        let (pack_count, stored_bytes): (i64, i64) = tx.query_row(
            "SELECT COUNT(*),COALESCE(SUM(length(payload_json)),0) FROM knowledge_pack_versions",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if pack_count >= MAX_STORED_COMMUNITY_PACKS
            || usize::try_from(stored_bytes)
                .unwrap_or(usize::MAX)
                .saturating_add(payload.len())
                > MAX_STORED_COMMUNITY_PACK_BYTES
        {
            return Err(TrustStoreError::KnowledgeStoreCapacity);
        }
        let manifest_json =
            serde_json::to_string(signed).map_err(|_| TrustStoreError::InvalidState)?;
        tx.execute(
            "INSERT INTO knowledge_pack_versions(source_id,pack_id,pack_version,sequence,payload_sha256,payload_json,signed_manifest_json,verified_at,expires_at,review_status)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,'pending')",
            params![source_id,signed.manifest.pack_id,signed.manifest.pack_version,to_i64(signed.manifest.sequence)?,verified.payload_sha256,payload_json,manifest_json,to_i64(now_unix)?,to_i64(signed.manifest.expires_at_unix)?]
        )?;
        let changed=tx.execute(
            "INSERT INTO source_sequences(source_id,sequence,payload_sha256,accepted_at)
             VALUES(?1,?2,?3,?4)
             ON CONFLICT(source_id) DO UPDATE SET sequence=excluded.sequence,payload_sha256=excluded.payload_sha256,accepted_at=excluded.accepted_at
             WHERE excluded.sequence > source_sequences.sequence",
            params![source_id,to_i64(signed.manifest.sequence)?,verified.payload_sha256,to_i64(now_unix)?]
        )?;
        if changed != 1 {
            return Err(TrustStoreError::InvalidState);
        }
        tx.execute(
            "UPDATE revocation_snapshot_state SET last_checked_at=?1 WHERE singleton=1",
            [to_i64(now_unix)?],
        )?;
        tx.commit()?;
        Ok(verified)
    }

    /// Records an explicit local editorial decision for one exact verified payload digest.
    /// Reviewer labels are descriptive only and are not authentication evidence.
    // Review identity, decision, optional annotations, and trusted timestamp remain explicit.
    #[allow(clippy::too_many_arguments)]
    pub fn review_community_pack(
        &self,
        source_id: &str,
        pack_id: &str,
        pack_version: &str,
        payload_sha256: &str,
        decision: KnowledgeReviewDecision,
        notes: Option<&str>,
        reviewer_label: Option<&str>,
        now_unix: u64,
    ) -> Result<(), TrustStoreError> {
        if !valid_sha256(payload_sha256)
            || notes.is_some_and(|value| value.len() > 4000 || value.chars().any(char::is_control))
            || reviewer_label.is_some_and(|value| {
                value.trim().is_empty() || value.len() > 128 || value.chars().any(char::is_control)
            })
        {
            return Err(TrustStoreError::InvalidKnowledgeReview);
        }
        let mut db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed=tx.execute(
            "UPDATE knowledge_pack_versions SET review_status=?1,review_notes=?2,reviewer_label=?3,reviewed_at=?4
             WHERE source_id=?5 AND pack_id=?6 AND pack_version=?7 AND payload_sha256=?8",
            params![decision.as_str(),notes,reviewer_label,to_i64(now_unix)?,source_id,pack_id,pack_version,payload_sha256]
        )?;
        if changed != 1 {
            return Err(TrustStoreError::KnowledgePackNotFound);
        }
        tx.execute("INSERT INTO knowledge_pack_review_history(source_id,pack_id,pack_version,payload_sha256,decision,notes,reviewer_label,reviewed_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",params![source_id,pack_id,pack_version,payload_sha256,decision.as_str(),notes,reviewer_label,to_i64(now_unix)?])?;
        if decision != KnowledgeReviewDecision::Approved {
            let active:Option<(String,String)>=tx.query_row(
                "SELECT pack_version,payload_sha256 FROM knowledge_pack_active WHERE source_id=?1 AND pack_id=?2 AND pack_version=?3 AND payload_sha256=?4",
                params![source_id,pack_id,pack_version,payload_sha256],|row|Ok((row.get(0)?,row.get(1)?))
            ).optional()?;
            if let Some((active_version, active_digest)) = active {
                tx.execute("INSERT INTO knowledge_pack_activation_history(source_id,pack_id,pack_version,payload_sha256,action,occurred_at) VALUES(?1,?2,?3,?4,'deactivate',?5)",
                    params![source_id,pack_id,active_version,active_digest,to_i64(now_unix)?])?;
                tx.execute(
                    "DELETE FROM knowledge_pack_active WHERE source_id=?1 AND pack_id=?2",
                    params![source_id, pack_id],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Activates only a verified, unexpired, explicitly approved community pack.
    pub fn activate_community_pack(
        &self,
        source_id: &str,
        pack_id: &str,
        pack_version: &str,
        payload_sha256: &str,
        now_unix: u64,
        client_version: &str,
    ) -> Result<(), TrustStoreError> {
        if !valid_sha256(payload_sha256) {
            return Err(TrustStoreError::InvalidKnowledgeReview);
        }
        let mut db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let source: Option<(String, i64)> = tx
            .query_row(
                "SELECT kind,enabled FROM knowledge_sources WHERE source_id=?1",
                [source_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let (kind, enabled) = source.ok_or(TrustStoreError::KnowledgeSourceNotRegistered)?;
        if kind != "community_repository" {
            return Err(TrustStoreError::UnsupportedKnowledgeSource);
        }
        if enabled != 1 {
            return Err(TrustStoreError::KnowledgeSourceDisabled);
        }
        let row:Option<(i64,String,String,String,String)>=tx.query_row(
            "SELECT sequence,review_status,payload_json,signed_manifest_json,payload_sha256 FROM knowledge_pack_versions
             WHERE source_id=?1 AND pack_id=?2 AND pack_version=?3 AND payload_sha256=?4",
            params![source_id,pack_id,pack_version,payload_sha256],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?))
        ).optional()?;
        let (sequence, review, payload, manifest_json, digest) =
            row.ok_or(TrustStoreError::KnowledgePackNotFound)?;
        if review == "rejected" {
            return Err(TrustStoreError::KnowledgePackRejected);
        }
        if review != "approved" {
            return Err(TrustStoreError::KnowledgePackNotReviewed);
        }
        let manifest: SignedKnowledgePack =
            serde_json::from_str(&manifest_json).map_err(|_| TrustStoreError::InvalidState)?;
        if now_unix < manifest.manifest.created_at_unix
            || now_unix >= manifest.manifest.expires_at_unix
        {
            return Err(TrustStoreError::KnowledgePackExpired);
        }
        let snapshot:Option<(i64,i64,i64,i64)>=tx.query_row("SELECT sequence,issued_at,expires_at,last_checked_at FROM revocation_snapshot_state WHERE singleton=1",[],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))).optional()?;
        let (snap_seq, snap_issued, snap_expires, last_checked) =
            snapshot.ok_or(TrustStoreError::MissingSnapshot)?;
        let issued = to_u64(snap_issued)?;
        let expires = to_u64(snap_expires)?;
        if now_unix < to_u64(last_checked)? {
            return Err(TrustStoreError::ClockRollback);
        }
        if expires <= issued
            || expires - issued > 86_400
            || now_unix < issued
            || now_unix >= expires
            || now_unix - issued > 86_400
        {
            return Err(TrustStoreError::StaleSnapshot);
        }
        let _ = to_u64(snap_seq)?;
        let revoked: Option<i64> = tx
            .query_row(
                "SELECT effective_sequence FROM source_revocations WHERE source_id=?1",
                [source_id],
                |row| row.get(0),
            )
            .optional()?;
        if revoked
            .map(to_u64)
            .transpose()?
            .is_some_and(|effective| to_u64(sequence).map_or(true, |seq| seq >= effective))
        {
            return Err(TrustStoreError::KnowledgePackRevoked);
        }
        let ring = load_keyring(&tx)?;
        let verified = verify_signed_pack(
            &manifest,
            payload.as_bytes(),
            &ring,
            now_unix,
            client_version,
            None,
        )?;
        if verified.payload_sha256 != digest || verified.manifest.sequence != to_u64(sequence)? {
            return Err(TrustStoreError::InvalidState);
        }
        let current:Option<(String,String,String)>=tx.query_row("SELECT pack_version,payload_sha256,source_id FROM knowledge_pack_active WHERE source_id=?1 AND pack_id=?2",params![source_id,pack_id],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))).optional()?;
        if current
            .as_ref()
            .is_some_and(|(v, d, _)| v == pack_version && d == payload_sha256)
        {
            tx.commit()?;
            return Ok(());
        }
        if let Some((old_version, old_digest, _)) = current {
            tx.execute("INSERT INTO knowledge_pack_activation_history(source_id,pack_id,pack_version,payload_sha256,action,occurred_at) VALUES(?1,?2,?3,?4,'deactivate',?5)",params![source_id,pack_id,old_version,old_digest,to_i64(now_unix)?])?;
        }
        tx.execute("INSERT INTO knowledge_pack_active(source_id,pack_id,pack_version,payload_sha256,activated_at) VALUES(?1,?2,?3,?4,?5)
            ON CONFLICT(source_id,pack_id) DO UPDATE SET pack_version=excluded.pack_version,payload_sha256=excluded.payload_sha256,activated_at=excluded.activated_at",
            params![source_id,pack_id,pack_version,payload_sha256,to_i64(now_unix)?])?;
        tx.execute("INSERT INTO knowledge_pack_activation_history(source_id,pack_id,pack_version,payload_sha256,action,occurred_at) VALUES(?1,?2,?3,?4,'activate',?5)",params![source_id,pack_id,pack_version,payload_sha256,to_i64(now_unix)?])?;
        tx.execute(
            "UPDATE revocation_snapshot_state SET last_checked_at=?1 WHERE singleton=1",
            [to_i64(now_unix)?],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn deactivate_community_pack(
        &self,
        source_id: &str,
        pack_id: &str,
        now_unix: u64,
    ) -> Result<bool, TrustStoreError> {
        let mut db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current:Option<(String,String)>=tx.query_row("SELECT pack_version,payload_sha256 FROM knowledge_pack_active WHERE source_id=?1 AND pack_id=?2",params![source_id,pack_id],|row|Ok((row.get(0)?,row.get(1)?))).optional()?;
        let Some((version, digest)) = current else {
            tx.commit()?;
            return Ok(false);
        };
        tx.execute("INSERT INTO knowledge_pack_activation_history(source_id,pack_id,pack_version,payload_sha256,action,occurred_at) VALUES(?1,?2,?3,?4,'deactivate',?5)",params![source_id,pack_id,version,digest,to_i64(now_unix)?])?;
        tx.execute(
            "DELETE FROM knowledge_pack_active WHERE source_id=?1 AND pack_id=?2",
            params![source_id, pack_id],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Re-activates the most recently previously active version that remains reviewed and valid.
    pub fn rollback_community_pack(
        &self,
        source_id: &str,
        pack_id: &str,
        now_unix: u64,
        client_version: &str,
    ) -> Result<(), TrustStoreError> {
        let db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let current:Option<(String,String)>=db.query_row("SELECT pack_version,payload_sha256 FROM knowledge_pack_active WHERE source_id=?1 AND pack_id=?2",params![source_id,pack_id],|row|Ok((row.get(0)?,row.get(1)?))).optional()?;
        if current.is_none() {
            return Err(TrustStoreError::KnowledgePackNotFound);
        }
        let (current_version, current_digest) = current
            .as_ref()
            .ok_or(TrustStoreError::KnowledgePackNotFound)?;
        let candidate:Option<(String,String)>=db.query_row(
            "SELECT h.pack_version,h.payload_sha256 FROM knowledge_pack_activation_history h
             JOIN knowledge_pack_versions p ON p.source_id=h.source_id AND p.pack_id=h.pack_id AND p.pack_version=h.pack_version AND p.payload_sha256=h.payload_sha256
             WHERE h.source_id=?1 AND h.pack_id=?2 AND h.action IN ('activate','rollback') AND p.review_status='approved'
               AND NOT (h.pack_version=?3 AND h.payload_sha256=?4)
             ORDER BY h.id DESC",params![source_id,pack_id,current_version,current_digest],|row|Ok((row.get(0)?,row.get(1)?))
        ).optional()?;
        let (version, digest) = candidate.ok_or(TrustStoreError::KnowledgePackNotFound)?;
        drop(db);
        // Activation replaces the current pointer and records its prior version atomically.
        self.activate_community_pack(
            source_id,
            pack_id,
            &version,
            &digest,
            now_unix,
            client_version,
        )?;
        let db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        db.execute("UPDATE knowledge_pack_activation_history SET action='rollback' WHERE id=(SELECT MAX(id) FROM knowledge_pack_activation_history WHERE source_id=?1 AND pack_id=?2 AND pack_version=?3 AND payload_sha256=?4 AND action='activate')",params![source_id,pack_id,version,digest])?;
        Ok(())
    }

    /// Loads the complete active set only if every active pack still passes signature,
    /// expiry, source-revocation, source-enabled, and fresh-snapshot checks.
    pub fn active_community_packs(
        &self,
        now_unix: u64,
        client_version: &str,
    ) -> Result<Vec<KnowledgePack>, TrustStoreError> {
        let mut db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let snapshot:Option<(i64,i64,i64,i64)>=tx.query_row("SELECT sequence,issued_at,expires_at,last_checked_at FROM revocation_snapshot_state WHERE singleton=1",[],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))).optional()?;
        let (snap_seq, snap_issued, snap_expires, last_checked) =
            snapshot.ok_or(TrustStoreError::MissingSnapshot)?;
        let issued = to_u64(snap_issued)?;
        let expires = to_u64(snap_expires)?;
        if now_unix < to_u64(last_checked)? {
            return Err(TrustStoreError::ClockRollback);
        }
        if expires <= issued
            || expires - issued > 86_400
            || now_unix < issued
            || now_unix >= expires
            || now_unix - issued > 86_400
        {
            return Err(TrustStoreError::StaleSnapshot);
        }
        let _ = to_u64(snap_seq)?;
        let ring = load_keyring(&tx)?;
        let mut query=tx.prepare(
            "SELECT a.source_id,a.pack_id,a.pack_version,a.payload_sha256,p.sequence,p.payload_json,p.signed_manifest_json,p.review_status,s.display_name,s.homepage,s.enabled
             FROM knowledge_pack_active a JOIN knowledge_pack_versions p ON p.source_id=a.source_id AND p.pack_id=a.pack_id AND p.pack_version=a.pack_version AND p.payload_sha256=a.payload_sha256
             JOIN knowledge_sources s ON s.source_id=a.source_id ORDER BY a.source_id,a.pack_id"
        )?;
        let rows = query.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, Option<String>>(9)?,
                row.get::<_, i64>(10)?,
            ))
        })?;
        let records = rows.collect::<Result<Vec<_>, _>>()?;
        drop(query);
        let mut packs = Vec::with_capacity(records.len());
        for (
            source_id,
            pack_id,
            version,
            digest,
            sequence,
            payload,
            manifest_json,
            review,
            name,
            homepage,
            enabled,
        ) in records
        {
            if enabled != 1 {
                return Err(TrustStoreError::KnowledgeSourceDisabled);
            }
            if review != "approved" {
                return Err(if review == "rejected" {
                    TrustStoreError::KnowledgePackRejected
                } else {
                    TrustStoreError::KnowledgePackNotReviewed
                });
            }
            let signed: SignedKnowledgePack =
                serde_json::from_str(&manifest_json).map_err(|_| TrustStoreError::InvalidState)?;
            let revoked: Option<i64> = tx
                .query_row(
                    "SELECT effective_sequence FROM source_revocations WHERE source_id=?1",
                    [&source_id],
                    |row| row.get(0),
                )
                .optional()?;
            if revoked
                .map(to_u64)
                .transpose()?
                .is_some_and(|effective| to_u64(sequence).map_or(true, |seq| seq >= effective))
            {
                return Err(TrustStoreError::KnowledgePackRevoked);
            }
            let verified = verify_signed_pack(
                &signed,
                payload.as_bytes(),
                &ring,
                now_unix,
                client_version,
                None,
            )?;
            if verified.payload_sha256 != digest
                || verified.manifest.source_id != source_id
                || verified.manifest.pack_id != pack_id
                || verified.manifest.pack_version != version
                || verified.manifest.sequence != to_u64(sequence)?
            {
                return Err(TrustStoreError::InvalidState);
            }
            let mut pack = verified.pack;
            pack.source.kind = SourceKind::CommunityRepository;
            pack.source.display_name = name.clone();
            pack.source.homepage = homepage.clone();
            pack.source.trust = TrustLevel::CommunityReviewed;
            pack.source.validation = ValidationStatus::SignatureValid;
            let profile_source_id = pack.source.source_id.clone();
            let profile_source_version = pack.source.version.clone();
            let profile_observed_at = pack.source.updated_at_unix_ms;
            for profile in &mut pack.profiles {
                profile.source.source_id = profile_source_id.clone();
                profile.source.source_version = profile_source_version.clone();
                profile.source.observed_at_unix_ms = profile_observed_at;
                profile.source.trust = TrustLevel::CommunityReviewed;
                profile.source.validation = ValidationStatus::SignatureValid;
            }
            for package in &mut pack.packages {
                for evidence in &mut package.evidence {
                    evidence.trust = TrustLevel::CommunityReviewed;
                    evidence.validation = ValidationStatus::SignatureValid;
                }
            }
            packs.push(pack);
        }
        tx.execute(
            "UPDATE revocation_snapshot_state SET last_checked_at=?1 WHERE singleton=1",
            [to_i64(now_unix)?],
        )?;
        tx.commit()?;
        Ok(packs)
    }

    pub fn apply_rotation(&self, rotation: &KeyRotationStatement) -> Result<(), TrustStoreError> {
        let mut db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let tx = db.transaction()?;
        let updated = load_keyring(&tx)?.apply_rotation(rotation)?;
        let key = updated
            .keys()
            .find(|k| k.key_id == rotation.new_key.key_id)
            .ok_or(TrustStoreError::InvalidState)?;
        insert_key(&tx, key)?;
        tx.commit()?;
        Ok(())
    }

    pub fn apply_revocation(
        &self,
        revocation: &KeyRevocationStatement,
    ) -> Result<(), TrustStoreError> {
        let mut db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let tx = db.transaction()?;
        let updated = load_keyring(&tx)?.apply_revocation(revocation)?;
        let key = updated
            .keys()
            .find(|k| k.key_id == revocation.revoked_key_id)
            .ok_or(TrustStoreError::InvalidState)?;
        let digest = sha256(&revocation.signing_bytes()?);
        let changed = tx.execute(
            "UPDATE signing_keys SET revoked_at=?1 WHERE key_id=?2 AND revoked_at IS NULL",
            params![
                to_i64(revocation.effective_sequence)?,
                revocation.revoked_key_id
            ],
        )?;
        if changed != 1 || key.revoked_at_sequence != Some(revocation.effective_sequence) {
            return Err(TrustStoreError::InvalidState);
        }
        tx.execute("INSERT INTO revocation_log(key_id,effective_sequence,statement_digest) VALUES(?1,?2,?3)",
            params![revocation.revoked_key_id, to_i64(revocation.effective_sequence)?, digest])?;
        tx.commit()?;
        Ok(())
    }

    /// Applies a root-signed source revocation. The effective sequence is inclusive and
    /// revocations are immutable: a later statement cannot silently replace the first one.
    pub fn apply_source_revocation(
        &self,
        statement: &SourceRevocationStatement,
    ) -> Result<(), TrustStoreError> {
        let mut db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let tx = db.transaction()?;
        let ring = load_keyring(&tx)?;
        ring.verify_source_revocation(statement)?;
        let digest = sha256(&statement.signing_bytes()?);
        tx.execute(
            "INSERT INTO source_revocations(source_id,effective_sequence,root_key_id,issued_at,reason,signature_hex,statement_digest)
             VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![
                statement.source_id,
                to_i64(statement.effective_sequence)?,
                statement.root_key_id,
                to_i64(statement.issued_at_unix)?,
                statement.reason,
                statement.signature_hex,
                digest
            ]
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically verifies and applies a complete root-signed snapshot and advances its
    /// monotonic freshness checkpoint. Existing revocations are never removed.
    pub fn apply_source_revocation_snapshot(
        &self,
        snapshot: &SignedSourceRevocationSnapshot,
        now_unix: u64,
    ) -> Result<RevocationSnapshotStatus, TrustStoreError> {
        let mut db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let tx = db.transaction()?;
        let ring = load_keyring(&tx)?;
        ring.verify_source_revocation_snapshot(snapshot, now_unix)?;
        let previous: Option<(i64, i64, i64)> = tx.query_row(
            "SELECT sequence,issued_at,last_checked_at FROM revocation_snapshot_state WHERE singleton=1",
            [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        ).optional()?;
        if let Some((sequence, issued, last_checked)) = previous {
            if now_unix < to_u64(last_checked)? {
                return Err(TrustStoreError::ClockRollback);
            }
            if snapshot.sequence <= to_u64(sequence)? || snapshot.issued_at_unix <= to_u64(issued)?
            {
                return Err(TrustStoreError::SnapshotRollback);
            }
        }
        for statement in &snapshot.statements {
            let digest = sha256(&statement.signing_bytes()?);
            let existing: Option<String> = tx
                .query_row(
                    "SELECT statement_digest FROM source_revocations WHERE source_id=?1",
                    [&statement.source_id],
                    |row| row.get(0),
                )
                .optional()?;
            match existing {
                Some(existing_digest) if existing_digest == digest => continue,
                Some(_) => return Err(TrustStoreError::SnapshotConflict),
                None => {
                    tx.execute(
                        "INSERT INTO source_revocations(source_id,effective_sequence,root_key_id,issued_at,reason,signature_hex,statement_digest)
                         VALUES(?1,?2,?3,?4,?5,?6,?7)",
                        params![
                            statement.source_id,
                            to_i64(statement.effective_sequence)?,
                            statement.root_key_id,
                            to_i64(statement.issued_at_unix)?,
                            statement.reason,
                            statement.signature_hex,
                            digest
                        ]
                    )?;
                }
            }
        }
        tx.execute(
            "INSERT INTO revocation_snapshot_state(singleton,sequence,issued_at,expires_at,last_checked_at)
             VALUES(1,?1,?2,?3,?4)
             ON CONFLICT(singleton) DO UPDATE SET sequence=excluded.sequence,
               issued_at=excluded.issued_at, expires_at=excluded.expires_at,
               last_checked_at=excluded.last_checked_at",
            params![to_i64(snapshot.sequence)?, to_i64(snapshot.issued_at_unix)?, to_i64(snapshot.expires_at_unix)?, to_i64(now_unix)?]
        )?;
        tx.commit()?;
        Ok(RevocationSnapshotStatus {
            sequence: snapshot.sequence,
            issued_at_unix: snapshot.issued_at_unix,
            expires_at_unix: snapshot.expires_at_unix,
        })
    }

    /// Fails closed when no verified snapshot exists or its 24-hour validity window elapsed.
    /// Fails closed on missing/stale snapshots and records the latest observed wall clock.
    pub fn require_fresh_revocation_snapshot(
        &self,
        now_unix: u64,
    ) -> Result<RevocationSnapshotStatus, TrustStoreError> {
        let mut db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        let tx = db.transaction()?;
        let state: Option<(i64, i64, i64, i64)> = tx.query_row(
            "SELECT sequence,issued_at,expires_at,last_checked_at FROM revocation_snapshot_state WHERE singleton=1",
            [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        ).optional()?;
        let (sequence, issued, expires, last_checked) =
            state.ok_or(TrustStoreError::MissingSnapshot)?;
        let status = RevocationSnapshotStatus {
            sequence: to_u64(sequence)?,
            issued_at_unix: to_u64(issued)?,
            expires_at_unix: to_u64(expires)?,
        };
        let last_checked = to_u64(last_checked)?;
        if now_unix < last_checked {
            return Err(TrustStoreError::ClockRollback);
        }
        if status.expires_at_unix <= status.issued_at_unix
            || status.expires_at_unix - status.issued_at_unix > 86_400
            || now_unix < status.issued_at_unix
            || now_unix >= status.expires_at_unix
            || now_unix - status.issued_at_unix > 86_400
        {
            return Err(TrustStoreError::StaleSnapshot);
        }
        tx.execute(
            "UPDATE revocation_snapshot_state SET last_checked_at=?1 WHERE singleton=1",
            [to_i64(now_unix)?],
        )?;
        tx.commit()?;
        Ok(status)
    }

    /// Returns the inclusive revocation sequence for a source, if one is recorded.
    pub fn source_revocation_sequence(
        &self,
        source_id: &str,
    ) -> Result<Option<u64>, TrustStoreError> {
        let db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        db.query_row(
            "SELECT effective_sequence FROM source_revocations WHERE source_id=?1",
            [source_id],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
        .map(to_u64)
        .transpose()
    }

    pub fn highest_accepted_sequence(&self, source: &str) -> Result<Option<u64>, TrustStoreError> {
        let db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        db.query_row(
            "SELECT sequence FROM source_sequences WHERE source_id=?1",
            [source],
            |r| r.get::<_, i64>(0),
        )
        .optional()?
        .map(to_u64)
        .transpose()
    }

    pub fn public_keys(&self) -> Result<Vec<PinnedKey>, TrustStoreError> {
        let db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        read_keys(&db)
    }

    fn load_keyring(&self) -> Result<Keyring, TrustStoreError> {
        let db = self
            .connection
            .lock()
            .map_err(|_| TrustStoreError::LockPoisoned)?;
        Keyring::new(read_keys(&db)?).map_err(TrustStoreError::Verification)
    }
}

fn load_keyring(tx: &Transaction<'_>) -> Result<Keyring, TrustStoreError> {
    Keyring::new(read_keys(tx)?).map_err(TrustStoreError::Verification)
}

fn read_keys(db: &Connection) -> Result<Vec<PinnedKey>, TrustStoreError> {
    let mut q = db.prepare(
        "SELECT key_id,public_key_hex,role,valid_from,revoked_at FROM signing_keys ORDER BY key_id",
    )?;
    let rows = q.query_map([], |r| {
        let role: String = r.get(2)?;
        Ok(PinnedKey {
            key_id: r.get(0)?,
            public_key_hex: r.get(1)?,
            role: match role.as_str() {
                "root" => KeyRole::Root,
                "release" => KeyRole::Release,
                _ => return Err(rusqlite::Error::InvalidQuery),
            },
            valid_from_sequence: r
                .get::<_, i64>(3)?
                .try_into()
                .map_err(|_| rusqlite::Error::InvalidQuery)?,
            revoked_at_sequence: r
                .get::<_, Option<i64>>(4)?
                .map(|n| n.try_into().map_err(|_| rusqlite::Error::InvalidQuery))
                .transpose()?,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(TrustStoreError::from)
}

fn validate_cache_metadata(
    origin: &str,
    path: &str,
    etag: &str,
    binding: &str,
    sequence: u64,
    expires: u64,
    now: u64,
) -> Result<(), TrustStoreError> {
    if origin.len() > 2048
        || !origin.starts_with("https://")
        || origin.bytes().any(|b| b.is_ascii_control())
        || path.is_empty()
        || path.len() > 1024
        || path.starts_with('/')
        || path.split('/').any(|s| {
            s.is_empty()
                || s == "."
                || s == ".."
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
        || etag.is_empty()
        || etag.len() > MAX_CACHED_ETAG_BYTES
        || etag
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b.is_ascii_control())
        || binding.len() != 64
        || !binding
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || sequence == 0
        || expires <= now
    {
        return Err(TrustStoreError::InvalidRepositoryCache);
    }
    Ok(())
}

fn insert_key(tx: &Transaction<'_>, key: &PinnedKey) -> Result<(), TrustStoreError> {
    tx.execute("INSERT INTO signing_keys(key_id,public_key_hex,role,valid_from,revoked_at) VALUES(?1,?2,?3,?4,?5)",
        params![key.key_id,key.public_key_hex,match key.role {KeyRole::Root=>"root",KeyRole::Release=>"release"},to_i64(key.valid_from_sequence)?,key.revoked_at_sequence.map(to_i64).transpose()?])?;
    Ok(())
}
fn to_i64(n: u64) -> Result<i64, TrustStoreError> {
    i64::try_from(n).map_err(|_| TrustStoreError::InvalidState)
}
fn to_u64(n: i64) -> Result<u64, TrustStoreError> {
    u64::try_from(n).map_err(|_| TrustStoreError::InvalidState)
}
fn sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_root_anchors_must_remain_present_with_an_active_successor() {
        let expected = clean_your_phone_knowledge::production_root_keys().unwrap();
        assert!(contains_compiled_root_anchors(&expected, &expected));
        assert!(!contains_compiled_root_anchors(&[], &expected));

        let mut revoked = expected.clone();
        revoked[0].revoked_at_sequence = Some(2);
        assert!(!contains_compiled_root_anchors(&revoked, &expected));

        let mut rotated = revoked;
        rotated.push(PinnedKey {
            key_id: "rotated-root".into(),
            public_key_hex: "11".repeat(32),
            role: KeyRole::Root,
            valid_from_sequence: 2,
            revoked_at_sequence: None,
        });
        assert!(contains_compiled_root_anchors(&rotated, &expected));

        let mut substituted = expected.clone();
        substituted[0].public_key_hex = "00".repeat(32);
        assert!(!contains_compiled_root_anchors(&substituted, &expected));
    }
    use ed25519_dalek::SigningKey;

    fn root() -> PinnedKey {
        let signing = SigningKey::from_bytes(&[7; 32]);
        let hex = signing
            .verifying_key()
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        PinnedKey {
            key_id: "test-root".into(),
            public_key_hex: hex,
            role: KeyRole::Root,
            valid_from_sequence: 1,
            revoked_at_sequence: None,
        }
    }

    #[test]
    fn root_rotation_is_atomic_durable_and_lineage_rejects_database_tampering() {
        use clean_your_phone_knowledge::RootRotationStatement;
        use ed25519_dalek::Signer;

        let signing = SigningKey::from_bytes(&[7; 32]);
        let next_signing = SigningKey::from_bytes(&[8; 32]);
        let store = SqliteTrustStore::open_in_memory(vec![root()]).unwrap();
        let next_root = PinnedKey {
            key_id: "test-root-next".into(),
            public_key_hex: next_signing
                .verifying_key()
                .to_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            role: KeyRole::Root,
            valid_from_sequence: 3,
            revoked_at_sequence: None,
        };
        let mut statement = RootRotationStatement {
            old_root_key_id: "test-root".into(),
            sequence: 2,
            effective_sequence: 3,
            new_root: next_root,
            signature_hex: String::new(),
        };
        statement.signature_hex = signing
            .sign(&statement.signing_bytes().unwrap())
            .to_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();

        store.apply_root_rotation(&statement).unwrap();
        assert!(!store.apply_root_rotation_if_new(&statement).unwrap());
        let mut conflicting = statement.clone();
        conflicting.signature_hex.push('0');
        assert!(store.apply_root_rotation_if_new(&conflicting).is_err());
        let keys = store.public_keys().unwrap();
        assert_eq!(
            keys.iter()
                .find(|key| key.key_id == "test-root")
                .unwrap()
                .revoked_at_sequence,
            Some(3)
        );
        assert!(
            keys.iter()
                .any(|key| key.key_id == "test-root-next" && key.revoked_at_sequence.is_none())
        );
        store.verify_root_rotation_lineage(&[root()]).unwrap();

        let rogue = SigningKey::from_bytes(&[9; 32]);
        {
            let db = store.connection.lock().unwrap();
            db.execute(
                "INSERT INTO signing_keys(key_id,public_key_hex,role,valid_from,revoked_at) VALUES('rogue-root',?1,'root',3,NULL)",
                [rogue.verifying_key().to_bytes().iter().map(|byte| format!("{byte:02x}")).collect::<String>()],
            ).unwrap();
        }
        assert!(store.verify_root_rotation_lineage(&[root()]).is_err());
        {
            let db = store.connection.lock().unwrap();
            db.execute("DELETE FROM signing_keys WHERE key_id='rogue-root'", [])
                .unwrap();
            db.execute(
                "UPDATE root_rotation_log SET statement_json='{}' WHERE effective_sequence=3",
                [],
            )
            .unwrap();
        }
        assert!(store.verify_root_rotation_lineage(&[root()]).is_err());
    }

    #[test]
    fn signed_repository_index_is_persisted_and_replay_is_rejected() {
        use ed25519_dalek::Signer;
        let signing = SigningKey::from_bytes(&[7; 32]);
        let store = SqliteTrustStore::open_in_memory(vec![root()]).unwrap();
        let mut index = SignedKnowledgeRepositoryIndex {
            root_key_id: "test-root".into(),
            sequence: 1,
            issued_at_unix: 100,
            expires_at_unix: 900,
            entries: vec![clean_your_phone_knowledge::RepositoryIndexEntry {
                source_id: "community".into(),
                pack_id: "android-core".into(),
                pack_version: "1.0.0".into(),
                pack_sequence: 3,
                manifest_path: "manifests/android-core.json".into(),
                manifest_sha256: "b".repeat(64),
            }],
            signature_hex: String::new(),
        };
        index.signature_hex = signing
            .sign(&index.signing_bytes().unwrap())
            .to_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();

        let accepted = store.accept_repository_index(&index, 500).unwrap();
        assert_eq!(accepted.sequence, 1);
        assert_eq!(store.repository_index_status().unwrap(), Some(accepted));
        assert_eq!(
            store.confirm_cached_repository_index(&index, 500).unwrap(),
            accepted
        );
        assert!(matches!(
            store.accept_repository_index(&index, 501),
            Err(TrustStoreError::RepositoryIndexRollback)
        ));

        let mut forged = index.clone();
        forged.signature_hex = "0".repeat(128);
        forged.sequence = 2;
        assert!(matches!(
            store.accept_repository_index(&forged, 502),
            Err(TrustStoreError::Verification(_))
        ));
        assert_eq!(store.repository_index_status().unwrap(), Some(accepted));
    }

    #[test]
    fn verified_repository_response_cache_binds_etag_content_sequence_and_expiry() {
        let store = SqliteTrustStore::open_in_memory(vec![root()]).unwrap();
        let body = b"{\\\"signed\\\":true}";
        let binding = "a".repeat(64);
        store
            .store_verified_repository_response(
                "https://updates.example.org",
                "v1/index.json",
                "\\\"index-1\\\"",
                body,
                &binding,
                7,
                900,
                500,
            )
            .unwrap();
        let cached = store
            .load_verified_repository_response(
                "https://updates.example.org",
                "v1/index.json",
                "\\\"index-1\\\"",
                &binding,
                7,
                501,
            )
            .unwrap();
        assert_eq!(cached.body, body);
        assert_eq!(cached.sequence, 7);
        assert!(matches!(
            store.load_verified_repository_response(
                "https://updates.example.org",
                "v1/index.json",
                "\\\"index-1\\\"",
                &binding,
                8,
                501
            ),
            Err(TrustStoreError::InvalidCachedRepositoryResponse)
        ));
        assert!(matches!(
            store.load_cached_repository_response(
                "https://updates.example.org",
                "v1/index.json",
                "\\\"index-1\\\"",
                900
            ),
            Err(TrustStoreError::InvalidCachedRepositoryResponse)
        ));
        assert!(matches!(
            store.store_verified_repository_response(
                "https://updates.example.org",
                "../index.json",
                "\\\"index-2\\\"",
                body,
                &binding,
                8,
                900,
                500
            ),
            Err(TrustStoreError::InvalidRepositoryCache)
        ));
        {
            let db = store.connection.lock().unwrap();
            db.execute(
                "UPDATE repository_response_cache SET body=?1 WHERE relative_path='v1/index.json'",
                [b"tampered".as_slice()],
            )
            .unwrap();
        }
        assert!(matches!(
            store.load_cached_repository_response(
                "https://updates.example.org",
                "v1/index.json",
                "\\\"index-1\\\"",
                501
            ),
            Err(TrustStoreError::InvalidCachedRepositoryResponse)
        ));
    }

    #[test]
    fn migrates_schema_five_to_eight_without_replacing_roots() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE trust_meta(k TEXT PRIMARY KEY,v TEXT NOT NULL);
             CREATE TABLE signing_keys(key_id TEXT PRIMARY KEY,public_key_hex TEXT NOT NULL,role TEXT NOT NULL,valid_from INTEGER NOT NULL,revoked_at INTEGER NULL);
             CREATE TABLE source_revocations(source_id TEXT PRIMARY KEY,effective_sequence INTEGER NOT NULL,root_key_id TEXT NOT NULL,issued_at INTEGER NOT NULL,reason TEXT NOT NULL,signature_hex TEXT NOT NULL,statement_digest TEXT NOT NULL);
             CREATE TABLE revocation_snapshot_state(singleton INTEGER PRIMARY KEY,sequence INTEGER NOT NULL,issued_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,last_checked_at INTEGER NOT NULL);
             CREATE TABLE repository_index_state(singleton INTEGER PRIMARY KEY,sequence INTEGER NOT NULL,index_sha256 TEXT NOT NULL,issued_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,last_checked_at INTEGER NOT NULL);
             INSERT INTO trust_meta(k,v) VALUES('schema','5');"
        ).unwrap();
        let key = root();
        db.execute("INSERT INTO signing_keys(key_id,public_key_hex,role,valid_from,revoked_at) VALUES(?1,?2,'root',1,NULL)",params![key.key_id,key.public_key_hex]).unwrap();
        let store = SqliteTrustStore::initialize(db, Vec::new()).unwrap();
        assert_eq!(store.public_keys().unwrap(), vec![key]);
        let db = store.connection.lock().unwrap();
        let version: String = db
            .query_row("SELECT v FROM trust_meta WHERE k='schema'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(version, "8");
        let table:String=db.query_row("SELECT name FROM sqlite_master WHERE type='table' AND name='repository_response_cache'",[],|r|r.get(0)).unwrap();
        assert_eq!(table, "repository_response_cache");
        let retry_table:String=db.query_row("SELECT name FROM sqlite_master WHERE type='table' AND name='repository_refresh_state'",[],|r|r.get(0)).unwrap();
        assert_eq!(retry_table, "repository_refresh_state");
        let rotation_table: String = db
            .query_row(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='root_rotation_log'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rotation_table, "root_rotation_log");
    }

    #[test]
    fn repository_refresh_failures_use_durable_capped_backoff_and_can_be_cleared() {
        let store = SqliteTrustStore::open_in_memory(vec![root()]).unwrap();
        assert_eq!(
            store
                .repository_refresh_attempt(RepositoryRefreshKind::Index)
                .unwrap(),
            None
        );

        let first = store
            .record_repository_refresh_failure(RepositoryRefreshKind::Index, 1_000)
            .unwrap();
        assert_eq!(first.consecutive_failures, 1);
        assert_eq!(first.next_attempt_at_unix, 1_030);

        let second = store
            .record_repository_refresh_failure(RepositoryRefreshKind::Index, 1_030)
            .unwrap();
        assert_eq!(second.consecutive_failures, 2);
        assert_eq!(second.next_attempt_at_unix, 1_090);
        assert_eq!(
            store
                .repository_refresh_attempt(RepositoryRefreshKind::Index)
                .unwrap(),
            Some(second)
        );

        let mut capped = second;
        for _ in 3..=11 {
            capped = store
                .record_repository_refresh_failure(
                    RepositoryRefreshKind::Index,
                    capped.next_attempt_at_unix,
                )
                .unwrap();
        }
        assert_eq!(
            capped.next_attempt_at_unix - capped.last_attempt_at_unix,
            6 * 60 * 60
        );

        assert!(matches!(
            store.record_repository_refresh_failure(RepositoryRefreshKind::Index, 1_029),
            Err(TrustStoreError::ClockRollback)
        ));
        store
            .clear_repository_refresh_failure(RepositoryRefreshKind::Index)
            .unwrap();
        assert_eq!(
            store
                .repository_refresh_attempt(RepositoryRefreshKind::Index)
                .unwrap(),
            None
        );

        let revocations = store
            .record_repository_refresh_failure(RepositoryRefreshKind::Revocations, 2_000)
            .unwrap();
        assert_eq!(revocations.consecutive_failures, 1);
        assert_eq!(
            store
                .repository_refresh_attempt(RepositoryRefreshKind::Index)
                .unwrap(),
            None
        );
        assert!(matches!(
            store.record_repository_refresh_failure(RepositoryRefreshKind::Index, 0),
            Err(TrustStoreError::InvalidState)
        ));
    }

    #[test]
    fn initializes_and_exposes_public_roots_only() {
        let store = SqliteTrustStore::open_in_memory(vec![root()]).unwrap();
        let keys = store.public_keys().unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].role, KeyRole::Root);
    }

    #[test]
    fn verifies_and_persists_source_sequence_atomically() {
        use clean_your_phone_knowledge::{bundled_baseline, SignedPackManifest};
        use ed25519_dalek::{Signer, SigningKey};
        use sha2::{Digest, Sha256};

        let root_signing = SigningKey::from_bytes(&[7; 32]);
        let release_signing = SigningKey::from_bytes(&[8; 32]);
        let store = SqliteTrustStore::open_in_memory(vec![root()]).unwrap();
        let mut snapshot = SignedSourceRevocationSnapshot {
            root_key_id: "test-root".into(),
            sequence: 1,
            issued_at_unix: 400,
            expires_at_unix: 86_800,
            statements: Vec::new(),
            signature_hex: String::new(),
        };
        snapshot.signature_hex = root_signing
            .sign(&snapshot.signing_bytes().unwrap())
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        store
            .apply_source_revocation_snapshot(&snapshot, 500)
            .unwrap();
        let release_public = release_signing.verifying_key().to_bytes();
        let release_hex = release_public
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let mut rotation = KeyRotationStatement {
            root_key_id: "test-root".into(),
            sequence: 1,
            new_key: PinnedKey {
                key_id: "test-release".into(),
                public_key_hex: release_hex,
                role: KeyRole::Release,
                valid_from_sequence: 1,
                revoked_at_sequence: None,
            },
            signature_hex: String::new(),
        };
        rotation.signature_hex = root_signing
            .sign(&rotation.signing_bytes().unwrap())
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        store.apply_rotation(&rotation).unwrap();

        let payload = include_bytes!("../../clean-your-phone-knowledge/data/baseline.v1.json");
        let pack = bundled_baseline().unwrap();
        let manifest = SignedPackManifest {
            source_id: pack.source.source_id,
            pack_id: pack.pack_id,
            pack_version: pack.pack_version,
            sequence: 1,
            payload_sha256: Sha256::digest(payload)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            key_id: "test-release".into(),
            created_at_unix: 100,
            expires_at_unix: 1000,
            min_client_version: "0.1.0".into(),
        };
        let signature = release_signing.sign(&manifest.signing_bytes().unwrap());
        let signed = SignedKnowledgePack {
            manifest,
            signature_hex: signature
                .to_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
        };

        store
            .verify_and_accept(&signed, payload, 500, "0.1.0")
            .unwrap();
        assert_eq!(
            store.highest_accepted_sequence("bundled-baseline").unwrap(),
            Some(1)
        );
        assert!(matches!(
            store.verify_and_accept(&signed, payload, 500, "0.1.0"),
            Err(TrustStoreError::Verification(SignatureError::Rollback))
        ));

        let mut source_revocation = SourceRevocationStatement {
            root_key_id: "test-root".into(),
            source_id: "bundled-baseline".into(),
            effective_sequence: 2,
            issued_at_unix: 600,
            reason: "source compromised".into(),
            signature_hex: String::new(),
        };
        source_revocation.signature_hex = root_signing
            .sign(&source_revocation.signing_bytes().unwrap())
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        store.apply_source_revocation(&source_revocation).unwrap();

        let mut next_manifest = signed.manifest.clone();
        next_manifest.sequence = 2;
        let next_signature = release_signing.sign(&next_manifest.signing_bytes().unwrap());
        let next_signed = SignedKnowledgePack {
            manifest: next_manifest,
            signature_hex: next_signature
                .to_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
        };
        assert!(matches!(
            store.verify_and_accept(&next_signed, payload, 500, "0.1.0"),
            Err(TrustStoreError::SourceRevoked)
        ));
    }

    #[test]
    fn migrates_schema_one_without_replacing_existing_root_keys() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE trust_meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
             CREATE TABLE signing_keys(
               key_id TEXT PRIMARY KEY, public_key_hex TEXT NOT NULL,
               role TEXT NOT NULL, valid_from INTEGER NOT NULL, revoked_at INTEGER NULL);
             INSERT INTO trust_meta(k,v) VALUES('schema','1');",
        )
        .unwrap();
        let key = root();
        db.execute(
            "INSERT INTO signing_keys(key_id,public_key_hex,role,valid_from,revoked_at) VALUES(?1,?2,'root',1,NULL)",
            params![key.key_id, key.public_key_hex]
        ).unwrap();
        let store = SqliteTrustStore::initialize(db, Vec::new()).unwrap();
        assert_eq!(store.public_keys().unwrap(), vec![key]);
        assert!(
            store
                .source_revocation_sequence("bundled-baseline")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn migrates_schema_two_to_six_without_changing_trust_keys() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE trust_meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
             CREATE TABLE signing_keys(
               key_id TEXT PRIMARY KEY, public_key_hex TEXT NOT NULL,
               role TEXT NOT NULL, valid_from INTEGER NOT NULL, revoked_at INTEGER NULL);
             CREATE TABLE source_revocations(
               source_id TEXT PRIMARY KEY, effective_sequence INTEGER NOT NULL,
               root_key_id TEXT NOT NULL, issued_at INTEGER NOT NULL, reason TEXT NOT NULL,
               signature_hex TEXT NOT NULL, statement_digest TEXT NOT NULL);
             INSERT INTO trust_meta(k,v) VALUES('schema','2');",
        )
        .unwrap();
        let key = root();
        db.execute(
            "INSERT INTO signing_keys(key_id,public_key_hex,role,valid_from,revoked_at) VALUES(?1,?2,'root',1,NULL)",
            params![key.key_id, key.public_key_hex]
        ).unwrap();
        let store = SqliteTrustStore::initialize(db, Vec::new()).unwrap();
        assert_eq!(store.public_keys().unwrap(), vec![key]);
        assert!(store.repository_index_status().unwrap().is_none());
        assert!(matches!(
            store.require_fresh_revocation_snapshot(500),
            Err(TrustStoreError::MissingSnapshot)
        ));
    }

    #[test]
    fn migrates_schema_four_to_six_without_replacing_roots() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE trust_meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
             CREATE TABLE signing_keys(
               key_id TEXT PRIMARY KEY, public_key_hex TEXT NOT NULL,
               role TEXT NOT NULL, valid_from INTEGER NOT NULL, revoked_at INTEGER NULL);
             CREATE TABLE source_revocations(
               source_id TEXT PRIMARY KEY, effective_sequence INTEGER NOT NULL,
               root_key_id TEXT NOT NULL, issued_at INTEGER NOT NULL, reason TEXT NOT NULL,
               signature_hex TEXT NOT NULL, statement_digest TEXT NOT NULL);
             CREATE TABLE revocation_snapshot_state(
               singleton INTEGER PRIMARY KEY, sequence INTEGER NOT NULL,
               issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
               last_checked_at INTEGER NOT NULL);
             INSERT INTO trust_meta(k,v) VALUES('schema','4');
             INSERT INTO revocation_snapshot_state(singleton,sequence,issued_at,expires_at,last_checked_at)
               VALUES(1,2,400,86800,500);"
        ).unwrap();
        let key = root();
        db.execute(
            "INSERT INTO signing_keys(key_id,public_key_hex,role,valid_from,revoked_at) VALUES(?1,?2,'root',1,NULL)",
            params![key.key_id, key.public_key_hex]
        ).unwrap();
        let store = SqliteTrustStore::initialize(db, Vec::new()).unwrap();
        assert_eq!(store.public_keys().unwrap(), vec![key]);
        assert!(store.repository_index_status().unwrap().is_none());
    }

    #[test]
    fn migrates_schema_three_to_six_and_preserves_clock_tracking() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE trust_meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
             CREATE TABLE signing_keys(
               key_id TEXT PRIMARY KEY, public_key_hex TEXT NOT NULL,
               role TEXT NOT NULL, valid_from INTEGER NOT NULL, revoked_at INTEGER NULL);
             CREATE TABLE source_revocations(
               source_id TEXT PRIMARY KEY, effective_sequence INTEGER NOT NULL,
               root_key_id TEXT NOT NULL, issued_at INTEGER NOT NULL, reason TEXT NOT NULL,
               signature_hex TEXT NOT NULL, statement_digest TEXT NOT NULL);
             CREATE TABLE revocation_snapshot_state(
               singleton INTEGER PRIMARY KEY, sequence INTEGER NOT NULL,
               issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
             INSERT INTO trust_meta(k,v) VALUES('schema','3');
             INSERT INTO revocation_snapshot_state(singleton,sequence,issued_at,expires_at)
               VALUES(1,7,400,86800);",
        )
        .unwrap();
        let key = root();
        db.execute(
            "INSERT INTO signing_keys(key_id,public_key_hex,role,valid_from,revoked_at) VALUES(?1,?2,'root',1,NULL)",
            params![key.key_id, key.public_key_hex]
        ).unwrap();
        let store = SqliteTrustStore::initialize(db, Vec::new()).unwrap();
        assert_eq!(store.public_keys().unwrap(), vec![key]);
        assert_eq!(
            store
                .require_fresh_revocation_snapshot(500)
                .unwrap()
                .sequence,
            7
        );
        assert!(matches!(
            store.require_fresh_revocation_snapshot(499),
            Err(TrustStoreError::ClockRollback)
        ));
    }

    #[test]
    fn revocation_snapshot_is_atomic_monotonic_and_expires() {
        use ed25519_dalek::{Signer, SigningKey};
        let signing = SigningKey::from_bytes(&[7; 32]);
        let store = SqliteTrustStore::open_in_memory(vec![root()]).unwrap();
        assert!(matches!(
            store.require_fresh_revocation_snapshot(500),
            Err(TrustStoreError::MissingSnapshot)
        ));
        let mut statement = SourceRevocationStatement {
            root_key_id: "test-root".into(),
            source_id: "revoked-source".into(),
            effective_sequence: 3,
            issued_at_unix: 350,
            reason: "source compromised".into(),
            signature_hex: String::new(),
        };
        statement.signature_hex = signing
            .sign(&statement.signing_bytes().unwrap())
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut snapshot = SignedSourceRevocationSnapshot {
            root_key_id: "test-root".into(),
            sequence: 1,
            issued_at_unix: 400,
            expires_at_unix: 86_800,
            statements: vec![statement],
            signature_hex: String::new(),
        };
        snapshot.signature_hex = signing
            .sign(&snapshot.signing_bytes().unwrap())
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            store
                .apply_source_revocation_snapshot(&snapshot, 500)
                .unwrap()
                .sequence,
            1
        );
        assert_eq!(
            store
                .require_fresh_revocation_snapshot(500)
                .unwrap()
                .sequence,
            1
        );
        assert_eq!(
            store.source_revocation_sequence("revoked-source").unwrap(),
            Some(3)
        );
        assert!(matches!(
            store.require_fresh_revocation_snapshot(499),
            Err(TrustStoreError::ClockRollback)
        ));
        assert_eq!(
            store.source_revocation_sequence("revoked-source").unwrap(),
            Some(3)
        );
        assert!(matches!(
            store.apply_source_revocation_snapshot(&snapshot, 500),
            Err(TrustStoreError::SnapshotRollback)
        ));

        let mut older_timestamp = snapshot.clone();
        older_timestamp.sequence = 2;
        older_timestamp.issued_at_unix = 399;
        older_timestamp.expires_at_unix = 86_799;
        older_timestamp.signature_hex = signing
            .sign(&older_timestamp.signing_bytes().unwrap())
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(matches!(
            store.apply_source_revocation_snapshot(&older_timestamp, 500),
            Err(TrustStoreError::SnapshotRollback)
        ));

        let mut forged = snapshot.clone();
        forged.sequence = 2;
        forged.issued_at_unix = 501;
        forged.expires_at_unix = 86_901;
        forged.signature_hex = "00".repeat(64);
        assert!(matches!(
            store.apply_source_revocation_snapshot(&forged, 600),
            Err(TrustStoreError::Verification(
                SignatureError::InvalidRevocationSnapshot
            ))
        ));
        assert_eq!(
            store
                .require_fresh_revocation_snapshot(600)
                .unwrap()
                .sequence,
            1
        );
        assert!(matches!(
            store.require_fresh_revocation_snapshot(86_800),
            Err(TrustStoreError::StaleSnapshot)
        ));
    }

    #[test]
    fn persists_only_root_authorized_source_revocations() {
        use ed25519_dalek::{Signer, SigningKey};
        let root_signing = SigningKey::from_bytes(&[7; 32]);
        let store = SqliteTrustStore::open_in_memory(vec![root()]).unwrap();
        let mut statement = SourceRevocationStatement {
            root_key_id: "test-root".into(),
            source_id: "bundled-baseline".into(),
            effective_sequence: 4,
            issued_at_unix: 500,
            reason: "source data compromised".into(),
            signature_hex: String::new(),
        };
        statement.signature_hex = root_signing
            .sign(&statement.signing_bytes().unwrap())
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        store.apply_source_revocation(&statement).unwrap();
        assert_eq!(
            store
                .source_revocation_sequence("bundled-baseline")
                .unwrap(),
            Some(4)
        );
        assert!(store.apply_source_revocation(&statement).is_err());
        let mut forged = statement;
        forged.reason = "forged replacement".into();
        assert!(store.apply_source_revocation(&forged).is_err());
    }

    #[test]
    fn rejects_missing_or_duplicate_roots() {
        assert!(SqliteTrustStore::open_in_memory(Vec::new()).is_err());
        let key = root();
        assert!(SqliteTrustStore::open_in_memory(vec![key.clone(), key]).is_err());
    }
    #[test]
    fn community_source_registry_is_explicit_and_never_accepts_self_asserted_official_kind() {
        let store = SqliteTrustStore::open_in_memory(vec![root()]).unwrap();
        let source = KnowledgeSource {
            source_id: "community-fixture".into(),
            display_name: "Community Fixture".into(),
            kind: SourceKind::CommunityRepository,
            trust: TrustLevel::Unverified,
            version: "1.0.0".into(),
            validation: ValidationStatus::SchemaValid,
            updated_at_unix_ms: Some(100_000),
            homepage: Some("https://example.org/knowledge".into()),
        };
        store.register_community_source(&source, 100).unwrap();
        assert_eq!(store.knowledge_sources().unwrap().len(), 1);
        store
            .set_community_source_enabled("community-fixture", false, 101)
            .unwrap();
        assert!(!store.knowledge_sources().unwrap()[0].enabled);
        store
            .set_community_source_enabled("community-fixture", true, 102)
            .unwrap();
        assert!(store.knowledge_sources().unwrap()[0].enabled);
        let mut forged_official = source;
        forged_official.kind = SourceKind::OfficialRepository;
        assert!(matches!(
            store.register_community_source(&forged_official, 103),
            Err(TrustStoreError::UnsupportedKnowledgeSource)
        ));
    }

    #[test]
    fn community_source_registration_is_idempotent_only_for_identical_metadata() {
        let store = SqliteTrustStore::open_in_memory(vec![root()]).unwrap();
        let source = KnowledgeSource {
            source_id: "community-repeat".into(),
            display_name: "Community Repeat".into(),
            kind: SourceKind::CommunityRepository,
            trust: TrustLevel::Unverified,
            version: "1.0.0".into(),
            validation: ValidationStatus::SchemaValid,
            updated_at_unix_ms: None,
            homepage: None,
        };
        store.register_community_source(&source, 100).unwrap();
        store.register_community_source(&source, 101).unwrap();
        let mut changed = source;
        changed.display_name = "Impersonated Name".into();
        assert!(matches!(
            store.register_community_source(&changed, 102),
            Err(TrustStoreError::InvalidKnowledgeReview)
        ));
    }

    #[test]
    fn community_pack_must_be_reviewed_before_activation_and_rollback_revalidates_prior_version() {
        use clean_your_phone_knowledge::{
            SignedKnowledgePack, SignedPackManifest, SignedSourceRevocationSnapshot,
        };
        use ed25519_dalek::Signer;

        let root_signing = SigningKey::from_bytes(&[7; 32]);
        let release_signing = SigningKey::from_bytes(&[8; 32]);
        let store = SqliteTrustStore::open_in_memory(vec![root()]).unwrap();
        let release_key = PinnedKey {
            key_id: "community-release".into(),
            public_key_hex: release_signing
                .verifying_key()
                .to_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            role: KeyRole::Release,
            valid_from_sequence: 1,
            revoked_at_sequence: None,
        };
        let mut rotation = KeyRotationStatement {
            root_key_id: "test-root".into(),
            sequence: 1,
            new_key: release_key,
            signature_hex: String::new(),
        };
        rotation.signature_hex = root_signing
            .sign(&rotation.signing_bytes().unwrap())
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        store.apply_rotation(&rotation).unwrap();

        let source = KnowledgeSource {
            source_id: "community-fixture".into(),
            display_name: "Community Fixture".into(),
            kind: SourceKind::CommunityRepository,
            trust: TrustLevel::Unverified,
            version: "1.0.0".into(),
            validation: ValidationStatus::SchemaValid,
            updated_at_unix_ms: None,
            homepage: Some("https://example.org/community".into()),
        };
        store.register_community_source(&source, 100).unwrap();
        let mut snapshot = SignedSourceRevocationSnapshot {
            root_key_id: "test-root".into(),
            sequence: 1,
            issued_at_unix: 100,
            expires_at_unix: 200,
            statements: vec![],
            signature_hex: String::new(),
        };
        snapshot.signature_hex = root_signing
            .sign(&snapshot.signing_bytes().unwrap())
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        store
            .apply_source_revocation_snapshot(&snapshot, 110)
            .unwrap();

        let make_signed = |pack_version: &str, sequence: u64| {
            let mut pack = clean_your_phone_knowledge::bundled_baseline().unwrap();
            pack.source.source_id = "community-fixture".into();
            pack.source.display_name = "Payload Claimed Name".into();
            pack.source.kind = SourceKind::CommunityRepository;
            pack.source.trust = TrustLevel::Unverified;
            pack.source.validation = ValidationStatus::SchemaValid;
            pack.pack_id = "community-fixture-pack".into();
            pack.pack_version = pack_version.into();
            let bytes = serde_json::to_vec(&pack).unwrap();
            let manifest = SignedPackManifest {
                source_id: "community-fixture".into(),
                pack_id: "community-fixture-pack".into(),
                pack_version: pack_version.into(),
                sequence,
                payload_sha256: sha256(&bytes),
                key_id: "community-release".into(),
                created_at_unix: 100,
                expires_at_unix: 190,
                min_client_version: "0.1.0".into(),
            };
            let signature_hex = release_signing
                .sign(&manifest.signing_bytes().unwrap())
                .to_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            (
                SignedKnowledgePack {
                    manifest,
                    signature_hex,
                },
                bytes,
            )
        };

        let (signed_v1, payload_v1) = make_signed("1.0.0", 1);
        let verified_v1 = store
            .verify_and_store_community_pack(&signed_v1, &payload_v1, 110, "0.1.0")
            .unwrap();
        assert!(matches!(
            store.activate_community_pack(
                "community-fixture",
                "community-fixture-pack",
                "1.0.0",
                &verified_v1.payload_sha256,
                111,
                "0.1.0"
            ),
            Err(TrustStoreError::KnowledgePackNotReviewed)
        ));
        store
            .review_community_pack(
                "community-fixture",
                "community-fixture-pack",
                "1.0.0",
                &verified_v1.payload_sha256,
                KnowledgeReviewDecision::Approved,
                Some("Reviewed fixture"),
                Some("local reviewer"),
                112,
            )
            .unwrap();
        assert_eq!(
            store
                .knowledge_pack_review_history(
                    "community-fixture",
                    "community-fixture-pack",
                    "1.0.0",
                    &verified_v1.payload_sha256
                )
                .unwrap()
                .len(),
            1
        );
        store
            .activate_community_pack(
                "community-fixture",
                "community-fixture-pack",
                "1.0.0",
                &verified_v1.payload_sha256,
                113,
                "0.1.0",
            )
            .unwrap();

        let (signed_v2, payload_v2) = make_signed("1.1.0", 2);
        let verified_v2 = store
            .verify_and_store_community_pack(&signed_v2, &payload_v2, 114, "0.1.0")
            .unwrap();
        store
            .review_community_pack(
                "community-fixture",
                "community-fixture-pack",
                "1.1.0",
                &verified_v2.payload_sha256,
                KnowledgeReviewDecision::Approved,
                None,
                None,
                115,
            )
            .unwrap();
        store
            .activate_community_pack(
                "community-fixture",
                "community-fixture-pack",
                "1.1.0",
                &verified_v2.payload_sha256,
                116,
                "0.1.0",
            )
            .unwrap();
        store
            .rollback_community_pack("community-fixture", "community-fixture-pack", 117, "0.1.0")
            .unwrap();
        let activation_history = store
            .knowledge_pack_activation_history("community-fixture", "community-fixture-pack")
            .unwrap();
        assert_eq!(
            activation_history.last().unwrap().action,
            KnowledgeActivationAction::Rollback
        );
        let active = store.active_community_packs(118, "0.1.0").unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].pack_version, "1.0.0");
        assert_eq!(active[0].source.trust, TrustLevel::CommunityReviewed);

        store
            .review_community_pack(
                "community-fixture",
                "community-fixture-pack",
                "1.0.0",
                &verified_v1.payload_sha256,
                KnowledgeReviewDecision::Rejected,
                Some("Reject test"),
                Some("local reviewer"),
                119,
            )
            .unwrap();
        assert!(
            store
                .active_community_packs(120, "0.1.0")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store
                .knowledge_pack_review_history(
                    "community-fixture",
                    "community-fixture-pack",
                    "1.0.0",
                    &verified_v1.payload_sha256
                )
                .unwrap()
                .len(),
            2
        );
        store
            .review_community_pack(
                "community-fixture",
                "community-fixture-pack",
                "1.0.0",
                &verified_v1.payload_sha256,
                KnowledgeReviewDecision::Approved,
                None,
                None,
                121,
            )
            .unwrap();
        store
            .activate_community_pack(
                "community-fixture",
                "community-fixture-pack",
                "1.0.0",
                &verified_v1.payload_sha256,
                122,
                "0.1.0",
            )
            .unwrap();
        store
            .set_community_source_enabled("community-fixture", false, 123)
            .unwrap();
        assert!(
            store
                .active_community_packs(124, "0.1.0")
                .unwrap()
                .is_empty()
        );
        store
            .set_community_source_enabled("community-fixture", true, 125)
            .unwrap();
        assert!(
            store
                .active_community_packs(126, "0.1.0")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn schema_v8_migrates_to_persistent_knowledge_lifecycle_v9() {
        let root = root();
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE trust_meta(k TEXT PRIMARY KEY,v TEXT NOT NULL);
            INSERT INTO trust_meta(k,v) VALUES('schema','8');
            CREATE TABLE signing_keys(key_id TEXT PRIMARY KEY,public_key_hex TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('root','release')),valid_from INTEGER NOT NULL CHECK(valid_from>0),revoked_at INTEGER NULL);
        ").unwrap();
        db.execute("INSERT INTO signing_keys(key_id,public_key_hex,role,valid_from,revoked_at) VALUES(?1,?2,'root',?3,NULL)",
            params![root.key_id,root.public_key_hex,to_i64(root.valid_from_sequence).unwrap()]).unwrap();
        let store = SqliteTrustStore::initialize(db, vec![root]).unwrap();
        assert!(store.knowledge_sources().unwrap().is_empty());
        let source = KnowledgeSource {
            source_id: "migrated-community".into(),
            display_name: "Migrated Community".into(),
            kind: SourceKind::CommunityRepository,
            trust: TrustLevel::Unverified,
            version: "1.0.0".into(),
            validation: ValidationStatus::SchemaValid,
            updated_at_unix_ms: None,
            homepage: None,
        };
        store.register_community_source(&source, 100).unwrap();
        assert_eq!(store.knowledge_sources().unwrap().len(), 1);
    }
}
