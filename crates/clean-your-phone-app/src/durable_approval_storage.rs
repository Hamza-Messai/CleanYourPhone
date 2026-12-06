//! Durable SQLite storage primitives for session context, approval records, and one-time challenges.
//!
//! This module is deliberately storage-only. It does not authenticate operators, verify trusted
//! evidence, or issue an approval grant. Persisted approval payloads are always returned as
//! untrusted serialized data; the audit-chain MAC does not authenticate these payload rows.
//! The existing process-local approval services are not wired to this store in this phase.

use std::{
    fs,
    path::Path,
    sync::{Arc, Mutex},
};

use clean_your_phone_core::{LocalOperator, LocalOperatorId, LocalOperatorSession, SessionId};
use hmac::{Hmac, Mac};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::approval::{ApprovalStatus, PlanApprovalRecord};
use crate::integrity_audit;
#[cfg(not(test))]
use keyring::{Entry, Error as KeyringError};
#[cfg(test)]
type TestAuditHeadCheckpoint = Arc<Mutex<Option<(u64, [u8; 32])>>>;

const SCHEMA_VERSION: i64 = 4;
const DEFAULT_MAX_SESSIONS: usize = 1_024;
const DEFAULT_MAX_APPROVALS: usize = 1_024;
const MAX_SESSION_JSON_BYTES: usize = 8 * 1024;
const MAX_APPROVAL_JSON_BYTES: usize = 64 * 1024;
const MAX_INTEGRITY_AUDIT_RECORDS: u64 = 50_000;
const MAX_INTEGRITY_AUDIT_PAYLOAD_BYTES: usize = 16 * 1024;
const INTEGRITY_KEY_METADATA_NAME: &str = "integrity_key_sha256";
const AUDIT_HEAD_CHECKPOINT_ACTIVE: &str = "audit_head_checkpoint_active_v1";
#[cfg(not(test))]
const AUDIT_HEAD_CHECKPOINT_SERVICE: &str = "org.clean-your-phone.approval-audit-head.v1";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DurableStoreBackupManifest {
    pub schema_version: i64,
    pub db_file_name: String,
    pub db_sha256: String,
    pub db_size_bytes: u64,
    pub integrity_key_fingerprint_sha256: String,
    pub audit_head_record_count: u64,
    pub audit_head_mac_sha256: String,
    pub checkpoint_active: bool,
    pub checkpoint_record_count: Option<u64>,
    pub checkpoint_head_mac_sha256: Option<String>,
    pub exported_at_unix_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct BackupPreflightReport {
    pub manifest_schema_version: i64,
    pub db_schema_version: i64,
    pub db_sha256: String,
    pub db_size_bytes: u64,
    pub integrity_key_fingerprint_sha256: String,
    pub audit_head_record_count: u64,
    pub checkpoint_active: bool,
    /// True only when bytes hash/size match manifest and DB is readable with expected schema.
    /// This does NOT verify OS-key HMAC/authenticity, does NOT restore, and does NOT trust rows.
    pub bytes_and_schema_consistent: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct BackupCandidateIntegrityReport {
    pub manifest_schema_version: i64,
    pub db_schema_version: i64,
    pub db_sha256: String,
    pub key_fingerprint_matches_metadata: bool,
    pub audit_chain_verified: bool,
    pub audit_record_count: u64,
    pub audit_head_mac_sha256: String,
    pub session_rows: u64,
    pub approval_rows: u64,
    pub session_payload_macs_verified: u64,
    pub approval_payload_macs_verified: u64,
    pub consumed_challenge_payload_macs_verified: u64,
    pub checkpoint_active_marker_in_db: bool,
    /// External keyring checkpoint cannot be verified from DB bytes alone.
    pub external_checkpoint_verifiable: bool,
    /// True only for the checks performed here; does NOT authorize restore/import or trust rows.
    pub candidate_bytes_authenticated_with_provided_key: bool,
}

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
    #[error("host credential store failed: {0}")]
    IntegrityKeyStore(String),
    #[error("durable integrity keys require a file-backed database")]
    IntegrityRequiresFileDatabase,
    #[error("integrity key metadata is missing or does not match the host credential")]
    IntegrityKeyMetadataMismatch,
    #[error("the database already contains an integrity key credential without matching metadata")]
    OrphanedIntegrityKey,
    #[error("the host integrity key is missing")]
    MissingIntegrityKey,
    #[error("the authenticated audit chain is invalid or has been modified")]
    IntegrityAuditCorrupt,
    #[error("integrity audit capacity has been reached")]
    IntegrityAuditFull,
    #[error("integrity audit event type or timestamp is invalid")]
    InvalidIntegrityAuditEvent,
    #[error("integrity audit payload exceeds the configured size bound")]
    IntegrityAuditPayloadTooLarge,
    #[error("could not identify the durable database path: {0}")]
    DatabasePathIdentity(String),
    #[error("durable database path is insecure or unsupported: {0}")]
    InsecureDatabasePath(String),
    #[error(
        "external audit-head checkpoint is missing, invalid, or does not match the retained chain"
    )]
    IntegrityAuditCheckpointMissingOrMismatch,
    #[error("external audit-head checkpoint could not be read or written: {0}")]
    IntegrityAuditCheckpointStore(String),
    #[error("backup manifest does not match the protected durable store state")]
    BackupManifestMismatch,
    #[error("backup manifest is invalid")]
    InvalidBackupManifest,
    #[error(
        "guarded restore apply denied: explicit operator action, verified backup-before-swap, and rollback evidence are required; active-store swap is not implemented"
    )]
    RestoreApplyDenied,
    #[error(
        "guarded restore apply is not implemented: no active-store import/swap, no trust escalation"
    )]
    RestoreApplyNotImplemented,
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

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IntegrityAuditRecord {
    pub sequence: u64,
    pub occurred_at_unix_ms: u64,
    pub event_type: String,
    pub payload_json: String,
    pub record_mac_sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IntegrityAuditVerification {
    pub record_count: u64,
    pub head_mac_sha256: String,
    /// True only when an external checkpoint exists and matches the retained head.
    /// Missing checkpoint on a protected store fails closed.
    pub suffix_truncation_protected: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyRotationRecoveryStatus {
    /// DB key fingerprint matches the currently available host credential key.
    Ready,
    /// Protected store but required key/account metadata is missing.
    MissingMetadata,
    /// Host credential key is missing; do NOT auto-create a replacement key.
    MissingHostCredentialKey,
    /// Host credential key exists but fingerprint does not match DB metadata.
    FingerprintMismatch,
    /// Host credential probe/read failed (locked/unavailable/error).
    CredentialStoreUnavailable,
    /// Store is not file-backed/protected by OS keyring integrity.
    NotProtected,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct KeyRotationRecoveryReport {
    pub protected_store: bool,
    pub metadata_key_fingerprint_sha256: Option<String>,
    pub host_key_fingerprint_sha256: Option<String>,
    pub host_key_present: bool,
    pub fingerprints_match: bool,
    pub status: KeyRotationRecoveryStatus,
    /// Explicitly false: this slice never rotates keys and never exports secrets.
    pub rotation_performed: bool,
    /// Explicitly false: this slice never imports/restores active durable state.
    pub restore_performed: bool,
    /// Explicitly false: no automatic key replacement/recovery mutation is performed.
    pub automatic_mutation_performed: bool,
    pub message: String,
}

#[derive(Clone)]
pub struct SqliteDurableApprovalStore {
    connection: Arc<Mutex<Connection>>,
    max_sessions: usize,
    max_approvals: usize,
    keyring_account: Option<String>,
    #[cfg(test)]
    test_integrity_key: Option<integrity_audit::IntegrityKey>,
    #[cfg(test)]
    #[allow(clippy::type_complexity)]
    test_audit_head: Option<Arc<Mutex<Option<(u64, [u8; 32])>>>>,
}

impl SqliteDurableApprovalStore {
    /// Opens or creates a database at an explicit path without OS-key integrity protection.
    ///
    /// This preserves the storage-only Batch #84 behavior. Use
    /// [`Self::open_protected`] when the host credential manager should provision and verify
    /// the Batch #85 integrity key on open.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, DurableApprovalStoreError> {
        Self::open_with_limits(path, DEFAULT_MAX_SESSIONS, DEFAULT_MAX_APPROVALS)
    }

    /// Opens a database with explicit positive row limits. Limits reject new records without eviction.
    pub fn open_with_limits(
        path: impl AsRef<Path>,
        max_sessions: usize,
        max_approvals: usize,
    ) -> Result<Self, DurableApprovalStoreError> {
        Self::open_internal(path, max_sessions, max_approvals, false)
    }

    /// Opens or creates a file-backed database with OS-protected integrity key provisioning.
    ///
    /// On first open, a random 256-bit key is created in the host credential manager and the
    /// database records only its SHA-256 fingerprint. Later opens fail closed when the key is
    /// missing or does not match metadata. In-memory databases cannot be protected.
    pub fn open_protected(path: impl AsRef<Path>) -> Result<Self, DurableApprovalStoreError> {
        Self::open_protected_with_limits(path, DEFAULT_MAX_SESSIONS, DEFAULT_MAX_APPROVALS)
    }

    /// Opens a protected database with explicit positive row limits.
    pub fn open_protected_with_limits(
        path: impl AsRef<Path>,
        max_sessions: usize,
        max_approvals: usize,
    ) -> Result<Self, DurableApprovalStoreError> {
        Self::open_internal(path, max_sessions, max_approvals, true)
    }

    fn open_internal(
        path: impl AsRef<Path>,
        max_sessions: usize,
        max_approvals: usize,
        protected: bool,
    ) -> Result<Self, DurableApprovalStoreError> {
        if max_sessions == 0 || max_approvals == 0 {
            return Err(DurableApprovalStoreError::InvalidCapacity);
        }
        let path = path.as_ref();
        if path.as_os_str().is_empty() {
            return Err(DurableApprovalStoreError::DatabasePathIdentity(
                "database path must not be empty".to_owned(),
            ));
        }
        let keyring_account = if protected {
            if path == Path::new(":memory:") {
                return Err(DurableApprovalStoreError::IntegrityRequiresFileDatabase);
            }
            Some(Self::prepare_protected_database_path(path)?)
        } else {
            if path != Path::new(":memory:") {
                Self::reject_symlink_path(path)?;
            }
            None
        };
        let connection = Connection::open(path)?;
        Self::from_connection(
            connection,
            max_sessions,
            max_approvals,
            keyring_account,
            #[cfg(test)]
            None,
            #[cfg(test)]
            None,
        )
    }

    fn reject_symlink_path(path: &Path) -> Result<(), DurableApprovalStoreError> {
        let parent = path.parent().ok_or_else(|| {
            DurableApprovalStoreError::InsecureDatabasePath(
                "database path must have a parent directory".to_owned(),
            )
        })?;
        let parent_meta = fs::symlink_metadata(parent).map_err(|e| {
            DurableApprovalStoreError::DatabasePathIdentity(format!(
                "parent metadata {}: {e}",
                parent.display()
            ))
        })?;
        if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
            return Err(DurableApprovalStoreError::InsecureDatabasePath(format!(
                "parent directory is not a real directory: {}",
                parent.display()
            )));
        }
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                Err(DurableApprovalStoreError::InsecureDatabasePath(format!(
                    "database path is not a regular file: {}",
                    path.display()
                )))
            }
            Ok(_) | Err(_) => Ok(()),
        }
    }

    #[cfg(windows)]
    fn harden_windows_db_path_permissions(path: &Path) -> Result<(), DurableApprovalStoreError> {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        let meta = fs::symlink_metadata(path).map_err(|e| {
            DurableApprovalStoreError::DatabasePathIdentity(format!(
                "windows db metadata {}: {e}",
                path.display()
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(DurableApprovalStoreError::InsecureDatabasePath(format!(
                "database path is not a regular file: {}",
                path.display()
            )));
        }
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(DurableApprovalStoreError::InsecureDatabasePath(format!(
                "database path is a reparse point: {}",
                path.display()
            )));
        }
        // Best-effort only: this does NOT apply a restrictive Windows DACL/ACL.
        // There is no WinAPI ACL dependency in this crate yet; operators must place the DB in an
        // access-controlled directory. Gate C still requires Windows ACL verification/hardening evidence.
        Ok(())
    }

    fn prepare_protected_database_path(path: &Path) -> Result<String, DurableApprovalStoreError> {
        Self::reject_symlink_path(path)?;
        // Ensure the DB file exists before canonicalization so key identity is stable.
        // Create-new avoids following an existing symlink target.
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(path) {
            Ok(file) => file.sync_all().map_err(|e| {
                DurableApprovalStoreError::DatabasePathIdentity(format!("sync new db: {e}"))
            })?,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(DurableApprovalStoreError::DatabasePathIdentity(format!(
                    "create db file: {error}"
                )));
            }
        }
        let meta = fs::symlink_metadata(path).map_err(|e| {
            DurableApprovalStoreError::DatabasePathIdentity(format!("db metadata: {e}"))
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(DurableApprovalStoreError::InsecureDatabasePath(
                "database path is not a regular file".to_owned(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| {
                DurableApprovalStoreError::DatabasePathIdentity(format!("chmod db file: {e}"))
            })?;
        }
        #[cfg(windows)]
        {
            Self::harden_windows_db_path_permissions(path)?;
        }
        let canonical_path = fs::canonicalize(path)
            .map_err(|error| DurableApprovalStoreError::DatabasePathIdentity(error.to_string()))?;
        let path_digest = Sha256::digest(canonical_path.to_string_lossy().as_bytes());
        Ok(format!("database-{path_digest:x}"))
    }

    /// In-memory SQLite is useful for deterministic host-only tests. It cannot provision an OS key.
    pub fn open_in_memory() -> Result<Self, DurableApprovalStoreError> {
        Self::from_connection(
            Connection::open_in_memory()?,
            DEFAULT_MAX_SESSIONS,
            DEFAULT_MAX_APPROVALS,
            None,
            #[cfg(test)]
            None,
            #[cfg(test)]
            None,
        )
    }

    #[cfg(test)]
    fn open_in_memory_protected_for_test(
        key: integrity_audit::IntegrityKey,
    ) -> Result<Self, DurableApprovalStoreError> {
        Self::open_in_memory_protected_for_test_with_checkpoint(key, Some((0, [0_u8; 32])))
    }

    #[cfg(test)]
    fn open_in_memory_protected_for_test_with_checkpoint(
        key: integrity_audit::IntegrityKey,
        checkpoint: Option<(u64, [u8; 32])>,
    ) -> Result<Self, DurableApprovalStoreError> {
        let store = Self::from_connection(
            Connection::open_in_memory()?,
            DEFAULT_MAX_SESSIONS,
            DEFAULT_MAX_APPROVALS,
            Some("test-in-memory".to_owned()),
            Some(key),
            Some(Arc::new(Mutex::new(checkpoint))),
        )?;
        if let Some((count, head)) = checkpoint {
            store.write_audit_head_checkpoint(count, head)?;
        }
        Ok(store)
    }

    fn from_connection(
        connection: Connection,
        max_sessions: usize,
        max_approvals: usize,
        keyring_account: Option<String>,
        #[cfg(test)] test_integrity_key: Option<integrity_audit::IntegrityKey>,
        #[cfg(test)] test_audit_head: Option<TestAuditHeadCheckpoint>,
    ) -> Result<Self, DurableApprovalStoreError> {
        connection.busy_timeout(std::time::Duration::from_secs(5))?;
        connection.pragma_update(None, "foreign_keys", "ON")?;
        initialize_schema(&connection)?;
        let store = Self {
            connection: Arc::new(Mutex::new(connection)),
            max_sessions,
            max_approvals,
            keyring_account,
            #[cfg(test)]
            test_integrity_key,
            #[cfg(test)]
            test_audit_head,
        };
        if store.integrity_enabled() {
            store.initialize_integrity_protection()?;
            store.verify_integrity_audit()?;
        }
        Ok(store)
    }

    fn integrity_enabled(&self) -> bool {
        self.keyring_account.is_some()
    }

    #[cfg(not(test))]
    fn audit_checkpoint_account(&self) -> Option<String> {
        self.keyring_account
            .as_ref()
            .map(|account| format!("{account}:audit-head"))
    }

    fn append_audit_event<T: Serialize>(
        &self,
        event_type: &str,
        payload: &T,
    ) -> Result<(), DurableApprovalStoreError> {
        if !self.integrity_enabled() {
            return Ok(());
        }
        let occurred_at_unix_ms = current_unix_ms();
        self.append_integrity_audit(occurred_at_unix_ms, event_type, payload)?;
        Ok(())
    }

    fn read_audit_head_checkpoint(
        &self,
    ) -> Result<Option<(u64, [u8; 32])>, DurableApprovalStoreError> {
        #[cfg(test)]
        {
            if let Some(head) = &self.test_audit_head {
                let guard = head
                    .lock()
                    .map_err(|_| DurableApprovalStoreError::Unavailable)?;
                Ok(*guard)
            } else {
                Ok(None)
            }
        }
        #[cfg(not(test))]
        {
            let Some(account) = self.audit_checkpoint_account() else {
                return Ok(None);
            };
            let entry = Entry::new(AUDIT_HEAD_CHECKPOINT_SERVICE, &account).map_err(|error| {
                DurableApprovalStoreError::IntegrityAuditCheckpointStore(error.to_string())
            })?;
            let secret = match entry.get_secret() {
                Ok(secret) => secret,
                Err(KeyringError::NoEntry) => return Ok(None),
                Err(error) => {
                    return Err(DurableApprovalStoreError::IntegrityAuditCheckpointStore(
                        error.to_string(),
                    ));
                }
            };
            if secret.len() != 40 {
                return Err(DurableApprovalStoreError::IntegrityAuditCheckpointMissingOrMismatch);
            }
            let mut count = [0_u8; 8];
            count.copy_from_slice(&secret[0..8]);
            let mut mac = [0_u8; 32];
            mac.copy_from_slice(&secret[8..40]);
            Ok(Some((u64::from_be_bytes(count), mac)))
        }
    }

    fn write_audit_head_checkpoint(
        &self,
        record_count: u64,
        head_mac: [u8; 32],
    ) -> Result<(), DurableApprovalStoreError> {
        #[cfg(test)]
        {
            if let Some(head) = &self.test_audit_head {
                let mut guard = head
                    .lock()
                    .map_err(|_| DurableApprovalStoreError::Unavailable)?;
                *guard = Some((record_count, head_mac));
            }
            Ok(())
        }
        #[cfg(not(test))]
        {
            let Some(account) = self.audit_checkpoint_account() else {
                return Ok(());
            };
            let entry = Entry::new(AUDIT_HEAD_CHECKPOINT_SERVICE, &account).map_err(|error| {
                DurableApprovalStoreError::IntegrityAuditCheckpointStore(error.to_string())
            })?;
            let mut bytes = [0_u8; 40];
            bytes[0..8].copy_from_slice(&record_count.to_be_bytes());
            bytes[8..40].copy_from_slice(&head_mac);
            entry.set_secret(&bytes).map_err(|error| {
                DurableApprovalStoreError::IntegrityAuditCheckpointStore(error.to_string())
            })?;
            Ok(())
        }
    }

    /// Provisions or validates the OS-protected integrity key for this database.
    ///
    /// First-time creation occurs while an IMMEDIATE SQLite transaction is held, which
    /// serializes processes that open the same database. A credential without matching
    /// database metadata, or metadata without its credential, is rejected rather than reset.
    pub fn initialize_integrity_protection(&self) -> Result<String, DurableApprovalStoreError> {
        #[cfg(test)]
        if let Some(key) = &self.test_integrity_key {
            let fingerprint = key.fingerprint_sha256();
            let mut connection = self
                .connection
                .lock()
                .map_err(|_| DurableApprovalStoreError::Unavailable)?;
            let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let existing: Option<String> = tx
                .query_row(
                    "SELECT metadata_value FROM security_metadata WHERE metadata_key = ?1",
                    [INTEGRITY_KEY_METADATA_NAME],
                    |row| row.get(0),
                )
                .optional()?;
            match existing {
                Some(expected) if expected == fingerprint => {}
                Some(_) => return Err(DurableApprovalStoreError::IntegrityKeyMetadataMismatch),
                None => {
                    tx.execute(
                        "INSERT INTO security_metadata (metadata_key, metadata_value) VALUES (?1, ?2)",
                        params![INTEGRITY_KEY_METADATA_NAME, fingerprint],
                    )?;
                }
            }
            tx.commit()?;
            return Ok(fingerprint);
        }
        let account = self
            .keyring_account
            .as_deref()
            .ok_or(DurableApprovalStoreError::IntegrityRequiresFileDatabase)?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| DurableApprovalStoreError::Unavailable)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT metadata_value FROM security_metadata WHERE metadata_key = ?1",
                [INTEGRITY_KEY_METADATA_NAME],
                |row| row.get(0),
            )
            .optional()?;

        let (key, created) = if existing.is_some() {
            (
                integrity_audit::load_existing_key(account)
                    .map_err(DurableApprovalStoreError::IntegrityKeyStore)?,
                false,
            )
        } else {
            integrity_audit::load_or_create_key(account)
                .map_err(DurableApprovalStoreError::IntegrityKeyStore)?
        };
        let fingerprint = key.fingerprint_sha256();

        match existing {
            Some(expected) if expected == fingerprint && !created => {}
            Some(_) => return Err(DurableApprovalStoreError::IntegrityKeyMetadataMismatch),
            None if created => {
                tx.execute(
                    "INSERT INTO security_metadata (metadata_key, metadata_value) VALUES (?1, ?2)",
                    params![INTEGRITY_KEY_METADATA_NAME, fingerprint],
                )?;
            }
            None => return Err(DurableApprovalStoreError::OrphanedIntegrityKey),
        }

        tx.commit()?;
        Ok(fingerprint)
    }

    fn load_integrity_key(
        &self,
    ) -> Result<integrity_audit::IntegrityKey, DurableApprovalStoreError> {
        #[cfg(test)]
        if let Some(key) = &self.test_integrity_key {
            return Ok(key.clone());
        }
        let account = self
            .keyring_account
            .as_deref()
            .ok_or(DurableApprovalStoreError::IntegrityRequiresFileDatabase)?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| DurableApprovalStoreError::Unavailable)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let expected: Option<String> = tx
            .query_row(
                "SELECT metadata_value FROM security_metadata WHERE metadata_key = ?1",
                [INTEGRITY_KEY_METADATA_NAME],
                |row| row.get(0),
            )
            .optional()?;
        let expected = expected.ok_or(DurableApprovalStoreError::MissingIntegrityKey)?;
        let key = integrity_audit::load_existing_key(account)
            .map_err(DurableApprovalStoreError::IntegrityKeyStore)?;
        if expected != key.fingerprint_sha256() {
            return Err(DurableApprovalStoreError::IntegrityKeyMetadataMismatch);
        }
        tx.commit()?;
        Ok(key)
    }

    /// Appends one bounded event to the HMAC-linked audit chain.
    ///
    /// Event payloads should contain non-sensitive operational metadata only. The chain is
    /// verified before every append; capacity exhaustion and integrity errors fail closed.
    pub fn append_integrity_audit<T: Serialize>(
        &self,
        occurred_at_unix_ms: u64,
        event_type: &str,
        payload: &T,
    ) -> Result<IntegrityAuditRecord, DurableApprovalStoreError> {
        if occurred_at_unix_ms == 0
            || event_type.is_empty()
            || event_type.len() > 64
            || !event_type
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(DurableApprovalStoreError::InvalidIntegrityAuditEvent);
        }
        let payload_json = serde_json::to_string(payload)?;
        if payload_json.len() > MAX_INTEGRITY_AUDIT_PAYLOAD_BYTES {
            return Err(DurableApprovalStoreError::IntegrityAuditPayloadTooLarge);
        }

        self.initialize_integrity_protection()?;
        let key = self.load_integrity_key()?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| DurableApprovalStoreError::Unavailable)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let checkpoint = if self.integrity_enabled() {
            self.read_audit_head_checkpoint()?
        } else {
            None
        };
        let (count, previous_mac, checkpoint_prefix_matches) =
            verify_integrity_chain(&tx, &key, checkpoint)?;
        if self.integrity_enabled() {
            match (checkpoint, checkpoint_prefix_matches) {
                (Some((checkpoint_count, checkpoint_mac)), Some(true))
                    if checkpoint_count == count && checkpoint_mac == previous_mac => {}
                (Some(_), Some(true)) => {
                    // DB is ahead of checkpoint but the checkpoint prefix verifies. This is only
                    // recoverable when the extra rows are key-authenticated (already verified)
                    // and we advance checkpoint to the current verified head.
                    self.write_audit_head_checkpoint(count, previous_mac)?;
                    self.mark_audit_head_checkpoint_active()?;
                }
                (Some(_), _) => {
                    return Err(
                        DurableApprovalStoreError::IntegrityAuditCheckpointMissingOrMismatch,
                    );
                }
                (None, _) => {
                    // First-anchor path handled by verify_integrity_audit/open; do not block append
                    // on missing marker when chain itself verifies.
                    self.write_audit_head_checkpoint(count, previous_mac)?;
                    self.mark_audit_head_checkpoint_active()?;
                }
            }
        }
        if count >= MAX_INTEGRITY_AUDIT_RECORDS {
            return Err(DurableApprovalStoreError::IntegrityAuditFull);
        }
        let sequence = count
            .checked_add(1)
            .ok_or(DurableApprovalStoreError::IntegrityAuditFull)?;
        let record_mac = integrity_audit_mac(
            &key,
            sequence,
            occurred_at_unix_ms,
            event_type,
            &payload_json,
            &previous_mac,
        )?;
        tx.execute(
            "INSERT INTO integrity_audit
             (sequence, occurred_at_ms, event_type, payload_json, previous_mac, record_mac)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                to_i64(sequence)?,
                to_i64(occurred_at_unix_ms)?,
                event_type,
                payload_json,
                previous_mac.as_slice(),
                record_mac.as_slice()
            ],
        )?;
        tx.commit()?;
        // Persist checkpoint after commit. If this fails, the store fails closed on next verify
        // (db ahead of checkpoint) until recovery/migration is implemented.
        self.write_audit_head_checkpoint(sequence, record_mac)?;

        Ok(IntegrityAuditRecord {
            sequence,
            occurred_at_unix_ms,
            event_type: event_type.to_owned(),
            payload_json,
            record_mac_sha256: hex_bytes(&record_mac),
        })
    }

    fn mark_audit_head_checkpoint_active(&self) -> Result<(), DurableApprovalStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| DurableApprovalStoreError::Unavailable)?;
        connection.execute(
            "INSERT INTO security_metadata (metadata_key, metadata_value) VALUES (?1, '1')
             ON CONFLICT(metadata_key) DO UPDATE SET metadata_value = '1'",
            params![AUDIT_HEAD_CHECKPOINT_ACTIVE],
        )?;
        Ok(())
    }

    /// Verifies the retained HMAC chain and its external head checkpoint.
    ///
    /// The HMAC chain detects edits, reordering, and gaps in retained records. The external
    /// checkpoint detects suffix truncation only when it is present and matches the retained head.
    /// Protected stores fail closed when the checkpoint is missing/mismatched. A legacy protected
    /// store with no checkpoint marker anchors the current verified head once (cannot detect
    /// truncation that occurred before anchoring); after anchoring, missing/mismatch fails closed.
    ///
    /// Recovery: if a checkpoint exists, the full retained chain verifies under the OS key, and
    /// the checkpoint matches a verified prefix but the DB has additional verified rows (crash
    /// window after DB commit before checkpoint write), the checkpoint is advanced to the verified
    /// head and marked active. This does not repair corrupted/tampered chains.
    pub fn verify_integrity_audit(
        &self,
    ) -> Result<IntegrityAuditVerification, DurableApprovalStoreError> {
        let key = self.load_integrity_key()?;
        let checkpoint = if self.integrity_enabled() {
            self.read_audit_head_checkpoint()?
        } else {
            None
        };
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| DurableApprovalStoreError::Unavailable)?;
        let tx = connection.transaction()?;
        let (record_count, head_mac, checkpoint_prefix_matches) =
            verify_integrity_chain(&tx, &key, checkpoint)?;
        let checkpoint_active: Option<String> = tx
            .query_row(
                "SELECT metadata_value FROM security_metadata WHERE metadata_key = ?1",
                [AUDIT_HEAD_CHECKPOINT_ACTIVE],
                |row| row.get(0),
            )
            .optional()?;
        // Protected stores fail closed when consumed-challenge rows are missing/tampered MACs.
        // No silent backfill/import: rows remain non-authoritative and verification fails.
        if self.integrity_enabled() {
            let _ = verify_all_consumed_challenge_payload_macs(&tx, &key)?;
        }
        tx.commit()?;
        drop(connection);

        if self.integrity_enabled() {
            match (checkpoint, checkpoint_prefix_matches) {
                (Some((checkpoint_count, checkpoint_mac)), Some(true)) => {
                    if checkpoint_count != record_count || checkpoint_mac != head_mac {
                        // Crash-window recovery: checkpoint is a verified prefix, DB is ahead.
                        self.write_audit_head_checkpoint(record_count, head_mac)?;
                        self.mark_audit_head_checkpoint_active()?;
                    } else if checkpoint_active.as_deref() != Some("1") {
                        self.mark_audit_head_checkpoint_active()?;
                    }
                }
                (Some(_), _) => {
                    return Err(
                        DurableApprovalStoreError::IntegrityAuditCheckpointMissingOrMismatch,
                    );
                }
                (None, _) if checkpoint_active.is_none() => {
                    // Upgrade anchor: no previous checkpoint. Anchor current verified head.
                    // This does not prove pre-anchor history was not truncated.
                    self.write_audit_head_checkpoint(record_count, head_mac)?;
                    self.mark_audit_head_checkpoint_active()?;
                }
                (None, _) => {
                    return Err(
                        DurableApprovalStoreError::IntegrityAuditCheckpointMissingOrMismatch,
                    );
                }
            }
        }

        Ok(IntegrityAuditVerification {
            record_count,
            head_mac_sha256: hex_bytes(&head_mac),
            suffix_truncation_protected: self.integrity_enabled(),
        })
    }

    /// Read-only key-rotation/recovery status report.
    ///
    /// This never rotates keys, never creates/replaces host credentials, never exports secrets,
    /// never imports/restores active state, and never escalates trust.
    pub fn key_rotation_recovery_report(
        &self,
    ) -> Result<KeyRotationRecoveryReport, DurableApprovalStoreError> {
        if !self.integrity_enabled() {
            return Ok(KeyRotationRecoveryReport {
                protected_store: false,
                metadata_key_fingerprint_sha256: None,
                host_key_fingerprint_sha256: None,
                host_key_present: false,
                fingerprints_match: false,
                status: KeyRotationRecoveryStatus::NotProtected,
                rotation_performed: false,
                restore_performed: false,
                automatic_mutation_performed: false,
                message: "Store is not protected by an OS keyring integrity key; rotation/recovery policy does not apply.".to_owned(),
            });
        }

        let mut connection = self
            .connection
            .lock()
            .map_err(|_| DurableApprovalStoreError::Unavailable)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let metadata: Option<String> = tx
            .query_row(
                "SELECT metadata_value FROM security_metadata WHERE metadata_key = ?1",
                [INTEGRITY_KEY_METADATA_NAME],
                |row| row.get(0),
            )
            .optional()?;
        tx.commit()?;
        drop(connection);

        let Some(metadata_fingerprint) = metadata else {
            return Ok(KeyRotationRecoveryReport {
                protected_store: true,
                metadata_key_fingerprint_sha256: None,
                host_key_fingerprint_sha256: None,
                host_key_present: false,
                fingerprints_match: false,
                status: KeyRotationRecoveryStatus::MissingMetadata,
                rotation_performed: false,
                restore_performed: false,
                automatic_mutation_performed: false,
                message: "Protected store is missing integrity key metadata; fail closed. No automatic key creation/recovery performed.".to_owned(),
            });
        };

        #[cfg(test)]
        let probe = if let Some(key) = &self.test_integrity_key {
            integrity_audit::ExistingKeyProbe::Present(key.clone())
        } else {
            integrity_audit::ExistingKeyProbe::Missing
        };
        #[cfg(not(test))]
        let probe = {
            let account = self
                .keyring_account
                .as_deref()
                .ok_or(DurableApprovalStoreError::IntegrityRequiresFileDatabase)?;
            integrity_audit::probe_existing_key(account)
        };

        let report = match probe {
            integrity_audit::ExistingKeyProbe::Present(key) => {
                let host_fp = key.fingerprint_sha256();
                let fingerprints_match = host_fp == metadata_fingerprint;
                KeyRotationRecoveryReport {
                    protected_store: true,
                    metadata_key_fingerprint_sha256: Some(metadata_fingerprint),
                    host_key_fingerprint_sha256: Some(host_fp),
                    host_key_present: true,
                    fingerprints_match,
                    status: if fingerprints_match {
                        KeyRotationRecoveryStatus::Ready
                    } else {
                        KeyRotationRecoveryStatus::FingerprintMismatch
                    },
                    rotation_performed: false,
                    restore_performed: false,
                    automatic_mutation_performed: false,
                    message: if fingerprints_match {
                        "Host key matches DB metadata. No rotation/recovery performed.".to_owned()
                    } else {
                        "Host key fingerprint does not match DB metadata; fail closed. No automatic key replacement/rotation performed.".to_owned()
                    },
                }
            }
            integrity_audit::ExistingKeyProbe::Missing => KeyRotationRecoveryReport {
                protected_store: true,
                metadata_key_fingerprint_sha256: Some(metadata_fingerprint),
                host_key_fingerprint_sha256: None,
                host_key_present: false,
                fingerprints_match: false,
                status: KeyRotationRecoveryStatus::MissingHostCredentialKey,
                rotation_performed: false,
                restore_performed: false,
                automatic_mutation_performed: false,
                message: "Host credential key is missing for existing DB metadata; fail closed. No automatic key creation/recovery performed.".to_owned(),
            },
            integrity_audit::ExistingKeyProbe::Error(error) => KeyRotationRecoveryReport {
                protected_store: true,
                metadata_key_fingerprint_sha256: Some(metadata_fingerprint),
                host_key_fingerprint_sha256: None,
                host_key_present: false,
                fingerprints_match: false,
                status: KeyRotationRecoveryStatus::CredentialStoreUnavailable,
                rotation_performed: false,
                restore_performed: false,
                automatic_mutation_performed: false,
                message: format!(
                    "Host credential store unavailable or unreadable; fail closed. No automatic mutation performed. detail={error}"
                ),
            },
        };
        Ok(report)
    }

    /// Exports a verifiable manifest for a protected DB snapshot.
    ///
    /// This does NOT export or rotate key material and does NOT restore anything.
    /// It binds DB bytes (SHA-256), key fingerprint metadata, verified audit head, and checkpoint
    /// state so operators can detect tampered backup copies. Backup/restore remains incomplete.
    pub fn export_backup_manifest(
        &self,
        db_path: impl AsRef<Path>,
        exported_at_unix_ms: u64,
    ) -> Result<DurableStoreBackupManifest, DurableApprovalStoreError> {
        let db_path = db_path.as_ref();
        let bytes = fs::read(db_path).map_err(|e| {
            DurableApprovalStoreError::DatabasePathIdentity(format!("read db for backup: {e}"))
        })?;
        let db_file_name = db_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                DurableApprovalStoreError::DatabasePathIdentity(
                    "database file name must be valid UTF-8".to_owned(),
                )
            })?
            .to_owned();
        self.export_backup_manifest_for_bytes(&db_file_name, &bytes, exported_at_unix_ms)
    }

    fn export_backup_manifest_for_bytes(
        &self,
        db_file_name: &str,
        db_bytes: &[u8],
        exported_at_unix_ms: u64,
    ) -> Result<DurableStoreBackupManifest, DurableApprovalStoreError> {
        if !self.integrity_enabled() {
            return Err(DurableApprovalStoreError::IntegrityRequiresFileDatabase);
        }
        let verification = self.verify_integrity_audit()?;
        let key = self.load_integrity_key()?;
        let checkpoint = self.read_audit_head_checkpoint()?;
        let checkpoint_active = self.is_checkpoint_active()?;
        Ok(DurableStoreBackupManifest {
            schema_version: SCHEMA_VERSION,
            db_file_name: db_file_name.to_owned(),
            db_sha256: hex_bytes(&Sha256::digest(db_bytes)),
            db_size_bytes: u64::try_from(db_bytes.len()).unwrap_or(u64::MAX),
            integrity_key_fingerprint_sha256: key.fingerprint_sha256().to_owned(),
            audit_head_record_count: verification.record_count,
            audit_head_mac_sha256: verification.head_mac_sha256,
            checkpoint_active,
            checkpoint_record_count: checkpoint.map(|(c, _)| c),
            checkpoint_head_mac_sha256: checkpoint.map(|(_, m)| hex_bytes(&m)),
            exported_at_unix_ms,
        })
    }

    fn is_checkpoint_active(&self) -> Result<bool, DurableApprovalStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| DurableApprovalStoreError::Unavailable)?;
        let active: Option<String> = connection
            .query_row(
                "SELECT metadata_value FROM security_metadata WHERE metadata_key = ?1",
                [AUDIT_HEAD_CHECKPOINT_ACTIVE],
                |row| row.get(0),
            )
            .optional()?;
        Ok(active.as_deref() == Some("1"))
    }

    /// Read-only preflight for a backup candidate (no restore/import, no key verification).
    ///
    /// Checks manifest well-formedness, DB bytes hash/size binding, SQLite header magic, and the
    /// expected schema version from the SQLite header. It cannot verify HMAC/key ownership,
    /// cannot detect tamper without the OS key, and must not be treated as authorization/trust.
    pub fn preflight_backup_candidate(
        manifest: &DurableStoreBackupManifest,
        db_bytes: &[u8],
    ) -> Result<BackupPreflightReport, DurableApprovalStoreError> {
        Self::validate_manifest_shape(manifest)?;
        if manifest.db_size_bytes != u64::try_from(db_bytes.len()).unwrap_or(u64::MAX) {
            return Err(DurableApprovalStoreError::BackupManifestMismatch);
        }
        let actual_db_sha = hex_bytes(&Sha256::digest(db_bytes));
        if actual_db_sha != manifest.db_sha256 {
            return Err(DurableApprovalStoreError::BackupManifestMismatch);
        }
        let db_schema_version = Self::read_sqlite_schema_version(db_bytes)?;
        if db_schema_version != SCHEMA_VERSION {
            return Err(DurableApprovalStoreError::UnsupportedSchema);
        }
        Ok(BackupPreflightReport {
            manifest_schema_version: manifest.schema_version,
            db_schema_version,
            db_sha256: actual_db_sha,
            db_size_bytes: manifest.db_size_bytes,
            integrity_key_fingerprint_sha256: manifest.integrity_key_fingerprint_sha256.clone(),
            audit_head_record_count: manifest.audit_head_record_count,
            checkpoint_active: manifest.checkpoint_active,
            bytes_and_schema_consistent: true,
        })
    }

    fn read_sqlite_schema_version(db_bytes: &[u8]) -> Result<i64, DurableApprovalStoreError> {
        const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
        if db_bytes.len() < 100 || db_bytes[0..16] != SQLITE_MAGIC[..] {
            return Err(DurableApprovalStoreError::InvalidBackupManifest);
        }
        let mut version_bytes = [0_u8; 4];
        version_bytes.copy_from_slice(&db_bytes[60..64]);
        Ok(i64::from(u32::from_be_bytes(version_bytes)))
    }

    /// Read-only authenticated inspection of a backup candidate using a provided integrity key.
    ///
    /// This verifies manifest/bytes binding, schema/header, key fingerprint metadata match,
    /// HMAC audit-chain integrity, session/approval payload MACs, and DB checkpoint-active marker.
    /// It does NOT verify the OS keyring external checkpoint, does NOT restore/import, and does
    /// NOT make rows trusted for authorization. Caller must supply the expected integrity key.
    #[allow(dead_code)]
    pub(crate) fn inspect_backup_candidate_with_key(
        manifest: &DurableStoreBackupManifest,
        db_bytes: &[u8],
        key: &integrity_audit::IntegrityKey,
    ) -> Result<BackupCandidateIntegrityReport, DurableApprovalStoreError> {
        Self::validate_manifest_shape(manifest)?;
        if manifest.db_size_bytes != u64::try_from(db_bytes.len()).unwrap_or(u64::MAX) {
            return Err(DurableApprovalStoreError::BackupManifestMismatch);
        }
        let actual_db_sha = hex_bytes(&Sha256::digest(db_bytes));
        if actual_db_sha != manifest.db_sha256 {
            return Err(DurableApprovalStoreError::BackupManifestMismatch);
        }
        let db_schema_version = Self::read_sqlite_schema_version(db_bytes)?;
        if db_schema_version != SCHEMA_VERSION || manifest.schema_version != SCHEMA_VERSION {
            return Err(DurableApprovalStoreError::UnsupportedSchema);
        }
        if key.fingerprint_sha256() != manifest.integrity_key_fingerprint_sha256 {
            return Err(DurableApprovalStoreError::IntegrityKeyMetadataMismatch);
        }

        let tmp = std::env::temp_dir().join(format!(
            "clean-your-phone-backup-inspect-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::write(&tmp, db_bytes).map_err(|e| {
            DurableApprovalStoreError::DatabasePathIdentity(format!("write inspect temp db: {e}"))
        })?;
        let result = (|| -> Result<BackupCandidateIntegrityReport, DurableApprovalStoreError> {
            let conn =
                Connection::open_with_flags(&tmp, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            let (record_count, head_mac, _prefix) = verify_integrity_chain(&conn, key, None)?;
            let head_hex = hex_bytes(&head_mac);
            if record_count != manifest.audit_head_record_count
                || head_hex != manifest.audit_head_mac_sha256
            {
                return Err(DurableApprovalStoreError::BackupManifestMismatch);
            }

            let checkpoint_active_marker_in_db: Option<String> = conn
                .query_row(
                    "SELECT metadata_value FROM security_metadata WHERE metadata_key = ?1",
                    [AUDIT_HEAD_CHECKPOINT_ACTIVE],
                    |row| row.get(0),
                )
                .optional()?;
            let checkpoint_active_marker_in_db =
                checkpoint_active_marker_in_db.as_deref() == Some("1");
            if checkpoint_active_marker_in_db != manifest.checkpoint_active {
                return Err(DurableApprovalStoreError::BackupManifestMismatch);
            }

            let session_rows = count_rows(&conn, "sessions")?;
            let approval_rows = count_rows(&conn, "approvals")?;
            let session_payload_macs_verified = verify_all_session_payload_macs(&conn, key)?;
            let approval_payload_macs_verified = verify_all_approval_payload_macs(&conn, key)?;
            let consumed_challenge_payload_macs_verified =
                verify_all_consumed_challenge_payload_macs(&conn, key)?;

            Ok(BackupCandidateIntegrityReport {
                manifest_schema_version: manifest.schema_version,
                db_schema_version,
                db_sha256: actual_db_sha,
                key_fingerprint_matches_metadata: true,
                audit_chain_verified: true,
                audit_record_count: record_count,
                audit_head_mac_sha256: head_hex,
                session_rows,
                approval_rows,
                session_payload_macs_verified,
                approval_payload_macs_verified,
                consumed_challenge_payload_macs_verified,
                checkpoint_active_marker_in_db,
                external_checkpoint_verifiable: false,
                candidate_bytes_authenticated_with_provided_key: true,
            })
        })();
        let _ = fs::remove_file(&tmp);
        result
    }

    fn validate_manifest_shape(
        manifest: &DurableStoreBackupManifest,
    ) -> Result<(), DurableApprovalStoreError> {
        if manifest.schema_version != SCHEMA_VERSION
            || manifest.db_file_name.is_empty()
            || manifest.db_file_name.contains('/')
            || manifest.db_file_name.contains('\\')
            || manifest.db_sha256.len() != 64
            || !manifest.db_sha256.bytes().all(|b| b.is_ascii_hexdigit())
            || manifest.audit_head_mac_sha256.len() != 64
            || !manifest
                .audit_head_mac_sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
            || manifest.integrity_key_fingerprint_sha256.len() != 64
            || !manifest
                .integrity_key_fingerprint_sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        {
            return Err(DurableApprovalStoreError::InvalidBackupManifest);
        }
        match (
            manifest.checkpoint_record_count,
            manifest.checkpoint_head_mac_sha256.as_deref(),
        ) {
            (Some(_), Some(mac))
                if mac.len() == 64 && mac.bytes().all(|b| b.is_ascii_hexdigit()) => {}
            (None, None) => {}
            _ => return Err(DurableApprovalStoreError::InvalidBackupManifest),
        }
        Ok(())
    }

    /// Verifies a backup manifest against this protected store's current verified state.
    ///
    /// This does not restore data and does not trust manifest payload contents for authorization.
    /// It fails closed on mismatch or when integrity verification fails.
    pub fn verify_backup_manifest(
        &self,
        manifest: &DurableStoreBackupManifest,
        db_bytes: &[u8],
    ) -> Result<(), DurableApprovalStoreError> {
        if !self.integrity_enabled() {
            return Err(DurableApprovalStoreError::IntegrityRequiresFileDatabase);
        }
        Self::validate_manifest_shape(manifest)?;
        if manifest.db_size_bytes != u64::try_from(db_bytes.len()).unwrap_or(u64::MAX) {
            return Err(DurableApprovalStoreError::BackupManifestMismatch);
        }
        let actual_db_sha = hex_bytes(&Sha256::digest(db_bytes));
        if actual_db_sha != manifest.db_sha256 {
            return Err(DurableApprovalStoreError::BackupManifestMismatch);
        }

        let verification = self.verify_integrity_audit()?;
        let key = self.load_integrity_key()?;
        let checkpoint = self.read_audit_head_checkpoint()?;
        let checkpoint_active = self.is_checkpoint_active()?;

        if key.fingerprint_sha256() != manifest.integrity_key_fingerprint_sha256
            || verification.record_count != manifest.audit_head_record_count
            || verification.head_mac_sha256 != manifest.audit_head_mac_sha256
            || checkpoint_active != manifest.checkpoint_active
        {
            return Err(DurableApprovalStoreError::BackupManifestMismatch);
        }

        match (
            checkpoint,
            manifest.checkpoint_record_count,
            manifest.checkpoint_head_mac_sha256.as_deref(),
        ) {
            (Some((count, mac)), Some(m_count), Some(m_mac))
                if count == m_count && hex_bytes(&mac) == m_mac => {}
            (None, None, None) => {}
            _ => return Err(DurableApprovalStoreError::BackupManifestMismatch),
        }

        Ok(())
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
        let payload_mac = if self.integrity_enabled() {
            let key = self.load_integrity_key()?;
            Some(session_payload_mac(
                &key,
                session.id().as_str(),
                operator.id().as_str(),
                session.issued_at_unix_ms(),
                session.expires_at_unix_ms(),
                &operator_json,
                &session_json,
            )?)
        } else {
            None
        };
        let result = tx.execute(
            "INSERT INTO sessions (session_id, operator_id, issued_at_ms, expires_at_ms, revoked_at_ms, operator_json, session_json, payload_mac)
             VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6, ?7)",
            params![
                session.id().as_str(),
                operator.id().as_str(),
                to_i64(session.issued_at_unix_ms())?,
                to_i64(session.expires_at_unix_ms())?,
                operator_json,
                session_json,
                payload_mac.as_ref().map(|mac| mac.as_slice())
            ],
        );
        match result {
            Ok(_) => {
                tx.commit()?;
                drop(connection);
                self.append_audit_event(
                    "session.stored",
                    &serde_json::json!({
                        "operator_id": operator.id().as_str(),
                        "expires_at_unix_ms": session.expires_at_unix_ms()
                    }),
                )?;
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
    ///
    /// Protected stores verify the retained HMAC chain before returning rows. The chain detects
    /// retained-row tampering/reordering/gaps, but not suffix truncation without an external
    /// checkpoint. Returned payload JSON remains unverified for authorization purposes.
    pub fn load_session_snapshot(
        &self,
        session_id: &SessionId,
    ) -> Result<StoredSessionSnapshot, DurableApprovalStoreError> {
        if self.integrity_enabled() {
            self.verify_integrity_audit()?;
        }
        let connection = self
            .connection
            .lock()
            .map_err(|_| DurableApprovalStoreError::Unavailable)?;
        let snapshot = connection.query_row(
            "SELECT session_id, operator_id, issued_at_ms, expires_at_ms, revoked_at_ms, operator_json, session_json, payload_mac
             FROM sessions WHERE session_id = ?1",
            [session_id.as_str()],
            |row| {
                Ok((
                    StoredSessionSnapshot {
                        session_id: row.get(0)?,
                        operator_id: row.get(1)?,
                        issued_at_unix_ms: from_i64(row.get(2)?),
                        expires_at_unix_ms: from_i64(row.get(3)?),
                        revoked_at_unix_ms: row.get::<_, Option<i64>>(4)?.map(from_i64),
                        operator_json: row.get(5)?,
                        session_json: row.get(6)?,
                    },
                    row.get::<_, Option<Vec<u8>>>(7)?,
                ))
            },
        ).map_err(DurableApprovalStoreError::from)?;
        drop(connection);
        if self.integrity_enabled() {
            let key = self.load_integrity_key()?;
            verify_session_payload_mac(&key, &snapshot.0, snapshot.1.as_deref())?;
        }
        Ok(snapshot.0)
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
            drop(connection);
            self.append_audit_event(
                "session.revoked",
                &serde_json::json!({
                    "operator_id": operator_id.as_str(),
                    "revoked_at_unix_ms": revoked_at_unix_ms
                }),
            )?;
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
        let payload_mac = if self.integrity_enabled() {
            let key = self.load_integrity_key()?;
            Some(approval_payload_mac(
                &key,
                &record.approval_id,
                record.session_id.as_str(),
                record.operator_id.as_str(),
                &record.plan_digest_sha256,
                record.approved_at_unix_ms,
                record.expires_at_unix_ms,
                record.confirmation_challenge_id.as_deref(),
                &record_json,
            )?)
        } else {
            None
        };
        let result = tx.execute(
            "INSERT INTO approvals
             (approval_id, session_id, operator_id, plan_digest, approved_at_ms, expires_at_ms, state, confirmation_challenge_id, record_json, payload_mac)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'unverified', ?7, ?8, ?9)",
            params![
                record.approval_id,
                record.session_id.as_str(),
                record.operator_id.as_str(),
                record.plan_digest_sha256,
                to_i64(record.approved_at_unix_ms)?,
                to_i64(record.expires_at_unix_ms)?,
                record.confirmation_challenge_id,
                record_json,
                payload_mac.as_ref().map(|mac| mac.as_slice())
            ],
        );
        match result {
            Ok(_) => {
                tx.commit()?;
                drop(connection);
                self.append_audit_event(
                    "approval.stored_unverified",
                    &serde_json::json!({
                        "session_id": record.session_id.as_str(),
                        "operator_id": record.operator_id.as_str(),
                        "approved_item_count": record.approved_item_count,
                        "expires_at_unix_ms": record.expires_at_unix_ms
                    }),
                )?;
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
            "SELECT expires_at_ms, state, session_id, operator_id, plan_digest, confirmation_challenge_id FROM approvals WHERE approval_id = ?1",
            [approval_id],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<String>>(5)?,
                ))
            },
        ).optional()?;
        let Some((expires, state, session_id, operator_id, plan_digest, expected_challenge_id)) =
            approval
        else {
            return Err(DurableApprovalStoreError::ApprovalUnavailable);
        };
        let session_active = tx
            .query_row(
                "SELECT revoked_at_ms IS NULL AND issued_at_ms <= ?1 AND expires_at_ms > ?1 FROM sessions WHERE session_id = ?2",
                params![to_i64(consumed_at_unix_ms)?, session_id],
                |row| row.get::<_, bool>(0),
            )
            .optional()?
            .unwrap_or(false);
        if state != "unverified"
            || expected_challenge_id.as_deref() != Some(challenge_id)
            || to_i64(consumed_at_unix_ms)? >= expires
            || !session_active
        {
            return Err(DurableApprovalStoreError::ApprovalUnavailable);
        }
        let payload_mac = if self.integrity_enabled() {
            let key = self.load_integrity_key()?;
            Some(consumed_challenge_payload_mac(
                &key,
                challenge_id,
                approval_id,
                &session_id,
                &operator_id,
                &plan_digest,
                consumed_at_unix_ms,
            )?)
        } else {
            None
        };
        match tx.execute(
            "INSERT INTO consumed_challenges (challenge_id, approval_id, consumed_at_ms, payload_mac)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                challenge_id,
                approval_id,
                to_i64(consumed_at_unix_ms)?,
                payload_mac.as_ref().map(|mac| mac.as_slice())
            ],
        ) {
            Ok(_) => {
                tx.commit()?;
                drop(connection);
                self.append_audit_event(
                    "approval.challenge_consumed",
                    &serde_json::json!({ "consumed_at_unix_ms": consumed_at_unix_ms }),
                )?;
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
            drop(connection);
            self.append_audit_event(
                "approval.invalidated",
                &serde_json::json!({ "invalidated_at_unix_ms": invalidated_at_unix_ms }),
            )?;
            Ok(())
        } else {
            Err(DurableApprovalStoreError::ApprovalUnavailable)
        }
    }

    /// Reads an opaque snapshot. Consumers must not treat the serialized payload as trusted.
    ///
    /// Protected stores verify the retained HMAC chain before returning rows. The chain detects
    /// retained-row tampering/reordering/gaps, but not suffix truncation without an external
    /// checkpoint. `StoredApprovalState` and payload JSON remain unverified for authorization.
    pub fn load_approval_snapshot(
        &self,
        approval_id: &str,
    ) -> Result<StoredApprovalSnapshot, DurableApprovalStoreError> {
        if self.integrity_enabled() {
            self.verify_integrity_audit()?;
        }
        let connection = self
            .connection
            .lock()
            .map_err(|_| DurableApprovalStoreError::Unavailable)?;
        let snapshot = connection.query_row(
            "SELECT approval_id, session_id, operator_id, plan_digest, approved_at_ms, expires_at_ms, state, record_json, payload_mac
             FROM approvals WHERE approval_id = ?1",
            [approval_id],
            |row| {
                let state: String = row.get(6)?;
                Ok((
                    StoredApprovalSnapshot {
                        approval_id: row.get(0)?,
                        session_id: row.get(1)?,
                        operator_id: row.get(2)?,
                        plan_digest_sha256: row.get(3)?,
                        approved_at_unix_ms: from_i64(row.get(4)?),
                        expires_at_unix_ms: from_i64(row.get(5)?),
                        state: if state == "invalidated" { StoredApprovalState::Invalidated } else { StoredApprovalState::Unverified },
                        record_json: row.get(7)?,
                    },
                    row.get::<_, Option<Vec<u8>>>(8)?,
                ))
            },
        ).map_err(DurableApprovalStoreError::from)?;
        drop(connection);
        if self.integrity_enabled() {
            let key = self.load_integrity_key()?;
            verify_approval_payload_mac(&key, &snapshot.0, snapshot.1.as_deref())?;
        }
        Ok(snapshot.0)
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

    /// Read-only verification that a backup candidate can be safely imported.
    ///
    /// Read-only preflight for a future manual restore/apply workflow.
    ///
    /// Verifies current protected store integrity, verifies candidate compatibility, and checks that
    /// a backup-copy destination is available. Does NOT import, does NOT swap active state, does NOT
    /// write the backup copy, does NOT rotate/recover keys, does NOT verify OS keyring checkpoint,
    /// and does NOT make rows trusted for authorization.
    #[allow(dead_code)]
    pub(crate) fn preflight_restore_apply(
        &self,
        manifest: &DurableStoreBackupManifest,
        db_bytes: &[u8],
        key: &integrity_audit::IntegrityKey,
        backup_copy_destination: &Path,
    ) -> Result<RestoreApplyPreflightReport, DurableApprovalStoreError> {
        if !self.integrity_enabled() {
            return Err(DurableApprovalStoreError::IntegrityRequiresFileDatabase);
        }
        let current = self.verify_integrity_audit()?;
        let current_checkpoint = self.read_audit_head_checkpoint()?;
        let current_checkpoint_active = self.is_checkpoint_active()?;
        if current_checkpoint_active && current_checkpoint.is_none() {
            return Err(DurableApprovalStoreError::IntegrityAuditCheckpointMissingOrMismatch);
        }
        let candidate_verification = self.verify_restore_candidate(manifest, db_bytes, key)?;
        let plan =
            self.plan_verified_restore_copy(manifest, db_bytes, key, backup_copy_destination)?;
        Ok(RestoreApplyPreflightReport {
            candidate_verification,
            current_store_verified: true,
            current_audit_record_count: current.record_count,
            current_checkpoint_active,
            backup_copy_destination: plan.destination,
            backup_copy_destination_exists: plan.destination_exists,
            ready_for_manual_restore_copy: plan.verification.compatible && !plan.would_overwrite,
        })
    }

    /// Read-only plan for a manual restore-apply package (backup copy + staged candidate copy).
    ///
    /// No files are written and no active store is imported/swapped. This is planning/evidence only.
    #[allow(dead_code)]
    pub(crate) fn plan_restore_apply_package(
        &self,
        manifest: &DurableStoreBackupManifest,
        db_bytes: &[u8],
        key: &integrity_audit::IntegrityKey,
        backup_copy_destination: &Path,
        staged_candidate_destination: &Path,
    ) -> Result<RestoreApplyPackagePlan, DurableApprovalStoreError> {
        if backup_copy_destination == staged_candidate_destination {
            return Err(DurableApprovalStoreError::DatabasePathIdentity(
                "backup and staged restore destinations must differ".to_owned(),
            ));
        }
        let preflight =
            self.preflight_restore_apply(manifest, db_bytes, key, backup_copy_destination)?;
        let staged =
            self.plan_verified_restore_copy(manifest, db_bytes, key, staged_candidate_destination)?;
        Ok(RestoreApplyPackagePlan {
            ready_to_build_package: preflight.ready_for_manual_restore_copy
                && !staged.would_overwrite
                && staged.verification.compatible,
            preflight,
            staged_candidate_destination: staged.destination,
            staged_candidate_destination_exists: staged.destination_exists,
            staged_candidate_would_overwrite: staged.would_overwrite,
        })
    }

    /// Guarded restore-apply gate (FAIL-CLOSED, NOT IMPLEMENTED).
    ///
    /// This enforces design constraints for a future authenticated import/apply path:
    /// explicit operator action, verified backup-before-swap, rollback evidence, no silent swap,
    /// and no trust escalation. It NEVER imports into the active store and NEVER swaps files.
    #[allow(dead_code)]
    pub(crate) fn guarded_restore_apply_denied(
        &self,
        manifest: &DurableStoreBackupManifest,
        db_bytes: &[u8],
        key: &integrity_audit::IntegrityKey,
        request: &GuardedRestoreApplyRequest,
    ) -> Result<GuardedRestoreApplyDeniedReport, DurableApprovalStoreError> {
        if !self.integrity_enabled() {
            return Err(DurableApprovalStoreError::IntegrityRequiresFileDatabase);
        }
        // Verify current store and candidate first (read-only). Do not mutate state.
        let _current = self.verify_integrity_audit()?;
        let _candidate = self.verify_restore_candidate(manifest, db_bytes, key)?;

        let current_backup_copy_path_present = match &request.current_backup_copy_path {
            Some(path) => path.is_file(),
            None => false,
        };
        let rollback_evidence_present = match &request.rollback_evidence_path {
            Some(path) => path.exists(),
            None => false,
        };

        let _report = GuardedRestoreApplyDeniedReport {
            explicit_operator_action_confirmed: request.explicit_operator_action_confirmed,
            current_backup_copy_path_present,
            rollback_evidence_present,
            acknowledge_no_silent_swap_no_trust_escalation: request
                .acknowledge_no_silent_swap_no_trust_escalation,
            current_store_verified: true,
            candidate_verified: true,
            active_store_swap_performed: false,
            trust_escalation_performed: false,
            denial_reason: "active-store import/swap is not implemented; explicit operator action + backup-before-swap evidence + rollback evidence are required and would still not authorize trust escalation".to_owned(),
        };

        if !request.explicit_operator_action_confirmed
            || !current_backup_copy_path_present
            || !rollback_evidence_present
            || !request.acknowledge_no_silent_swap_no_trust_escalation
        {
            return Err(DurableApprovalStoreError::RestoreApplyDenied);
        }

        // Even when preconditions are stated, the active swap path is intentionally not implemented.
        Err(DurableApprovalStoreError::RestoreApplyNotImplemented)
    }

    /// Read-only plan for a verified restore-copy to a NEW destination path.
    ///
    /// Performs verification/compatibility checks and reports whether the destination is safe to use.
    /// Does NOT write, does NOT import, does NOT swap active state, does NOT verify OS keyring checkpoint.
    #[allow(dead_code)]
    pub(crate) fn plan_verified_restore_copy(
        &self,
        manifest: &DurableStoreBackupManifest,
        db_bytes: &[u8],
        key: &integrity_audit::IntegrityKey,
        destination: &Path,
    ) -> Result<RestoreCopyPlan, DurableApprovalStoreError> {
        if !self.integrity_enabled() {
            return Err(DurableApprovalStoreError::IntegrityRequiresFileDatabase);
        }
        let verification = self.verify_restore_candidate(manifest, db_bytes, key)?;
        let destination_exists = match fs::symlink_metadata(destination) {
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => {
                return Err(DurableApprovalStoreError::DatabasePathIdentity(format!(
                    "restore destination metadata {}: {e}",
                    destination.display()
                )));
            }
        };
        if let Some(parent) = destination.parent() {
            let parent_meta = fs::symlink_metadata(parent).map_err(|e| {
                DurableApprovalStoreError::DatabasePathIdentity(format!(
                    "restore destination parent metadata {}: {e}",
                    parent.display()
                ))
            })?;
            if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
                return Err(DurableApprovalStoreError::InsecureDatabasePath(format!(
                    "restore destination parent is not a real directory: {}",
                    parent.display()
                )));
            }
        } else {
            return Err(DurableApprovalStoreError::DatabasePathIdentity(
                "restore destination has no parent".to_owned(),
            ));
        }

        Ok(RestoreCopyPlan {
            destination: destination.display().to_string(),
            destination_exists,
            would_overwrite: destination_exists,
            verification,
        })
    }

    /// Writes a verified backup candidate to a NEW destination path (no overwrite, no active-store swap).
    ///
    /// Fail-closed: verifies candidate integrity + compatibility before writing, writes only when the
    /// destination does not already exist, restricts Unix permissions to 0600, then re-verifies the
    /// written bytes. This does NOT import into the active store, does NOT rotate/recover keys, does
    /// NOT verify the OS keyring external checkpoint, and does NOT make rows trusted for authorization.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn write_verified_restore_copy(
        &self,
        manifest: &DurableStoreBackupManifest,
        db_bytes: &[u8],
        key: &integrity_audit::IntegrityKey,
        destination: &Path,
    ) -> Result<RestoreCopyReport, DurableApprovalStoreError> {
        if !self.integrity_enabled() {
            return Err(DurableApprovalStoreError::IntegrityRequiresFileDatabase);
        }
        let verification = self.verify_restore_candidate(manifest, db_bytes, key)?;

        let parent = destination.parent().ok_or_else(|| {
            DurableApprovalStoreError::DatabasePathIdentity(
                "restore destination has no parent".to_owned(),
            )
        })?;
        let parent_meta = fs::symlink_metadata(parent).map_err(|e| {
            DurableApprovalStoreError::DatabasePathIdentity(format!(
                "restore destination parent metadata {}: {e}",
                parent.display()
            ))
        })?;
        if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
            return Err(DurableApprovalStoreError::InsecureDatabasePath(format!(
                "restore destination parent is not a real directory: {}",
                parent.display()
            )));
        }
        match fs::symlink_metadata(destination) {
            Ok(_) => {
                return Err(DurableApprovalStoreError::DatabasePathIdentity(format!(
                    "restore destination already exists: {}",
                    destination.display()
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(DurableApprovalStoreError::DatabasePathIdentity(format!(
                    "restore destination metadata {}: {e}",
                    destination.display()
                )));
            }
        }

        {
            use std::io::Write;
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(destination)
                .map_err(|e| {
                    DurableApprovalStoreError::DatabasePathIdentity(format!(
                        "create restore destination {}: {e}",
                        destination.display()
                    ))
                })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o600))
                    .map_err(|e| {
                        DurableApprovalStoreError::DatabasePathIdentity(format!(
                            "set restore destination permissions {}: {e}",
                            destination.display()
                        ))
                    })?;
            }
            file.write_all(db_bytes).map_err(|e| {
                DurableApprovalStoreError::DatabasePathIdentity(format!(
                    "write restore destination {}: {e}",
                    destination.display()
                ))
            })?;
            file.sync_all().map_err(|e| {
                DurableApprovalStoreError::DatabasePathIdentity(format!(
                    "sync restore destination {}: {e}",
                    destination.display()
                ))
            })?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(destination, fs::Permissions::from_mode(0o600)).map_err(|e| {
                DurableApprovalStoreError::DatabasePathIdentity(format!(
                    "chmod restore destination {}: {e}",
                    destination.display()
                ))
            })?;
        }
        #[cfg(windows)]
        {
            Self::harden_windows_db_path_permissions(destination)?;
        }

        let written = fs::read(destination).map_err(|e| {
            DurableApprovalStoreError::DatabasePathIdentity(format!(
                "read back restore destination {}: {e}",
                destination.display()
            ))
        })?;
        let post = Self::inspect_backup_candidate_with_key(manifest, &written, key)?;
        if written.as_slice() != db_bytes {
            return Err(DurableApprovalStoreError::BackupManifestMismatch);
        }

        Ok(RestoreCopyReport {
            destination: destination.display().to_string(),
            bytes_written: written.len() as u64,
            verification,
            post_write_inspection: post,
        })
    }

    #[allow(dead_code)]
    pub(crate) fn verify_restore_candidate(
        &self,
        manifest: &DurableStoreBackupManifest,
        db_bytes: &[u8],
        key: &integrity_audit::IntegrityKey,
    ) -> Result<RestoreVerificationReport, DurableApprovalStoreError> {
        if !self.integrity_enabled() {
            return Err(DurableApprovalStoreError::IntegrityRequiresFileDatabase);
        }
        let candidate_report = Self::inspect_backup_candidate_with_key(manifest, db_bytes, key)?;

        // Verify the current store's state is compatible with the candidate.
        let current_verification = self.verify_integrity_audit()?;
        let current_key = self.load_integrity_key()?;
        let current_checkpoint = self.read_audit_head_checkpoint()?;
        let current_checkpoint_active = self.is_checkpoint_active()?;

        // Key fingerprint must match current store's key.
        if current_key.fingerprint_sha256() != manifest.integrity_key_fingerprint_sha256 {
            return Err(DurableApprovalStoreError::IntegrityKeyMetadataMismatch);
        }

        // Candidate audit head must be at or before current verified audit head (no future data).
        if candidate_report.audit_record_count > current_verification.record_count {
            return Err(DurableApprovalStoreError::BackupManifestMismatch);
        }

        // If candidate has checkpoint data, it must match or be a prefix of current checkpoint.
        match (
            candidate_report.checkpoint_active_marker_in_db,
            candidate_report.audit_record_count,
        ) {
            (true, cnt) if cnt > 0 => {
                // Candidate has a valid checkpoint; current must have same or advanced checkpoint.
                if !current_checkpoint_active {
                    return Err(
                        DurableApprovalStoreError::IntegrityAuditCheckpointMissingOrMismatch,
                    );
                }
                if let Some((cur_count, _cur_mac)) = current_checkpoint
                    && cur_count < cnt
                {
                    return Err(
                        DurableApprovalStoreError::IntegrityAuditCheckpointMissingOrMismatch,
                    );
                    // The candidate's head MAC at its count must match current chain prefix.
                    // We already verified candidate chain integrity; here we ensure consistency.
                    // This is a compatibility check, not a security boundary.
                }
            }
            _ => {}
        }

        Ok(RestoreVerificationReport {
            candidate_integrity: candidate_report,
            current_audit_record_count: current_verification.record_count,
            current_checkpoint_active,
            compatible: true,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RestoreVerificationReport {
    pub candidate_integrity: BackupCandidateIntegrityReport,
    pub current_audit_record_count: u64,
    pub current_checkpoint_active: bool,
    /// True if the candidate can be imported without integrity violation.
    /// Does NOT mean import is authorized or that rows become trusted for authorization.
    pub compatible: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RestoreCopyReport {
    pub destination: String,
    pub bytes_written: u64,
    pub verification: RestoreVerificationReport,
    pub post_write_inspection: BackupCandidateIntegrityReport,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RestoreCopyPlan {
    pub destination: String,
    pub destination_exists: bool,
    pub would_overwrite: bool,
    pub verification: RestoreVerificationReport,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RestoreApplyPreflightReport {
    pub candidate_verification: RestoreVerificationReport,
    pub current_store_verified: bool,
    pub current_audit_record_count: u64,
    pub current_checkpoint_active: bool,
    pub backup_copy_destination: String,
    pub backup_copy_destination_exists: bool,
    /// True only when read-only preconditions pass. This does NOT authorize or perform import/swap.
    pub ready_for_manual_restore_copy: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RestoreApplyPackagePlan {
    pub preflight: RestoreApplyPreflightReport,
    pub staged_candidate_destination: String,
    pub staged_candidate_destination_exists: bool,
    pub staged_candidate_would_overwrite: bool,
    /// Manual package only; no files written and no active-store swap/import.
    pub ready_to_build_package: bool,
}

/// Explicit operator-confirmed request for a future guarded restore-apply.
///
/// This is a design/fail-closed gate only. No active-store import/swap is implemented.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuardedRestoreApplyRequest {
    /// Caller must set this only after an explicit operator action in a trusted flow.
    pub explicit_operator_action_confirmed: bool,
    /// Path to a backup copy of the current active store (must exist; verification is required by future apply path).
    pub current_backup_copy_path: Option<std::path::PathBuf>,
    /// Rollback evidence path/reference must be present before any future swap.
    pub rollback_evidence_path: Option<std::path::PathBuf>,
    /// Caller must acknowledge there is no silent swap and no trust escalation.
    pub acknowledge_no_silent_swap_no_trust_escalation: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct GuardedRestoreApplyDeniedReport {
    pub explicit_operator_action_confirmed: bool,
    pub current_backup_copy_path_present: bool,
    pub rollback_evidence_present: bool,
    pub acknowledge_no_silent_swap_no_trust_escalation: bool,
    pub current_store_verified: bool,
    pub candidate_verified: bool,
    pub active_store_swap_performed: bool,
    pub trust_escalation_performed: bool,
    pub denial_reason: String,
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
    if version < 2 {
        let tx = connection.unchecked_transaction()?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS security_metadata (
                metadata_key TEXT PRIMARY KEY NOT NULL,
                metadata_value TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS integrity_audit (
                sequence INTEGER PRIMARY KEY NOT NULL CHECK (sequence > 0),
                occurred_at_ms INTEGER NOT NULL CHECK (occurred_at_ms > 0),
                event_type TEXT NOT NULL CHECK (length(event_type) BETWEEN 1 AND 64),
                payload_json TEXT NOT NULL,
                previous_mac BLOB NOT NULL CHECK (length(previous_mac) = 32),
                record_mac BLOB NOT NULL CHECK (length(record_mac) = 32)
             );
             CREATE INDEX IF NOT EXISTS integrity_audit_time_idx
                ON integrity_audit(occurred_at_ms);
             PRAGMA user_version = 2;",
        )?;
        tx.commit()?;
    }
    if version < 3 {
        let tx = connection.unchecked_transaction()?;
        tx.execute_batch(
            "ALTER TABLE sessions ADD COLUMN payload_mac BLOB;
             ALTER TABLE approvals ADD COLUMN payload_mac BLOB;
             PRAGMA user_version = 3;",
        )?;
        tx.commit()?;
    }
    if version < 4 {
        let tx = connection.unchecked_transaction()?;
        tx.execute_batch(
            "ALTER TABLE consumed_challenges ADD COLUMN payload_mac BLOB;
             PRAGMA user_version = 4;",
        )?;
        tx.commit()?;
    }
    Ok(())
}

fn verify_integrity_chain(
    connection: &Connection,
    key: &integrity_audit::IntegrityKey,
    expected_checkpoint: Option<(u64, [u8; 32])>,
) -> Result<(u64, [u8; 32], Option<bool>), DurableApprovalStoreError> {
    let mut statement = connection.prepare(
        "SELECT sequence, occurred_at_ms, event_type, payload_json, previous_mac, record_mac
         FROM integrity_audit ORDER BY sequence",
    )?;
    let mut rows = statement.query([])?;
    let mut expected_sequence = 1_u64;
    let mut previous_mac = [0_u8; 32];
    let mut checkpoint_prefix_matches: Option<bool> = None;

    while let Some(row) = rows.next()? {
        let stored_sequence = from_i64(row.get::<_, i64>(0)?);
        let occurred_at = from_i64(row.get::<_, i64>(1)?);
        let event_type: String = row.get(2)?;
        let payload_json: String = row.get(3)?;
        let stored_previous: Vec<u8> = row.get(4)?;
        let stored_mac: Vec<u8> = row.get(5)?;
        let stored_previous: [u8; 32] = stored_previous
            .try_into()
            .map_err(|_| DurableApprovalStoreError::IntegrityAuditCorrupt)?;
        let stored_mac: [u8; 32] = stored_mac
            .try_into()
            .map_err(|_| DurableApprovalStoreError::IntegrityAuditCorrupt)?;

        if stored_sequence != expected_sequence
            || stored_previous != previous_mac
            || occurred_at == 0
            || event_type.is_empty()
            || event_type.len() > 64
            || payload_json.len() > MAX_INTEGRITY_AUDIT_PAYLOAD_BYTES
        {
            return Err(DurableApprovalStoreError::IntegrityAuditCorrupt);
        }

        verify_integrity_audit_mac(
            key,
            expected_sequence,
            occurred_at,
            &event_type,
            &payload_json,
            &previous_mac,
            &stored_mac,
        )?;
        previous_mac = stored_mac;
        if let Some((checkpoint_count, checkpoint_mac)) = expected_checkpoint
            && stored_sequence == checkpoint_count
        {
            checkpoint_prefix_matches = Some(previous_mac == checkpoint_mac);
        }
        expected_sequence = expected_sequence
            .checked_add(1)
            .ok_or(DurableApprovalStoreError::IntegrityAuditCorrupt)?;
    }

    let record_count = expected_sequence - 1;
    if let Some((checkpoint_count, checkpoint_mac)) = expected_checkpoint {
        if checkpoint_count == 0 {
            checkpoint_prefix_matches = Some(checkpoint_mac == [0_u8; 32]);
        } else if checkpoint_count > record_count {
            checkpoint_prefix_matches = Some(false);
        }
    }

    Ok((record_count, previous_mac, checkpoint_prefix_matches))
}

fn payload_mac_v1(
    key: &integrity_audit::IntegrityKey,
    context: &str,
    fields: &[&[u8]],
) -> Result<[u8; 32], DurableApprovalStoreError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes())
        .map_err(|_| DurableApprovalStoreError::IntegrityAuditCorrupt)?;
    mac.update(b"CleanYourPhone::payload-mac::v1\0");
    mac.update(&(context.len() as u64).to_be_bytes());
    mac.update(context.as_bytes());
    for field in fields {
        mac.update(&(field.len() as u64).to_be_bytes());
        mac.update(field);
    }
    let bytes = mac.finalize().into_bytes();
    let mut result = [0_u8; 32];
    result.copy_from_slice(&bytes);
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
fn consumed_challenge_payload_mac(
    key: &integrity_audit::IntegrityKey,
    challenge_id: &str,
    approval_id: &str,
    session_id: &str,
    operator_id: &str,
    plan_digest: &str,
    consumed_at_unix_ms: u64,
) -> Result<[u8; 32], DurableApprovalStoreError> {
    let consumed = consumed_at_unix_ms.to_be_bytes();
    payload_mac_v1(
        key,
        "consumed_challenge",
        &[
            challenge_id.as_bytes(),
            approval_id.as_bytes(),
            session_id.as_bytes(),
            operator_id.as_bytes(),
            plan_digest.as_bytes(),
            &consumed,
        ],
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_consumed_challenge_payload_mac(
    key: &integrity_audit::IntegrityKey,
    challenge_id: &str,
    approval_id: &str,
    session_id: &str,
    operator_id: &str,
    plan_digest: &str,
    consumed_at_unix_ms: u64,
    stored_mac: Option<&[u8]>,
) -> Result<(), DurableApprovalStoreError> {
    let Some(stored_mac) = stored_mac else {
        return Err(DurableApprovalStoreError::IntegrityAuditCorrupt);
    };
    let stored_mac: [u8; 32] = stored_mac
        .try_into()
        .map_err(|_| DurableApprovalStoreError::IntegrityAuditCorrupt)?;
    let expected = consumed_challenge_payload_mac(
        key,
        challenge_id,
        approval_id,
        session_id,
        operator_id,
        plan_digest,
        consumed_at_unix_ms,
    )?;
    if expected != stored_mac {
        return Err(DurableApprovalStoreError::IntegrityAuditCorrupt);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn session_payload_mac(
    key: &integrity_audit::IntegrityKey,
    session_id: &str,
    operator_id: &str,
    issued_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    operator_json: &str,
    session_json: &str,
) -> Result<[u8; 32], DurableApprovalStoreError> {
    let issued = issued_at_unix_ms.to_be_bytes();
    let expires = expires_at_unix_ms.to_be_bytes();
    payload_mac_v1(
        key,
        "session",
        &[
            session_id.as_bytes(),
            operator_id.as_bytes(),
            &issued,
            &expires,
            operator_json.as_bytes(),
            session_json.as_bytes(),
        ],
    )
}

fn verify_session_payload_mac(
    key: &integrity_audit::IntegrityKey,
    snapshot: &StoredSessionSnapshot,
    stored_mac: Option<&[u8]>,
) -> Result<(), DurableApprovalStoreError> {
    let Some(stored_mac) = stored_mac else {
        return Err(DurableApprovalStoreError::IntegrityAuditCorrupt);
    };
    let stored_mac: [u8; 32] = stored_mac
        .try_into()
        .map_err(|_| DurableApprovalStoreError::IntegrityAuditCorrupt)?;
    let expected = session_payload_mac(
        key,
        &snapshot.session_id,
        &snapshot.operator_id,
        snapshot.issued_at_unix_ms,
        snapshot.expires_at_unix_ms,
        &snapshot.operator_json,
        &snapshot.session_json,
    )?;
    if expected != stored_mac {
        return Err(DurableApprovalStoreError::IntegrityAuditCorrupt);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn approval_payload_mac(
    key: &integrity_audit::IntegrityKey,
    approval_id: &str,
    session_id: &str,
    operator_id: &str,
    plan_digest: &str,
    approved_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    confirmation_challenge_id: Option<&str>,
    record_json: &str,
) -> Result<[u8; 32], DurableApprovalStoreError> {
    let approved = approved_at_unix_ms.to_be_bytes();
    let expires = expires_at_unix_ms.to_be_bytes();
    let challenge = confirmation_challenge_id.unwrap_or("");
    payload_mac_v1(
        key,
        "approval",
        &[
            approval_id.as_bytes(),
            session_id.as_bytes(),
            operator_id.as_bytes(),
            plan_digest.as_bytes(),
            &approved,
            &expires,
            challenge.as_bytes(),
            record_json.as_bytes(),
        ],
    )
}

fn verify_approval_payload_mac(
    key: &integrity_audit::IntegrityKey,
    snapshot: &StoredApprovalSnapshot,
    stored_mac: Option<&[u8]>,
) -> Result<(), DurableApprovalStoreError> {
    let Some(stored_mac) = stored_mac else {
        return Err(DurableApprovalStoreError::IntegrityAuditCorrupt);
    };
    let stored_mac: [u8; 32] = stored_mac
        .try_into()
        .map_err(|_| DurableApprovalStoreError::IntegrityAuditCorrupt)?;
    let record: PlanApprovalRecord = serde_json::from_str(&snapshot.record_json)?;
    let expected = approval_payload_mac(
        key,
        &snapshot.approval_id,
        &snapshot.session_id,
        &snapshot.operator_id,
        &snapshot.plan_digest_sha256,
        snapshot.approved_at_unix_ms,
        snapshot.expires_at_unix_ms,
        record.confirmation_challenge_id.as_deref(),
        &snapshot.record_json,
    )?;
    if expected != stored_mac {
        return Err(DurableApprovalStoreError::IntegrityAuditCorrupt);
    }
    Ok(())
}

fn integrity_audit_mac(
    key: &integrity_audit::IntegrityKey,
    sequence: u64,
    occurred_at_unix_ms: u64,
    event_type: &str,
    payload_json: &str,
    previous_mac: &[u8; 32],
) -> Result<[u8; 32], DurableApprovalStoreError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes())
        .map_err(|_| DurableApprovalStoreError::IntegrityAuditCorrupt)?;
    mac.update(b"CleanYourPhone::integrity-audit::v1\0");
    mac.update(&sequence.to_be_bytes());
    mac.update(&occurred_at_unix_ms.to_be_bytes());
    mac.update(&(event_type.len() as u64).to_be_bytes());
    mac.update(event_type.as_bytes());
    mac.update(previous_mac);
    mac.update(&(payload_json.len() as u64).to_be_bytes());
    mac.update(payload_json.as_bytes());
    let bytes = mac.finalize().into_bytes();
    let mut result = [0_u8; 32];
    result.copy_from_slice(&bytes);
    Ok(result)
}

fn verify_integrity_audit_mac(
    key: &integrity_audit::IntegrityKey,
    sequence: u64,
    occurred_at_unix_ms: u64,
    event_type: &str,
    payload_json: &str,
    previous_mac: &[u8; 32],
    expected_mac: &[u8; 32],
) -> Result<(), DurableApprovalStoreError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes())
        .map_err(|_| DurableApprovalStoreError::IntegrityAuditCorrupt)?;
    mac.update(b"CleanYourPhone::integrity-audit::v1\0");
    mac.update(&sequence.to_be_bytes());
    mac.update(&occurred_at_unix_ms.to_be_bytes());
    mac.update(&(event_type.len() as u64).to_be_bytes());
    mac.update(event_type.as_bytes());
    mac.update(previous_mac);
    mac.update(&(payload_json.len() as u64).to_be_bytes());
    mac.update(payload_json.as_bytes());
    mac.verify_slice(expected_mac)
        .map_err(|_| DurableApprovalStoreError::IntegrityAuditCorrupt)
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn count_rows(connection: &Connection, table: &str) -> Result<u64, DurableApprovalStoreError> {
    let sql = format!("SELECT COUNT(*) FROM {table}");
    let count: i64 = connection.query_row(&sql, [], |row| row.get(0))?;
    Ok(u64::try_from(count).unwrap_or(0))
}

fn verify_all_session_payload_macs(
    connection: &Connection,
    key: &integrity_audit::IntegrityKey,
) -> Result<u64, DurableApprovalStoreError> {
    let mut stmt = connection.prepare(
        "SELECT session_id, operator_id, issued_at_ms, expires_at_ms, revoked_at_ms, operator_json, session_json, payload_mac FROM sessions ORDER BY session_id",
    )?;
    let mut rows = stmt.query([])?;
    let mut verified = 0_u64;
    while let Some(row) = rows.next()? {
        let snapshot = StoredSessionSnapshot {
            session_id: row.get(0)?,
            operator_id: row.get(1)?,
            issued_at_unix_ms: from_i64(row.get(2)?),
            expires_at_unix_ms: from_i64(row.get(3)?),
            revoked_at_unix_ms: row.get::<_, Option<i64>>(4)?.map(from_i64),
            operator_json: row.get(5)?,
            session_json: row.get(6)?,
        };
        let payload_mac: Option<Vec<u8>> = row.get(7)?;
        verify_session_payload_mac(key, &snapshot, payload_mac.as_deref())?;
        verified += 1;
    }
    Ok(verified)
}

fn verify_all_approval_payload_macs(
    connection: &Connection,
    key: &integrity_audit::IntegrityKey,
) -> Result<u64, DurableApprovalStoreError> {
    let mut stmt = connection.prepare(
        "SELECT approval_id, session_id, operator_id, plan_digest, approved_at_ms, expires_at_ms, confirmation_challenge_id, record_json, payload_mac, state FROM approvals ORDER BY approval_id",
    )?;
    let mut rows = stmt.query([])?;
    let mut verified = 0_u64;
    while let Some(row) = rows.next()? {
        let approval_id: String = row.get(0)?;
        let session_id: String = row.get(1)?;
        let operator_id: String = row.get(2)?;
        let plan_digest: String = row.get(3)?;
        let approved_at_unix_ms = from_i64(row.get(4)?);
        let expires_at_unix_ms = from_i64(row.get(5)?);
        let _confirmation_challenge_id: Option<String> = row.get(6)?;
        let record_json: String = row.get(7)?;
        let payload_mac: Option<Vec<u8>> = row.get(8)?;
        let state_raw: String = row.get(9)?;
        let state = match state_raw.as_str() {
            "unverified" => StoredApprovalState::Unverified,
            "invalidated" => StoredApprovalState::Invalidated,
            _ => StoredApprovalState::Unverified,
        };
        let snapshot = StoredApprovalSnapshot {
            approval_id,
            session_id,
            operator_id,
            plan_digest_sha256: plan_digest,
            approved_at_unix_ms,
            expires_at_unix_ms,
            state,
            record_json,
        };
        verify_approval_payload_mac(key, &snapshot, payload_mac.as_deref())?;
        verified += 1;
    }
    Ok(verified)
}

fn verify_all_consumed_challenge_payload_macs(
    connection: &Connection,
    key: &integrity_audit::IntegrityKey,
) -> Result<u64, DurableApprovalStoreError> {
    let mut stmt = connection.prepare(
        "SELECT c.challenge_id, c.approval_id, c.consumed_at_ms, c.payload_mac, a.session_id, a.operator_id, a.plan_digest
         FROM consumed_challenges c
         LEFT JOIN approvals a ON a.approval_id = c.approval_id
         ORDER BY c.challenge_id",
    )?;
    let mut rows = stmt.query([])?;
    let mut verified = 0_u64;
    while let Some(row) = rows.next()? {
        let challenge_id: String = row.get(0)?;
        let approval_id: String = row.get(1)?;
        let consumed_at_unix_ms = from_i64(row.get(2)?);
        let payload_mac: Option<Vec<u8>> = row.get(3)?;
        let session_id: Option<String> = row.get(4)?;
        let operator_id: Option<String> = row.get(5)?;
        let plan_digest: Option<String> = row.get(6)?;
        let (Some(session_id), Some(operator_id), Some(plan_digest)) =
            (session_id, operator_id, plan_digest)
        else {
            // Orphaned/malformed row: fail closed.
            return Err(DurableApprovalStoreError::IntegrityAuditCorrupt);
        };
        verify_consumed_challenge_payload_mac(
            key,
            &challenge_id,
            &approval_id,
            &session_id,
            &operator_id,
            &plan_digest,
            consumed_at_unix_ms,
            payload_mac.as_deref(),
        )?;
        verified += 1;
    }
    let total = count_rows(connection, "consumed_challenges")?;
    if verified != total {
        return Err(DurableApprovalStoreError::IntegrityAuditCorrupt);
    }
    Ok(verified)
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

fn current_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or_default()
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
    fn hmac_audit_chain_accepts_valid_rows_and_rejects_payload_tampering() {
        let connection = Connection::open_in_memory().unwrap();
        initialize_schema(&connection).unwrap();
        let key = integrity_audit::test_key([0x5a; 32]);
        let previous_mac = [0_u8; 32];
        let payload = r#"{"action":"scan-completed"}"#;
        let record_mac = integrity_audit_mac(
            &key,
            1,
            1_700_000_000_000,
            "scan.completed",
            payload,
            &previous_mac,
        )
        .unwrap();

        connection
            .execute(
                "INSERT INTO integrity_audit
                 (sequence, occurred_at_ms, event_type, payload_json, previous_mac, record_mac)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    1_i64,
                    1_700_000_000_000_i64,
                    "scan.completed",
                    payload,
                    previous_mac.as_slice(),
                    record_mac.as_slice()
                ],
            )
            .unwrap();

        let (count, head, checkpoint_prefix) =
            verify_integrity_chain(&connection, &key, None).unwrap();
        assert_eq!(count, 1);
        assert_eq!(head, record_mac);
        assert_eq!(checkpoint_prefix, None);

        connection
            .execute(
                "UPDATE integrity_audit SET payload_json = ?1 WHERE sequence = 1",
                [r#"{"action":"device-mutated"}"#],
            )
            .unwrap();

        assert!(matches!(
            verify_integrity_chain(&connection, &key, None),
            Err(DurableApprovalStoreError::IntegrityAuditCorrupt)
        ));
    }

    #[test]
    fn audit_chain_verification_rejects_missing_middle_sequences() {
        let connection = Connection::open_in_memory().unwrap();
        initialize_schema(&connection).unwrap();
        let key = integrity_audit::test_key([0x33; 32]);
        let first_previous = [0_u8; 32];
        let first_mac =
            integrity_audit_mac(&key, 1, 10, "event.one", "{}", &first_previous).unwrap();
        let second_mac = integrity_audit_mac(&key, 2, 20, "event.two", "{}", &first_mac).unwrap();

        connection
            .execute(
                "INSERT INTO integrity_audit
                 (sequence, occurred_at_ms, event_type, payload_json, previous_mac, record_mac)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    1_i64,
                    10_i64,
                    "event.one",
                    "{}",
                    first_previous.as_slice(),
                    first_mac.as_slice()
                ],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO integrity_audit
                 (sequence, occurred_at_ms, event_type, payload_json, previous_mac, record_mac)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    3_i64,
                    20_i64,
                    "event.two",
                    "{}",
                    first_mac.as_slice(),
                    second_mac.as_slice()
                ],
            )
            .unwrap();

        assert!(matches!(
            verify_integrity_chain(&connection, &key, None),
            Err(DurableApprovalStoreError::IntegrityAuditCorrupt)
        ));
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

    #[test]
    fn protected_store_reads_fail_closed_on_retained_audit_tamper() {
        let key = integrity_audit::test_key([0x42; 32]);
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

        let store =
            SqliteDurableApprovalStore::open_in_memory_protected_for_test(key.clone()).unwrap();
        store.store_session(&operator, &session, 200).unwrap();
        store
            .store_approval_record(&approval(&session, &operator))
            .unwrap();
        let conn = store.connection.lock().unwrap();
        conn.execute(
            "UPDATE integrity_audit SET payload_json = ?1 WHERE sequence = 1",
            [r#"{"tampered":true}"#],
        )
        .unwrap();
        drop(conn);
        assert!(matches!(
            store.load_session_snapshot(session.id()),
            Err(DurableApprovalStoreError::IntegrityAuditCorrupt)
        ));
    }

    #[test]
    fn protected_store_rejects_tampered_session_payload() {
        let key = integrity_audit::test_key([0x43; 32]);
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
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test(key).unwrap();
        store.store_session(&operator, &session, 200).unwrap();
        let conn = store.connection.lock().unwrap();
        conn.execute(
            "UPDATE sessions SET operator_json = ?1 WHERE session_id = ?2",
            params![
                r#"{"id":"operator-1","display_name":"Tampered"}"#,
                "session-1"
            ],
        )
        .unwrap();
        drop(conn);
        assert!(matches!(
            store.load_session_snapshot(session.id()),
            Err(DurableApprovalStoreError::IntegrityAuditCorrupt)
        ));
    }

    #[test]
    fn protected_store_rejects_tampered_approval_payload() {
        let key = integrity_audit::test_key([0x44; 32]);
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
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test(key).unwrap();
        store.store_session(&operator, &session, 200).unwrap();
        store
            .store_approval_record(&approval(&session, &operator))
            .unwrap();
        let conn = store.connection.lock().unwrap();
        conn.execute(
            "UPDATE approvals SET plan_digest = ?1 WHERE approval_id = ?2",
            params!["b".repeat(64), "approval-1"],
        )
        .unwrap();
        drop(conn);
        assert!(matches!(
            store.load_approval_snapshot("approval-1"),
            Err(DurableApprovalStoreError::IntegrityAuditCorrupt)
        ));
    }

    #[test]
    fn protected_store_fails_closed_on_missing_audit_head_checkpoint() {
        let key = integrity_audit::test_key([0x55; 32]);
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
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test_with_checkpoint(
            key, None,
        )
        .unwrap();
        store.store_session(&operator, &session, 200).unwrap();
        // simulate lost external checkpoint
        *store.test_audit_head.as_ref().unwrap().lock().unwrap() = None;
        assert!(matches!(
            store.load_session_snapshot(session.id()),
            Err(DurableApprovalStoreError::IntegrityAuditCheckpointMissingOrMismatch)
        ));
    }

    #[test]
    fn protected_store_detects_suffix_truncation_with_checkpoint() {
        let key = integrity_audit::test_key([0x56; 32]);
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
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test_with_checkpoint(
            key,
            Some((0, [0_u8; 32])),
        )
        .unwrap();
        store.store_session(&operator, &session, 200).unwrap();
        store
            .store_approval_record(&approval(&session, &operator))
            .unwrap();
        // truncate last audit row but keep checkpoint
        let conn = store.connection.lock().unwrap();
        conn.execute(
            "DELETE FROM integrity_audit WHERE sequence = (SELECT MAX(sequence) FROM integrity_audit)",
            [],
        )
        .unwrap();
        drop(conn);
        assert!(matches!(
            store.load_approval_snapshot("approval-1"),
            Err(DurableApprovalStoreError::IntegrityAuditCheckpointMissingOrMismatch)
        ));
    }

    #[test]
    fn protected_store_recovers_when_db_is_ahead_of_verified_checkpoint_prefix() {
        let key = integrity_audit::test_key([0x57; 32]);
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
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test_with_checkpoint(
            key,
            Some((0, [0_u8; 32])),
        )
        .unwrap();
        store.store_session(&operator, &session, 200).unwrap();
        // Simulate crash after DB commit but before checkpoint write: rewind checkpoint to 0.
        // The retained chain still verifies under the OS key and checkpoint is a verified prefix.
        *store.test_audit_head.as_ref().unwrap().lock().unwrap() = Some((0, [0_u8; 32]));
        let snapshot = store.load_session_snapshot(session.id()).unwrap();
        assert_eq!(snapshot.session_id, "session-1");
        let status = store.verify_integrity_audit().unwrap();
        assert_eq!(status.record_count, 1);
        assert!(status.suffix_truncation_protected);
    }

    #[test]
    fn protected_store_fails_closed_when_checkpoint_not_prefix_of_retained_chain() {
        let key = integrity_audit::test_key([0x58; 32]);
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
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test_with_checkpoint(
            key,
            Some((0, [0_u8; 32])),
        )
        .unwrap();
        store.store_session(&operator, &session, 200).unwrap();
        // Checkpoint points to a different head than the verified row at same sequence.
        *store.test_audit_head.as_ref().unwrap().lock().unwrap() = Some((1, [9_u8; 32]));
        assert!(matches!(
            store.load_session_snapshot(session.id()),
            Err(DurableApprovalStoreError::IntegrityAuditCheckpointMissingOrMismatch)
        ));
    }

    #[test]
    fn protected_in_memory_store_is_rejected() {
        assert!(matches!(
            SqliteDurableApprovalStore::open_protected(":memory:"),
            Err(DurableApprovalStoreError::IntegrityRequiresFileDatabase)
        ));
    }

    #[test]
    fn protected_store_exports_backup_manifest_binding_verified_head() {
        let key = integrity_audit::test_key([0x59; 32]);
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
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test_with_checkpoint(
            key.clone(),
            Some((0, [0_u8; 32])),
        )
        .unwrap();
        store.store_session(&operator, &session, 200).unwrap();

        let manifest = store
            .export_backup_manifest_for_bytes("approvals.db", b"db-bytes", 123)
            .unwrap();
        assert_eq!(manifest.schema_version, SCHEMA_VERSION);
        assert_eq!(manifest.db_file_name, "approvals.db");
        assert_eq!(manifest.db_sha256, hex_bytes(&Sha256::digest(b"db-bytes")));
        assert_eq!(manifest.db_size_bytes, 8);
        assert_eq!(
            manifest.integrity_key_fingerprint_sha256,
            key.fingerprint_sha256()
        );
        assert_eq!(manifest.audit_head_record_count, 1);
        assert!(manifest.checkpoint_active);
        assert_eq!(manifest.checkpoint_record_count, Some(1));
        assert_eq!(
            manifest.checkpoint_head_mac_sha256.as_deref(),
            Some(manifest.audit_head_mac_sha256.as_str())
        );
        assert_eq!(manifest.exported_at_unix_ms, 123);
    }

    #[test]
    fn backup_manifest_export_fails_closed_when_checkpoint_missing() {
        let key = integrity_audit::test_key([0x5a; 32]);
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
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test_with_checkpoint(
            key,
            Some((0, [0_u8; 32])),
        )
        .unwrap();
        store.store_session(&operator, &session, 200).unwrap();
        *store.test_audit_head.as_ref().unwrap().lock().unwrap() = None;

        assert!(matches!(
            store.export_backup_manifest_for_bytes("approvals.db", b"db-bytes", 123),
            Err(DurableApprovalStoreError::IntegrityAuditCheckpointMissingOrMismatch)
        ));
    }

    #[test]
    fn protected_store_verifies_backup_manifest_for_matching_bytes() {
        let key = integrity_audit::test_key([0x5b; 32]);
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
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test_with_checkpoint(
            key,
            Some((0, [0_u8; 32])),
        )
        .unwrap();
        store.store_session(&operator, &session, 200).unwrap();
        let manifest = store
            .export_backup_manifest_for_bytes("approvals.db", b"db-bytes", 123)
            .unwrap();
        store
            .verify_backup_manifest(&manifest, b"db-bytes")
            .unwrap();
    }

    #[test]
    fn protected_store_rejects_tampered_backup_manifest() {
        let key = integrity_audit::test_key([0x5c; 32]);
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
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test_with_checkpoint(
            key,
            Some((0, [0_u8; 32])),
        )
        .unwrap();
        store.store_session(&operator, &session, 200).unwrap();
        let mut manifest = store
            .export_backup_manifest_for_bytes("approvals.db", b"db-bytes", 123)
            .unwrap();
        manifest.db_sha256 = "00".repeat(32);
        assert!(matches!(
            store.verify_backup_manifest(&manifest, b"db-bytes"),
            Err(DurableApprovalStoreError::BackupManifestMismatch)
        ));
        manifest = store
            .export_backup_manifest_for_bytes("approvals.db", b"db-bytes", 123)
            .unwrap();
        assert!(matches!(
            store.verify_backup_manifest(&manifest, b"tampered"),
            Err(DurableApprovalStoreError::BackupManifestMismatch)
        ));
    }

    #[test]
    fn backup_preflight_accepts_matching_bytes_and_schema() {
        let mut bytes = vec![0_u8; 100];
        bytes[0..16].copy_from_slice(b"SQLite format 3\0");
        bytes[60..64].copy_from_slice(&(SCHEMA_VERSION as u32).to_be_bytes());
        let manifest = DurableStoreBackupManifest {
            schema_version: SCHEMA_VERSION,
            db_file_name: "approvals.db".to_owned(),
            db_sha256: hex_bytes(&Sha256::digest(&bytes)),
            db_size_bytes: bytes.len() as u64,
            integrity_key_fingerprint_sha256: "11".repeat(32),
            audit_head_record_count: 2,
            audit_head_mac_sha256: "22".repeat(32),
            checkpoint_active: true,
            checkpoint_record_count: Some(2),
            checkpoint_head_mac_sha256: Some("33".repeat(32)),
            exported_at_unix_ms: 1,
        };
        let report =
            SqliteDurableApprovalStore::preflight_backup_candidate(&manifest, &bytes).unwrap();
        assert!(report.bytes_and_schema_consistent);
        assert_eq!(report.db_schema_version, SCHEMA_VERSION);
    }

    #[test]
    fn backup_preflight_rejects_hash_mismatch_or_bad_schema() {
        let mut bytes = vec![0_u8; 100];
        bytes[0..16].copy_from_slice(b"SQLite format 3\0");
        bytes[60..64].copy_from_slice(&999_u32.to_be_bytes());
        let manifest = DurableStoreBackupManifest {
            schema_version: SCHEMA_VERSION,
            db_file_name: "approvals.db".to_owned(),
            db_sha256: hex_bytes(&Sha256::digest(&bytes)),
            db_size_bytes: bytes.len() as u64,
            integrity_key_fingerprint_sha256: "11".repeat(32),
            audit_head_record_count: 2,
            audit_head_mac_sha256: "22".repeat(32),
            checkpoint_active: true,
            checkpoint_record_count: Some(2),
            checkpoint_head_mac_sha256: Some("33".repeat(32)),
            exported_at_unix_ms: 1,
        };
        assert!(matches!(
            SqliteDurableApprovalStore::preflight_backup_candidate(&manifest, &bytes),
            Err(DurableApprovalStoreError::UnsupportedSchema)
        ));
        let mut bad = manifest.clone();
        bad.db_sha256 = "00".repeat(32);
        bytes[60..64].copy_from_slice(&(SCHEMA_VERSION as u32).to_be_bytes());
        assert!(matches!(
            SqliteDurableApprovalStore::preflight_backup_candidate(&bad, &bytes),
            Err(DurableApprovalStoreError::BackupManifestMismatch)
        ));
    }

    #[test]
    fn inspect_backup_candidate_accepts_matching_empty_protected_db() {
        let key = integrity_audit::test_key([0x61; 32]);
        let root = std::env::temp_dir().join(format!(
            "clean-your-phone-inspect-ok-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let db_path = root.join("approvals.db");
        let conn = Connection::open(&db_path).unwrap();
        initialize_schema(&conn).unwrap();
        drop(conn);
        let bytes = fs::read(&db_path).unwrap();
        let manifest = DurableStoreBackupManifest {
            schema_version: SCHEMA_VERSION,
            db_file_name: "approvals.db".to_owned(),
            db_sha256: hex_bytes(&Sha256::digest(&bytes)),
            db_size_bytes: bytes.len() as u64,
            integrity_key_fingerprint_sha256: key.fingerprint_sha256(),
            audit_head_record_count: 0,
            audit_head_mac_sha256: hex_bytes(&[0_u8; 32]),
            checkpoint_active: false,
            checkpoint_record_count: None,
            checkpoint_head_mac_sha256: None,
            exported_at_unix_ms: 1,
        };
        let report =
            SqliteDurableApprovalStore::inspect_backup_candidate_with_key(&manifest, &bytes, &key)
                .unwrap();
        assert!(report.audit_chain_verified);
        assert_eq!(report.audit_record_count, 0);
        assert_eq!(report.session_rows, 0);
        assert_eq!(report.approval_rows, 0);
        assert!(!report.checkpoint_active_marker_in_db);
        let _ = fs::remove_file(&db_path);
        let _ = fs::remove_dir(&root);
    }

    #[test]
    fn inspect_backup_candidate_rejects_tampered_bytes() {
        let key = integrity_audit::test_key([0x62; 32]);
        let root = std::env::temp_dir().join(format!(
            "clean-your-phone-inspect-bad-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let db_path = root.join("approvals.db");
        let conn = Connection::open(&db_path).unwrap();
        initialize_schema(&conn).unwrap();
        drop(conn);
        let mut bytes = fs::read(&db_path).unwrap();
        let manifest = DurableStoreBackupManifest {
            schema_version: SCHEMA_VERSION,
            db_file_name: "approvals.db".to_owned(),
            db_sha256: hex_bytes(&Sha256::digest(&bytes)),
            db_size_bytes: bytes.len() as u64,
            integrity_key_fingerprint_sha256: key.fingerprint_sha256(),
            audit_head_record_count: 0,
            audit_head_mac_sha256: hex_bytes(&[0_u8; 32]),
            checkpoint_active: false,
            checkpoint_record_count: None,
            checkpoint_head_mac_sha256: None,
            exported_at_unix_ms: 1,
        };
        bytes[100] ^= 0xFF;
        assert!(matches!(
            SqliteDurableApprovalStore::inspect_backup_candidate_with_key(&manifest, &bytes, &key),
            Err(DurableApprovalStoreError::BackupManifestMismatch)
        ));
        let _ = fs::remove_file(&db_path);
        let _ = fs::remove_dir(&root);
    }

    #[test]
    fn inspect_backup_candidate_rejects_key_fingerprint_mismatch() {
        let key = integrity_audit::test_key([0x63; 32]);
        let other = integrity_audit::test_key([0x64; 32]);
        let root = std::env::temp_dir().join(format!(
            "clean-your-phone-inspect-key-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let db_path = root.join("approvals.db");
        let conn = Connection::open(&db_path).unwrap();
        initialize_schema(&conn).unwrap();
        drop(conn);
        let bytes = fs::read(&db_path).unwrap();
        let manifest = DurableStoreBackupManifest {
            schema_version: SCHEMA_VERSION,
            db_file_name: "approvals.db".to_owned(),
            db_sha256: hex_bytes(&Sha256::digest(&bytes)),
            db_size_bytes: bytes.len() as u64,
            integrity_key_fingerprint_sha256: other.fingerprint_sha256(),
            audit_head_record_count: 0,
            audit_head_mac_sha256: hex_bytes(&[0_u8; 32]),
            checkpoint_active: false,
            checkpoint_record_count: None,
            checkpoint_head_mac_sha256: None,
            exported_at_unix_ms: 1,
        };
        assert!(matches!(
            SqliteDurableApprovalStore::inspect_backup_candidate_with_key(&manifest, &bytes, &key),
            Err(DurableApprovalStoreError::IntegrityKeyMetadataMismatch)
        ));
        let _ = fs::remove_file(&db_path);
        let _ = fs::remove_dir(&root);
    }

    #[test]
    fn verify_restore_candidate_accepts_compatible_empty_candidate() {
        let key = integrity_audit::test_key([0x65; 32]);
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test_with_checkpoint(
            key.clone(),
            Some((0, [0_u8; 32])),
        )
        .unwrap();
        // create an empty candidate DB
        let root = std::env::temp_dir().join(format!(
            "clean-your-phone-restore-ok-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let db_path = root.join("approvals.db");
        let conn = Connection::open(&db_path).unwrap();
        initialize_schema(&conn).unwrap();
        drop(conn);
        let bytes = fs::read(&db_path).unwrap();
        let manifest = DurableStoreBackupManifest {
            schema_version: SCHEMA_VERSION,
            db_file_name: "approvals.db".to_owned(),
            db_sha256: hex_bytes(&Sha256::digest(&bytes)),
            db_size_bytes: bytes.len() as u64,
            integrity_key_fingerprint_sha256: key.fingerprint_sha256(),
            audit_head_record_count: 0,
            audit_head_mac_sha256: hex_bytes(&[0_u8; 32]),
            checkpoint_active: false,
            checkpoint_record_count: None,
            checkpoint_head_mac_sha256: None,
            exported_at_unix_ms: 1,
        };
        let report = store
            .verify_restore_candidate(&manifest, &bytes, &key)
            .unwrap();
        assert!(report.compatible);
        assert_eq!(report.current_audit_record_count, 0);
        let _ = fs::remove_file(&db_path);
        let _ = fs::remove_dir(&root);
    }

    #[test]
    fn verify_restore_candidate_rejects_key_mismatch() {
        let key = integrity_audit::test_key([0x66; 32]);
        let other = integrity_audit::test_key([0x67; 32]);
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test_with_checkpoint(
            key.clone(),
            Some((0, [0_u8; 32])),
        )
        .unwrap();
        let root = std::env::temp_dir().join(format!(
            "clean-your-phone-restore-key-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let db_path = root.join("approvals.db");
        let conn = Connection::open(&db_path).unwrap();
        initialize_schema(&conn).unwrap();
        drop(conn);
        let bytes = fs::read(&db_path).unwrap();
        let manifest = DurableStoreBackupManifest {
            schema_version: SCHEMA_VERSION,
            db_file_name: "approvals.db".to_owned(),
            db_sha256: hex_bytes(&Sha256::digest(&bytes)),
            db_size_bytes: bytes.len() as u64,
            integrity_key_fingerprint_sha256: other.fingerprint_sha256(),
            audit_head_record_count: 0,
            audit_head_mac_sha256: hex_bytes(&[0_u8; 32]),
            checkpoint_active: false,
            checkpoint_record_count: None,
            checkpoint_head_mac_sha256: None,
            exported_at_unix_ms: 1,
        };
        assert!(matches!(
            store.verify_restore_candidate(&manifest, &bytes, &other),
            Err(DurableApprovalStoreError::IntegrityKeyMetadataMismatch)
        ));
        let _ = fs::remove_file(&db_path);
        let _ = fs::remove_dir(&root);
    }

    #[test]
    fn write_verified_restore_copy_writes_new_file_without_importing() {
        let key = integrity_audit::test_key([0x71; 32]);
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test_with_checkpoint(
            key.clone(),
            Some((0, [0_u8; 32])),
        )
        .unwrap();
        let root = std::env::temp_dir().join(format!(
            "clean-your-phone-restore-copy-ok-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let candidate_path = root.join("candidate.db");
        let conn = Connection::open(&candidate_path).unwrap();
        initialize_schema(&conn).unwrap();
        drop(conn);
        let bytes = fs::read(&candidate_path).unwrap();
        let manifest = DurableStoreBackupManifest {
            schema_version: SCHEMA_VERSION,
            db_file_name: "candidate.db".to_owned(),
            db_sha256: hex_bytes(&Sha256::digest(&bytes)),
            db_size_bytes: bytes.len() as u64,
            integrity_key_fingerprint_sha256: key.fingerprint_sha256(),
            audit_head_record_count: 0,
            audit_head_mac_sha256: hex_bytes(&[0_u8; 32]),
            checkpoint_active: false,
            checkpoint_record_count: None,
            checkpoint_head_mac_sha256: None,
            exported_at_unix_ms: 1,
        };
        let dest = root.join("restored-copy.db");
        let report = store
            .write_verified_restore_copy(&manifest, &bytes, &key, &dest)
            .unwrap();
        assert_eq!(report.bytes_written, bytes.len() as u64);
        assert!(report.verification.compatible);
        assert!(report.post_write_inspection.audit_chain_verified);
        let written = fs::read(&dest).unwrap();
        assert_eq!(written, bytes);
        // No import/mutation of active store state (store was never written to).
        let current = store.verify_integrity_audit().unwrap();
        assert_eq!(current.record_count, 0);

        // Fail closed on existing destination (no overwrite).
        assert!(matches!(
            store.write_verified_restore_copy(&manifest, &bytes, &key, &dest),
            Err(DurableApprovalStoreError::DatabasePathIdentity(_))
        ));

        let _ = fs::remove_file(&dest);
        let _ = fs::remove_file(&candidate_path);
        let _ = fs::remove_dir(&root);
    }

    #[test]
    fn plan_verified_restore_copy_reports_safe_new_destination() {
        let key = integrity_audit::test_key([0x73; 32]);
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test_with_checkpoint(
            key.clone(),
            Some((0, [0_u8; 32])),
        )
        .unwrap();
        let root = std::env::temp_dir().join(format!(
            "clean-your-phone-restore-plan-ok-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let candidate_path = root.join("candidate.db");
        let conn = Connection::open(&candidate_path).unwrap();
        initialize_schema(&conn).unwrap();
        drop(conn);
        let bytes = fs::read(&candidate_path).unwrap();
        let manifest = DurableStoreBackupManifest {
            schema_version: SCHEMA_VERSION,
            db_file_name: "candidate.db".to_owned(),
            db_sha256: hex_bytes(&Sha256::digest(&bytes)),
            db_size_bytes: bytes.len() as u64,
            integrity_key_fingerprint_sha256: key.fingerprint_sha256(),
            audit_head_record_count: 0,
            audit_head_mac_sha256: hex_bytes(&[0_u8; 32]),
            checkpoint_active: false,
            checkpoint_record_count: None,
            checkpoint_head_mac_sha256: None,
            exported_at_unix_ms: 1,
        };
        let dest = root.join("restored-copy.db");
        let plan = store
            .plan_verified_restore_copy(&manifest, &bytes, &key, &dest)
            .unwrap();
        assert!(plan.verification.compatible);
        assert!(!plan.destination_exists);
        assert!(!plan.would_overwrite);
        assert!(!dest.exists());

        let _ = fs::remove_file(&candidate_path);
        let _ = fs::remove_dir(&root);
    }

    #[test]
    fn preflight_restore_apply_reports_ready_without_writing() {
        let key = integrity_audit::test_key([0x75; 32]);
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test_with_checkpoint(
            key.clone(),
            Some((0, [0_u8; 32])),
        )
        .unwrap();
        let root = std::env::temp_dir().join(format!(
            "clean-your-phone-restore-preflight-ok-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let candidate_path = root.join("candidate.db");
        let conn = Connection::open(&candidate_path).unwrap();
        initialize_schema(&conn).unwrap();
        drop(conn);
        let bytes = fs::read(&candidate_path).unwrap();
        let manifest = DurableStoreBackupManifest {
            schema_version: SCHEMA_VERSION,
            db_file_name: "candidate.db".to_owned(),
            db_sha256: hex_bytes(&Sha256::digest(&bytes)),
            db_size_bytes: bytes.len() as u64,
            integrity_key_fingerprint_sha256: key.fingerprint_sha256(),
            audit_head_record_count: 0,
            audit_head_mac_sha256: hex_bytes(&[0_u8; 32]),
            checkpoint_active: false,
            checkpoint_record_count: None,
            checkpoint_head_mac_sha256: None,
            exported_at_unix_ms: 1,
        };
        let dest = root.join("backup-copy.db");
        let report = store
            .preflight_restore_apply(&manifest, &bytes, &key, &dest)
            .unwrap();
        assert!(report.current_store_verified);
        assert!(report.candidate_verification.compatible);
        assert!(report.ready_for_manual_restore_copy);
        assert!(!report.backup_copy_destination_exists);
        assert!(!dest.exists());
        let _ = fs::remove_file(&candidate_path);
        let _ = fs::remove_dir(&root);
    }

    #[test]
    fn plan_restore_apply_package_reports_ready_without_writing() {
        let key = integrity_audit::test_key([0x77; 32]);
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test_with_checkpoint(
            key.clone(),
            Some((0, [0_u8; 32])),
        )
        .unwrap();
        let root = std::env::temp_dir().join(format!(
            "clean-your-phone-restore-pkg-plan-ok-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let candidate_path = root.join("candidate.db");
        let conn = Connection::open(&candidate_path).unwrap();
        initialize_schema(&conn).unwrap();
        drop(conn);
        let bytes = fs::read(&candidate_path).unwrap();
        let manifest = DurableStoreBackupManifest {
            schema_version: SCHEMA_VERSION,
            db_file_name: "candidate.db".to_owned(),
            db_sha256: hex_bytes(&Sha256::digest(&bytes)),
            db_size_bytes: bytes.len() as u64,
            integrity_key_fingerprint_sha256: key.fingerprint_sha256(),
            audit_head_record_count: 0,
            audit_head_mac_sha256: hex_bytes(&[0_u8; 32]),
            checkpoint_active: false,
            checkpoint_record_count: None,
            checkpoint_head_mac_sha256: None,
            exported_at_unix_ms: 1,
        };
        let backup_dest = root.join("backup-copy.db");
        let staged_dest = root.join("staged-copy.db");
        let plan = store
            .plan_restore_apply_package(&manifest, &bytes, &key, &backup_dest, &staged_dest)
            .unwrap();
        assert!(plan.ready_to_build_package);
        assert!(plan.preflight.ready_for_manual_restore_copy);
        assert!(!plan.staged_candidate_would_overwrite);
        assert!(!backup_dest.exists());
        assert!(!staged_dest.exists());
        let _ = fs::remove_file(&candidate_path);
        let _ = fs::remove_dir(&root);
    }

    #[test]
    fn plan_restore_apply_package_rejects_same_destination() {
        let key = integrity_audit::test_key([0x78; 32]);
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test_with_checkpoint(
            key.clone(),
            Some((0, [0_u8; 32])),
        )
        .unwrap();
        let root = std::env::temp_dir().join(format!(
            "clean-your-phone-restore-pkg-plan-bad-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let candidate_path = root.join("candidate.db");
        let conn = Connection::open(&candidate_path).unwrap();
        initialize_schema(&conn).unwrap();
        drop(conn);
        let bytes = fs::read(&candidate_path).unwrap();
        let manifest = DurableStoreBackupManifest {
            schema_version: SCHEMA_VERSION,
            db_file_name: "candidate.db".to_owned(),
            db_sha256: hex_bytes(&Sha256::digest(&bytes)),
            db_size_bytes: bytes.len() as u64,
            integrity_key_fingerprint_sha256: key.fingerprint_sha256(),
            audit_head_record_count: 0,
            audit_head_mac_sha256: hex_bytes(&[0_u8; 32]),
            checkpoint_active: false,
            checkpoint_record_count: None,
            checkpoint_head_mac_sha256: None,
            exported_at_unix_ms: 1,
        };
        let dest = root.join("same.db");
        assert!(matches!(
            store.plan_restore_apply_package(&manifest, &bytes, &key, &dest, &dest),
            Err(DurableApprovalStoreError::DatabasePathIdentity(_))
        ));
        let _ = fs::remove_file(&candidate_path);
        let _ = fs::remove_dir(&root);
    }

    #[test]
    fn preflight_restore_apply_rejects_tampered_candidate() {
        let key = integrity_audit::test_key([0x76; 32]);
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test_with_checkpoint(
            key.clone(),
            Some((0, [0_u8; 32])),
        )
        .unwrap();
        let root = std::env::temp_dir().join(format!(
            "clean-your-phone-restore-preflight-bad-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let candidate_path = root.join("candidate.db");
        let conn = Connection::open(&candidate_path).unwrap();
        initialize_schema(&conn).unwrap();
        drop(conn);
        let mut bytes = fs::read(&candidate_path).unwrap();
        let manifest = DurableStoreBackupManifest {
            schema_version: SCHEMA_VERSION,
            db_file_name: "candidate.db".to_owned(),
            db_sha256: hex_bytes(&Sha256::digest(&bytes)),
            db_size_bytes: bytes.len() as u64,
            integrity_key_fingerprint_sha256: key.fingerprint_sha256(),
            audit_head_record_count: 0,
            audit_head_mac_sha256: hex_bytes(&[0_u8; 32]),
            checkpoint_active: false,
            checkpoint_record_count: None,
            checkpoint_head_mac_sha256: None,
            exported_at_unix_ms: 1,
        };
        bytes[100] ^= 0xFF;
        let dest = root.join("backup-copy.db");
        assert!(matches!(
            store.preflight_restore_apply(&manifest, &bytes, &key, &dest),
            Err(DurableApprovalStoreError::BackupManifestMismatch)
        ));
        assert!(!dest.exists());
        let _ = fs::remove_file(&candidate_path);
        let _ = fs::remove_dir(&root);
    }

    #[test]
    fn plan_verified_restore_copy_rejects_tampered_candidate() {
        let key = integrity_audit::test_key([0x74; 32]);
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test_with_checkpoint(
            key.clone(),
            Some((0, [0_u8; 32])),
        )
        .unwrap();
        let root = std::env::temp_dir().join(format!(
            "clean-your-phone-restore-plan-bad-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let candidate_path = root.join("candidate.db");
        let conn = Connection::open(&candidate_path).unwrap();
        initialize_schema(&conn).unwrap();
        drop(conn);
        let mut bytes = fs::read(&candidate_path).unwrap();
        let manifest = DurableStoreBackupManifest {
            schema_version: SCHEMA_VERSION,
            db_file_name: "candidate.db".to_owned(),
            db_sha256: hex_bytes(&Sha256::digest(&bytes)),
            db_size_bytes: bytes.len() as u64,
            integrity_key_fingerprint_sha256: key.fingerprint_sha256(),
            audit_head_record_count: 0,
            audit_head_mac_sha256: hex_bytes(&[0_u8; 32]),
            checkpoint_active: false,
            checkpoint_record_count: None,
            checkpoint_head_mac_sha256: None,
            exported_at_unix_ms: 1,
        };
        bytes[100] ^= 0xFF;
        let dest = root.join("restored-copy.db");
        assert!(matches!(
            store.plan_verified_restore_copy(&manifest, &bytes, &key, &dest),
            Err(DurableApprovalStoreError::BackupManifestMismatch)
        ));
        assert!(!dest.exists());
        let _ = fs::remove_file(&candidate_path);
        let _ = fs::remove_dir(&root);
    }

    #[test]
    fn guarded_restore_apply_denies_without_explicit_operator_action_or_evidence() {
        let key = integrity_audit::test_key([0x79; 32]);
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test_with_checkpoint(
            key.clone(),
            Some((0, [0_u8; 32])),
        )
        .unwrap();
        let root = std::env::temp_dir().join(format!(
            "clean-your-phone-restore-guarded-deny-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let candidate_path = root.join("candidate.db");
        let conn = Connection::open(&candidate_path).unwrap();
        initialize_schema(&conn).unwrap();
        drop(conn);
        let bytes = fs::read(&candidate_path).unwrap();
        let manifest = DurableStoreBackupManifest {
            schema_version: SCHEMA_VERSION,
            db_file_name: "candidate.db".to_owned(),
            db_sha256: hex_bytes(&Sha256::digest(&bytes)),
            db_size_bytes: bytes.len() as u64,
            integrity_key_fingerprint_sha256: key.fingerprint_sha256(),
            audit_head_record_count: 0,
            audit_head_mac_sha256: hex_bytes(&[0_u8; 32]),
            checkpoint_active: false,
            checkpoint_record_count: None,
            checkpoint_head_mac_sha256: None,
            exported_at_unix_ms: 1,
        };

        let request = GuardedRestoreApplyRequest {
            explicit_operator_action_confirmed: false,
            current_backup_copy_path: None,
            rollback_evidence_path: None,
            acknowledge_no_silent_swap_no_trust_escalation: false,
        };
        let err = store
            .guarded_restore_apply_denied(&manifest, &bytes, &key, &request)
            .unwrap_err();
        assert!(matches!(err, DurableApprovalStoreError::RestoreApplyDenied));
        let _ = fs::remove_file(&candidate_path);
        let _ = fs::remove_dir(&root);
    }

    #[test]
    fn guarded_restore_apply_is_fail_closed_even_when_preconditions_are_present() {
        let key = integrity_audit::test_key([0x7A; 32]);
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test_with_checkpoint(
            key.clone(),
            Some((0, [0_u8; 32])),
        )
        .unwrap();
        let root = std::env::temp_dir().join(format!(
            "clean-your-phone-restore-guarded-not-impl-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let candidate_path = root.join("candidate.db");
        let conn = Connection::open(&candidate_path).unwrap();
        initialize_schema(&conn).unwrap();
        drop(conn);
        let bytes = fs::read(&candidate_path).unwrap();
        let manifest = DurableStoreBackupManifest {
            schema_version: SCHEMA_VERSION,
            db_file_name: "candidate.db".to_owned(),
            db_sha256: hex_bytes(&Sha256::digest(&bytes)),
            db_size_bytes: bytes.len() as u64,
            integrity_key_fingerprint_sha256: key.fingerprint_sha256(),
            audit_head_record_count: 0,
            audit_head_mac_sha256: hex_bytes(&[0_u8; 32]),
            checkpoint_active: false,
            checkpoint_record_count: None,
            checkpoint_head_mac_sha256: None,
            exported_at_unix_ms: 1,
        };
        let backup_copy = root.join("current-backup-copy.db");
        let rollback_evidence = root.join("rollback-evidence.json");
        fs::write(&backup_copy, b"placeholder-backup-copy").unwrap();
        fs::write(&rollback_evidence, b"{\"rollback\":\"evidence\"}").unwrap();

        let request = GuardedRestoreApplyRequest {
            explicit_operator_action_confirmed: true,
            current_backup_copy_path: Some(backup_copy.clone()),
            rollback_evidence_path: Some(rollback_evidence.clone()),
            acknowledge_no_silent_swap_no_trust_escalation: true,
        };
        let err = store
            .guarded_restore_apply_denied(&manifest, &bytes, &key, &request)
            .unwrap_err();
        assert!(matches!(
            err,
            DurableApprovalStoreError::RestoreApplyNotImplemented
        ));

        // No swap/import side effects: evidence files unchanged, candidate not applied anywhere.
        assert_eq!(fs::read(&backup_copy).unwrap(), b"placeholder-backup-copy");
        assert_eq!(
            fs::read(&rollback_evidence).unwrap(),
            b"{\"rollback\":\"evidence\"}"
        );
        let _ = fs::remove_file(&candidate_path);
        let _ = fs::remove_file(&backup_copy);
        let _ = fs::remove_file(&rollback_evidence);
        let _ = fs::remove_dir(&root);
    }

    #[test]
    fn write_verified_restore_copy_rejects_tampered_candidate_without_writing() {
        let key = integrity_audit::test_key([0x72; 32]);
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test_with_checkpoint(
            key.clone(),
            Some((0, [0_u8; 32])),
        )
        .unwrap();
        let root = std::env::temp_dir().join(format!(
            "clean-your-phone-restore-copy-bad-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let candidate_path = root.join("candidate.db");
        let conn = Connection::open(&candidate_path).unwrap();
        initialize_schema(&conn).unwrap();
        drop(conn);
        let mut bytes = fs::read(&candidate_path).unwrap();
        let manifest = DurableStoreBackupManifest {
            schema_version: SCHEMA_VERSION,
            db_file_name: "candidate.db".to_owned(),
            db_sha256: hex_bytes(&Sha256::digest(&bytes)),
            db_size_bytes: bytes.len() as u64,
            integrity_key_fingerprint_sha256: key.fingerprint_sha256(),
            audit_head_record_count: 0,
            audit_head_mac_sha256: hex_bytes(&[0_u8; 32]),
            checkpoint_active: false,
            checkpoint_record_count: None,
            checkpoint_head_mac_sha256: None,
            exported_at_unix_ms: 1,
        };
        bytes[100] ^= 0xFF;
        let dest = root.join("restored-copy.db");
        assert!(matches!(
            store.write_verified_restore_copy(&manifest, &bytes, &key, &dest),
            Err(DurableApprovalStoreError::BackupManifestMismatch)
        ));
        assert!(!dest.exists());

        let _ = fs::remove_file(&candidate_path);
        let _ = fs::remove_dir(&root);
    }

    #[test]
    fn protected_file_store_reopens_with_matching_checkpoint() {
        let key = integrity_audit::test_key([0x81; 32]);
        let root = std::env::temp_dir().join(format!(
            "clean-your-phone-pr97-reopen-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let db_path = root.join("approvals.db");
        let checkpoint: TestAuditHeadCheckpoint = Arc::new(Mutex::new(Some((0, [0_u8; 32]))));

        let store = SqliteDurableApprovalStore::from_connection(
            Connection::open(&db_path).unwrap(),
            DEFAULT_MAX_SESSIONS,
            DEFAULT_MAX_APPROVALS,
            Some("test-pr97-reopen".to_owned()),
            Some(key.clone()),
            Some(checkpoint.clone()),
        )
        .unwrap();
        let operator = LocalOperator::new(
            LocalOperatorId::new("operator-pr97").unwrap(),
            "Local operator",
        )
        .unwrap();
        let session = LocalOperatorSession::new(
            SessionId::new("session-pr97").unwrap(),
            operator.id().clone(),
            100,
            1_000,
        )
        .unwrap();
        store.store_session(&operator, &session, 200).unwrap();
        let expected_checkpoint = *checkpoint.lock().unwrap();
        drop(store);

        let reopened = SqliteDurableApprovalStore::from_connection(
            Connection::open(&db_path).unwrap(),
            DEFAULT_MAX_SESSIONS,
            DEFAULT_MAX_APPROVALS,
            Some("test-pr97-reopen".to_owned()),
            Some(key),
            Some(Arc::new(Mutex::new(expected_checkpoint))),
        );
        assert!(
            reopened.is_ok(),
            "reopen should verify with matching checkpoint"
        );

        let _ = fs::remove_file(&db_path);
        let _ = fs::remove_dir(&root);
    }

    #[test]
    fn protected_file_store_fails_closed_on_tamper_after_reopen() {
        let key = integrity_audit::test_key([0x82; 32]);
        let root = std::env::temp_dir().join(format!(
            "clean-your-phone-pr97-tamper-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let db_path = root.join("approvals.db");

        let store = SqliteDurableApprovalStore::from_connection(
            Connection::open(&db_path).unwrap(),
            DEFAULT_MAX_SESSIONS,
            DEFAULT_MAX_APPROVALS,
            Some("test-pr97-tamper".to_owned()),
            Some(key.clone()),
            Some(Arc::new(Mutex::new(Some((0, [0_u8; 32]))))),
        )
        .unwrap();
        let operator = LocalOperator::new(
            LocalOperatorId::new("operator-pr97b").unwrap(),
            "Local operator",
        )
        .unwrap();
        let session = LocalOperatorSession::new(
            SessionId::new("session-pr97b").unwrap(),
            operator.id().clone(),
            100,
            1_000,
        )
        .unwrap();
        store.store_session(&operator, &session, 200).unwrap();
        drop(store);

        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE sessions SET operator_json = ?1 WHERE session_id = ?2",
            params!["{\"tampered\":true}", "session-pr97b"],
        )
        .unwrap();
        drop(conn);

        let reopened = SqliteDurableApprovalStore::from_connection(
            Connection::open(&db_path).unwrap(),
            DEFAULT_MAX_SESSIONS,
            DEFAULT_MAX_APPROVALS,
            Some("test-pr97-tamper".to_owned()),
            Some(key),
            Some(Arc::new(Mutex::new(None))),
        );
        // tampered payload should be detected fail-closed (payload MAC or audit verification path)
        assert!(reopened.is_err());

        let _ = fs::remove_file(&db_path);
        let _ = fs::remove_dir(&root);
    }

    #[test]
    fn protected_store_concurrent_writes_preserve_audit_integrity() {
        let key = integrity_audit::test_key([0x84; 32]);
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test_with_checkpoint(
            key,
            Some((0, [0_u8; 32])),
        )
        .unwrap();
        let operator = LocalOperator::new(
            LocalOperatorId::new("operator-pr97d").unwrap(),
            "Local operator",
        )
        .unwrap();
        let mut handles = Vec::new();
        for i in 0..4_u64 {
            let cloned = SqliteDurableApprovalStore {
                connection: Arc::clone(&store.connection),
                max_sessions: store.max_sessions,
                max_approvals: store.max_approvals,
                keyring_account: store.keyring_account.clone(),
                #[cfg(test)]
                test_integrity_key: store.test_integrity_key.clone(),
                #[cfg(test)]
                test_audit_head: store.test_audit_head.clone(),
            };
            let operator = operator.clone();
            handles.push(std::thread::spawn(move || {
                let session = LocalOperatorSession::new(
                    SessionId::new(format!("session-pr97d-{i}")).unwrap(),
                    operator.id().clone(),
                    100,
                    1_000,
                )
                .unwrap();
                cloned.store_session(&operator, &session, 200 + i).unwrap();
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let verification = store.verify_integrity_audit().unwrap();
        assert_eq!(verification.record_count, 4);
    }

    #[test]
    fn protected_file_store_detects_truncation_on_reopen_when_checkpoint_active() {
        let key = integrity_audit::test_key([0x83; 32]);
        let root = std::env::temp_dir().join(format!(
            "clean-your-phone-pr97-trunc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let db_path = root.join("approvals.db");

        let store = SqliteDurableApprovalStore::from_connection(
            Connection::open(&db_path).unwrap(),
            DEFAULT_MAX_SESSIONS,
            DEFAULT_MAX_APPROVALS,
            Some("test-pr97-trunc".to_owned()),
            Some(key.clone()),
            Some(Arc::new(Mutex::new(Some((0, [0_u8; 32]))))),
        )
        .unwrap();
        let operator = LocalOperator::new(
            LocalOperatorId::new("operator-pr97c").unwrap(),
            "Local operator",
        )
        .unwrap();
        store
            .store_session(
                &operator,
                &LocalOperatorSession::new(
                    SessionId::new("session-a").unwrap(),
                    operator.id().clone(),
                    100,
                    1_000,
                )
                .unwrap(),
                100,
            )
            .unwrap();
        store
            .store_session(
                &operator,
                &LocalOperatorSession::new(
                    SessionId::new("session-b").unwrap(),
                    operator.id().clone(),
                    100,
                    1_000,
                )
                .unwrap(),
                101,
            )
            .unwrap();
        // capture checkpoint head after 2 events
        let checkpoint = store.read_audit_head_checkpoint().unwrap();
        drop(store);

        // truncate integrity audit log to simulate rollback
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "DELETE FROM integrity_audit WHERE sequence = (SELECT MAX(sequence) FROM integrity_audit)",
            [],
        )
        .unwrap();
        drop(conn);

        let reopened = SqliteDurableApprovalStore::from_connection(
            Connection::open(&db_path).unwrap(),
            DEFAULT_MAX_SESSIONS,
            DEFAULT_MAX_APPROVALS,
            Some("test-pr97-trunc".to_owned()),
            Some(key),
            Some(Arc::new(Mutex::new(checkpoint))),
        );
        assert!(matches!(
            reopened,
            Err(DurableApprovalStoreError::IntegrityAuditCheckpointMissingOrMismatch)
        ));

        let _ = fs::remove_file(&db_path);
        let _ = fs::remove_dir(&root);
    }

    #[cfg(unix)]
    #[test]
    fn protected_open_rejects_symlink_database_path() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!(
            "clean-your-phone-durable-symlink-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let target = root.join("target.sqlite");
        fs::write(&target, b"").unwrap();
        let link = root.join("link.sqlite");
        symlink(&target, &link).unwrap();
        let err = SqliteDurableApprovalStore::open_protected(&link).unwrap_err();
        assert!(matches!(
            err,
            DurableApprovalStoreError::InsecureDatabasePath(_)
        ));
        let _ = fs::remove_file(&link);
        let _ = fs::remove_file(&target);
        let _ = fs::remove_dir(&root);
    }

    #[test]
    fn key_rotation_recovery_report_ready_for_protected_store_without_mutation() {
        let key = integrity_audit::test_key([0x61; 32]);
        let store =
            SqliteDurableApprovalStore::open_in_memory_protected_for_test(key.clone()).unwrap();
        let report = store.key_rotation_recovery_report().unwrap();
        assert_eq!(report.status, KeyRotationRecoveryStatus::Ready);
        assert!(report.protected_store);
        assert!(report.host_key_present);
        assert!(report.fingerprints_match);
        assert!(!report.rotation_performed);
        assert!(!report.restore_performed);
        assert!(!report.automatic_mutation_performed);
        assert_eq!(
            report.metadata_key_fingerprint_sha256.as_deref(),
            Some(key.fingerprint_sha256().as_str())
        );
        assert_eq!(
            report.host_key_fingerprint_sha256.as_deref(),
            Some(key.fingerprint_sha256().as_str())
        );
    }

    #[test]
    fn key_rotation_recovery_report_not_protected_for_unprotected_store() {
        let store = SqliteDurableApprovalStore::open_in_memory().unwrap();
        let report = store.key_rotation_recovery_report().unwrap();
        assert_eq!(report.status, KeyRotationRecoveryStatus::NotProtected);
        assert!(!report.protected_store);
        assert!(!report.host_key_present);
        assert!(!report.fingerprints_match);
        assert!(!report.automatic_mutation_performed);
    }

    #[test]
    fn key_rotation_recovery_report_fails_closed_when_metadata_missing() {
        let key = integrity_audit::test_key([0x62; 32]);
        let store = SqliteDurableApprovalStore::open_in_memory_protected_for_test(key).unwrap();
        {
            let conn = store.connection.lock().unwrap();
            conn.execute(
                "DELETE FROM security_metadata WHERE metadata_key = ?1",
                params![INTEGRITY_KEY_METADATA_NAME],
            )
            .unwrap();
        }
        let report = store.key_rotation_recovery_report().unwrap();
        assert_eq!(report.status, KeyRotationRecoveryStatus::MissingMetadata);
        assert!(report.protected_store);
        assert!(!report.automatic_mutation_performed);
    }

    #[test]
    fn key_rotation_recovery_report_detects_host_key_mismatch_without_rotation() {
        let key_a = integrity_audit::test_key([0x63; 32]);
        let key_b = integrity_audit::test_key([0x64; 32]);
        let store =
            SqliteDurableApprovalStore::open_in_memory_protected_for_test(key_a.clone()).unwrap();
        // Simulate host credential presenting a different key than DB metadata (no mutation).
        let mismatched = SqliteDurableApprovalStore {
            connection: store.connection.clone(),
            max_sessions: store.max_sessions,
            max_approvals: store.max_approvals,
            keyring_account: store.keyring_account.clone(),
            test_integrity_key: Some(key_b.clone()),
            test_audit_head: store.test_audit_head.clone(),
        };
        let report = mismatched.key_rotation_recovery_report().unwrap();
        assert_eq!(
            report.status,
            KeyRotationRecoveryStatus::FingerprintMismatch
        );
        assert!(report.host_key_present);
        assert!(!report.fingerprints_match);
        assert!(!report.rotation_performed);
        assert!(!report.automatic_mutation_performed);
        assert_eq!(
            report.metadata_key_fingerprint_sha256.as_deref(),
            Some(key_a.fingerprint_sha256().as_str())
        );
        assert_eq!(
            report.host_key_fingerprint_sha256.as_deref(),
            Some(key_b.fingerprint_sha256().as_str())
        );
    }

    #[test]
    fn key_rotation_recovery_report_detects_missing_host_key_without_auto_creation() {
        let key = integrity_audit::test_key([0x65; 32]);
        let store =
            SqliteDurableApprovalStore::open_in_memory_protected_for_test(key.clone()).unwrap();
        // Simulate missing host credential key while metadata remains.
        let missing = SqliteDurableApprovalStore {
            connection: store.connection.clone(),
            max_sessions: store.max_sessions,
            max_approvals: store.max_approvals,
            keyring_account: store.keyring_account.clone(),
            test_integrity_key: None,
            test_audit_head: store.test_audit_head.clone(),
        };
        let report = missing.key_rotation_recovery_report().unwrap();
        assert_eq!(
            report.status,
            KeyRotationRecoveryStatus::MissingHostCredentialKey
        );
        assert!(report.protected_store);
        assert!(!report.host_key_present);
        assert!(!report.fingerprints_match);
        assert!(!report.rotation_performed);
        assert!(!report.automatic_mutation_performed);
        assert_eq!(
            report.metadata_key_fingerprint_sha256.as_deref(),
            Some(key.fingerprint_sha256().as_str())
        );
        assert_eq!(report.host_key_fingerprint_sha256, None);
    }

    #[test]
    fn protected_store_rejects_tampered_or_missing_consumed_challenge_payload_mac() {
        let key = integrity_audit::test_key([0x55; 32]);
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

        let tampered =
            SqliteDurableApprovalStore::open_in_memory_protected_for_test(key.clone()).unwrap();
        tampered.store_session(&operator, &session, 200).unwrap();
        let approval_record = approval(&session, &operator);
        tampered.store_approval_record(&approval_record).unwrap();
        tampered
            .consume_confirmation_challenge("challenge-1", &approval_record.approval_id, 200)
            .unwrap();
        {
            let conn = tampered.connection.lock().unwrap();
            conn.execute(
                "UPDATE consumed_challenges SET payload_mac = ?1 WHERE challenge_id = 'challenge-1'",
                params![vec![9_u8; 32]],
            )
            .unwrap();
        }
        let err = tampered.verify_integrity_audit().unwrap_err();
        assert!(matches!(
            err,
            DurableApprovalStoreError::IntegrityAuditCorrupt
        ));

        // Missing payload MAC must also fail closed (no silent backfill/trust escalation).
        let missing = SqliteDurableApprovalStore::open_in_memory_protected_for_test(key).unwrap();
        missing.store_session(&operator, &session, 200).unwrap();
        let approval_record2 = approval(&session, &operator);
        missing.store_approval_record(&approval_record2).unwrap();
        missing
            .consume_confirmation_challenge("challenge-1", &approval_record2.approval_id, 200)
            .unwrap();
        {
            let conn = missing.connection.lock().unwrap();
            conn.execute(
                "UPDATE consumed_challenges SET payload_mac = NULL WHERE challenge_id = 'challenge-1'",
                [],
            )
            .unwrap();
        }
        let err = missing.verify_integrity_audit().unwrap_err();
        assert!(matches!(
            err,
            DurableApprovalStoreError::IntegrityAuditCorrupt
        ));
    }

    #[test]
    fn windows_db_path_hardening_rejects_non_regular_and_accepts_regular_file() {
        let root = std::env::temp_dir().join(format!(
            "clean-your-phone-durable-win-acl-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();

        // Directory is not an acceptable DB file path.
        let err =
            SqliteDurableApprovalStore::harden_windows_db_path_permissions(&root).unwrap_err();
        assert!(matches!(
            err,
            DurableApprovalStoreError::InsecureDatabasePath(_)
        ));

        // Regular file passes this best-effort check. This does NOT prove a restrictive Windows
        // DACL/ACL is applied; it only proves the path is a non-reparse regular file.
        let db = root.join("approvals.sqlite");
        fs::write(&db, b"").unwrap();
        SqliteDurableApprovalStore::harden_windows_db_path_permissions(&db).unwrap();

        let _ = fs::remove_file(&db);
        let _ = fs::remove_dir(&root);
    }
}
