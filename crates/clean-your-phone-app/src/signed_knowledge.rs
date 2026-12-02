//! Application boundary for durable signed-knowledge verification.
//!
//! Signed verification is separate from editorial review. The service exposes a durable,
//! explicit community-pack review/activation lifecycle; activation never authorizes device operations.

use std::sync::Arc;

use clean_your_phone_knowledge::{
    KeyRevocationStatement, KeyRotationStatement, KnowledgePack, KnowledgeSource,
    RootRotationStatement, SignedKnowledgePack, SignedKnowledgeRepositoryIndex,
    SignedSourceRevocationSnapshot, SourceRevocationStatement, VerifiedKnowledgePack,
};
use clean_your_phone_trust_store::{
    CachedRepositoryResponse, KnowledgePackActivationRecord, KnowledgePackLifecycleRecord,
    KnowledgePackReviewRecord, KnowledgeReviewDecision, KnowledgeSourceStatus,
    RepositoryIndexStatus, RepositoryRefreshAttempt, RepositoryRefreshKind,
    RevocationSnapshotStatus, SqliteTrustStore, TrustStoreError,
};

/// Exact repository bytes and signed metadata binding accepted by the trust store.
pub struct VerifiedRepositoryResponse<'a> {
    pub origin: &'a str,
    pub path: &'a str,
    pub etag: &'a str,
    pub body: &'a [u8],
    pub binding_sha256: &'a str,
    pub sequence: u64,
    pub expires_at_unix: u64,
    pub now_unix: u64,
}

/// Editorial review decision and its complete immutable pack identity.
pub struct CommunityPackReview<'a> {
    pub source_id: &'a str,
    pub pack_id: &'a str,
    pub pack_version: &'a str,
    pub payload_sha256: &'a str,
    pub decision: KnowledgeReviewDecision,
    pub notes: Option<&'a str>,
    pub reviewer_label: Option<&'a str>,
    pub now_unix: u64,
}

#[derive(Clone)]
pub struct SignedKnowledgeService {
    store: Arc<SqliteTrustStore>,
}

impl SignedKnowledgeService {
    pub fn new(store: Arc<SqliteTrustStore>) -> Self {
        Self { store }
    }

    /// Verifies and durably accepts a root-signed repository index.
    /// This records only the index anti-rollback checkpoint; listed packs remain untrusted.
    pub fn accept_repository_index(
        &self,
        index: &SignedKnowledgeRepositoryIndex,
        now_unix: u64,
    ) -> Result<RepositoryIndexStatus, TrustStoreError> {
        self.store.accept_repository_index(index, now_unix)
    }

    /// Stores exact repository response bytes after the caller has verified their signed binding.
    pub fn store_verified_repository_response(
        &self,
        response: VerifiedRepositoryResponse<'_>,
    ) -> Result<(), TrustStoreError> {
        self.store.store_verified_repository_response(
            response.origin,
            response.path,
            response.etag,
            response.body,
            response.binding_sha256,
            response.sequence,
            response.expires_at_unix,
            response.now_unix,
        )
    }

    /// Clears an obsolete cached validator after a response cannot safely be reused.
    pub fn clear_repository_response_cache(
        &self,
        origin: &str,
        path: &str,
    ) -> Result<(), TrustStoreError> {
        self.store.clear_repository_response_cache(origin, path)
    }

    /// Retrieves the persisted ETag and verified representation for conditional refresh.
    pub fn latest_cached_repository_response(
        &self,
        origin: &str,
        path: &str,
        now_unix: u64,
    ) -> Result<Option<CachedRepositoryResponse>, TrustStoreError> {
        self.store
            .latest_cached_repository_response(origin, path, now_unix)
    }

    /// Loads a cached response by its exact ETag; callers must re-check its signed binding.
    pub fn load_cached_repository_response(
        &self,
        origin: &str,
        path: &str,
        etag: &str,
        now_unix: u64,
    ) -> Result<CachedRepositoryResponse, TrustStoreError> {
        self.store
            .load_cached_repository_response(origin, path, etag, now_unix)
    }

    /// Re-verifies a cached root-signed index against the persisted accepted checkpoint
    /// without attempting to advance its monotonic sequence a second time.
    pub fn confirm_cached_repository_index(
        &self,
        index: &SignedKnowledgeRepositoryIndex,
        now_unix: u64,
    ) -> Result<RepositoryIndexStatus, TrustStoreError> {
        self.store.confirm_cached_repository_index(index, now_unix)
    }

    /// Verifies exact pack bytes and durably records the accepted source sequence.
    /// The returned pack remains editorially untrusted and is not activated automatically.
    pub fn verify_and_record(
        &self,
        signed: &SignedKnowledgePack,
        payload: &[u8],
        now_unix: u64,
        client_version: &str,
    ) -> Result<VerifiedKnowledgePack, TrustStoreError> {
        self.store
            .verify_and_accept(signed, payload, now_unix, client_version)
    }

    pub fn knowledge_sources(&self) -> Result<Vec<KnowledgeSourceStatus>, TrustStoreError> {
        self.store.knowledge_sources()
    }

    pub fn knowledge_pack_activation_history(
        &self,
        source_id: &str,
        pack_id: &str,
    ) -> Result<Vec<KnowledgePackActivationRecord>, TrustStoreError> {
        self.store
            .knowledge_pack_activation_history(source_id, pack_id)
    }

    pub fn knowledge_pack_review_history(
        &self,
        source_id: &str,
        pack_id: &str,
        pack_version: &str,
        payload_sha256: &str,
    ) -> Result<Vec<KnowledgePackReviewRecord>, TrustStoreError> {
        self.store
            .knowledge_pack_review_history(source_id, pack_id, pack_version, payload_sha256)
    }

    pub fn knowledge_pack_lifecycle_records(
        &self,
        source_id: Option<&str>,
    ) -> Result<Vec<KnowledgePackLifecycleRecord>, TrustStoreError> {
        self.store.knowledge_pack_lifecycle_records(source_id)
    }

    /// Registers a community source with unverified editorial trust. Official status cannot be
    /// asserted by repository metadata; the bundled baseline remains application-controlled.
    pub fn register_community_source(
        &self,
        source: &KnowledgeSource,
        now_unix: u64,
    ) -> Result<(), TrustStoreError> {
        self.store.register_community_source(source, now_unix)
    }

    pub fn set_community_source_enabled(
        &self,
        source_id: &str,
        enabled: bool,
        now_unix: u64,
    ) -> Result<(), TrustStoreError> {
        self.store
            .set_community_source_enabled(source_id, enabled, now_unix)
    }

    /// Signature-verifies and stores a community pack as pending review. This operation does
    /// not mark it reviewed or active.
    pub fn verify_and_store_community_pack(
        &self,
        signed: &SignedKnowledgePack,
        payload: &[u8],
        now_unix: u64,
        client_version: &str,
    ) -> Result<VerifiedKnowledgePack, TrustStoreError> {
        self.store
            .verify_and_store_community_pack(signed, payload, now_unix, client_version)
    }

    pub fn review_community_pack(
        &self,
        review: CommunityPackReview<'_>,
    ) -> Result<(), TrustStoreError> {
        self.store.review_community_pack(
            review.source_id,
            review.pack_id,
            review.pack_version,
            review.payload_sha256,
            review.decision,
            review.notes,
            review.reviewer_label,
            review.now_unix,
        )
    }

    pub fn activate_community_pack(
        &self,
        source_id: &str,
        pack_id: &str,
        pack_version: &str,
        payload_sha256: &str,
        now_unix: u64,
        client_version: &str,
    ) -> Result<(), TrustStoreError> {
        self.store.activate_community_pack(
            source_id,
            pack_id,
            pack_version,
            payload_sha256,
            now_unix,
            client_version,
        )
    }

    pub fn deactivate_community_pack(
        &self,
        source_id: &str,
        pack_id: &str,
        now_unix: u64,
    ) -> Result<bool, TrustStoreError> {
        self.store
            .deactivate_community_pack(source_id, pack_id, now_unix)
    }

    pub fn rollback_community_pack(
        &self,
        source_id: &str,
        pack_id: &str,
        now_unix: u64,
        client_version: &str,
    ) -> Result<(), TrustStoreError> {
        self.store
            .rollback_community_pack(source_id, pack_id, now_unix, client_version)
    }

    /// Returns only the currently active, reviewed community packs. Any stale snapshot,
    /// expired pack, disabled/revoked source, or signature failure blocks the entire set.
    pub fn active_community_packs(
        &self,
        now_unix: u64,
        client_version: &str,
    ) -> Result<Vec<KnowledgePack>, TrustStoreError> {
        self.store.active_community_packs(now_unix, client_version)
    }

    /// Applies an offline root-authorized root-key rotation and persists its signed lineage.
    pub fn apply_root_rotation(
        &self,
        statement: &RootRotationStatement,
    ) -> Result<(), TrustStoreError> {
        self.store.apply_root_rotation(statement)
    }

    /// Applies an ordered sequence of root rotations. Each accepted statement is committed
    /// independently; callers must treat an error as a partially applied prefix and retry
    /// only with the remaining successor statements.
    pub fn apply_root_rotations(
        &self,
        statements: &[RootRotationStatement],
    ) -> Result<usize, TrustStoreError> {
        if statements.len() > 64 {
            return Err(TrustStoreError::InvalidState);
        }
        let mut newly_applied = 0;
        for statement in statements {
            if self.store.apply_root_rotation_if_new(statement)? {
                newly_applied += 1;
            }
        }
        Ok(newly_applied)
    }

    /// Applies an offline root-authorized release-key rotation statement.
    pub fn apply_key_rotation(
        &self,
        statement: &KeyRotationStatement,
    ) -> Result<(), TrustStoreError> {
        self.store.apply_rotation(statement)
    }

    /// Applies an offline root-authorized key revocation statement.
    pub fn apply_key_revocation(
        &self,
        statement: &KeyRevocationStatement,
    ) -> Result<(), TrustStoreError> {
        self.store.apply_revocation(statement)
    }

    /// Applies an offline root-authorized source revocation statement.
    pub fn apply_source_revocation(
        &self,
        statement: &SourceRevocationStatement,
    ) -> Result<(), TrustStoreError> {
        self.store.apply_source_revocation(statement)
    }

    /// Verifies and atomically applies a root-signed revocation snapshot.
    pub fn apply_revocation_snapshot(
        &self,
        snapshot: &SignedSourceRevocationSnapshot,
        now_unix: u64,
    ) -> Result<RevocationSnapshotStatus, TrustStoreError> {
        self.store
            .apply_source_revocation_snapshot(snapshot, now_unix)
    }

    /// Requires a currently valid (maximum 24-hour) signed revocation snapshot.
    pub fn require_fresh_revocation_snapshot(
        &self,
        now_unix: u64,
    ) -> Result<RevocationSnapshotStatus, TrustStoreError> {
        self.store.require_fresh_revocation_snapshot(now_unix)
    }

    /// Reads the persisted signed repository-index checkpoint without changing it.
    pub fn repository_index_status(
        &self,
    ) -> Result<Option<RepositoryIndexStatus>, TrustStoreError> {
        self.store.repository_index_status()
    }

    /// Reads the persisted signed revocation snapshot checkpoint without changing freshness state.
    pub fn revocation_snapshot_status(
        &self,
    ) -> Result<Option<RevocationSnapshotStatus>, TrustStoreError> {
        self.store.revocation_snapshot_status()
    }

    /// Reads persisted retry timing for a signed metadata refresh stream.
    pub fn repository_refresh_attempt(
        &self,
        kind: RepositoryRefreshKind,
    ) -> Result<Option<RepositoryRefreshAttempt>, TrustStoreError> {
        self.store.repository_refresh_attempt(kind)
    }

    /// Records a failed metadata refresh without retaining raw transport or server error text.
    pub fn record_repository_refresh_failure(
        &self,
        kind: RepositoryRefreshKind,
        attempted_at_unix: u64,
    ) -> Result<RepositoryRefreshAttempt, TrustStoreError> {
        self.store
            .record_repository_refresh_failure(kind, attempted_at_unix)
    }

    /// Clears persisted retry state after the corresponding metadata has been accepted.
    pub fn clear_repository_refresh_failure(
        &self,
        kind: RepositoryRefreshKind,
    ) -> Result<(), TrustStoreError> {
        self.store.clear_repository_refresh_failure(kind)
    }

    pub fn accepted_sequence(&self, source_id: &str) -> Result<Option<u64>, TrustStoreError> {
        self.store.highest_accepted_sequence(source_id)
    }

    pub fn source_revocation_sequence(
        &self,
        source_id: &str,
    ) -> Result<Option<u64>, TrustStoreError> {
        self.store.source_revocation_sequence(source_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_your_phone_knowledge::{KeyRole, PinnedKey};
    use ed25519_dalek::SigningKey;

    #[test]
    fn service_requires_explicit_trust_store_and_exposes_no_activation_api() {
        let signing = SigningKey::from_bytes(&[9; 32]);
        let public_key_hex = signing
            .verifying_key()
            .to_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let store = SqliteTrustStore::open_in_memory(vec![PinnedKey {
            key_id: "service-test-root".into(),
            public_key_hex,
            role: KeyRole::Root,
            valid_from_sequence: 1,
            revoked_at_sequence: None,
        }])
        .unwrap();
        let service = SignedKnowledgeService::new(Arc::new(store));
        assert_eq!(service.accepted_sequence("not-yet-accepted").unwrap(), None);
    }
}

pub mod repository_cache {
    //! Bounded content-addressed staging for knowledge payloads.
    //! Staging is not signature verification, editorial review, or activation.
    use sha2::{Digest, Sha256};
    use std::{
        fs::{self, File, OpenOptions},
        io::{Read, Write},
        path::{Path, PathBuf},
        sync::atomic::{AtomicU64, Ordering},
    };
    use thiserror::Error;
    pub const MAX_KNOWLEDGE_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
    #[derive(Debug, Error)]
    pub enum RepositoryCacheError {
        #[error("filesystem error: {0}")]
        Io(#[from] std::io::Error),
        #[error("payload is empty or exceeds 16 MiB")]
        PayloadSize,
        #[error("SHA-256 must be 64 lowercase hexadecimal characters")]
        InvalidDigest,
        #[error("payload digest mismatch")]
        DigestMismatch,
        #[error("cache root or shard is not a real directory")]
        UnsafeDirectory,
        #[error("cached entry failed integrity verification")]
        CorruptEntry,
    }
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct StagedKnowledgePayload {
        pub sha256: String,
        pub byte_length: usize,
        pub path: PathBuf,
    }
    fn digest_hex(bytes: &[u8]) -> String {
        let digest = Sha256::digest(bytes);
        let mut out = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
        }
        out
    }
    fn validate_digest(s: &str) -> Result<(), RepositoryCacheError> {
        if s.len() != 64
            || !s
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(RepositoryCacheError::InvalidDigest);
        }
        Ok(())
    }
    fn require_dir(p: &Path) -> Result<(), RepositoryCacheError> {
        let m = fs::symlink_metadata(p)?;
        if m.file_type().is_symlink() || !m.is_dir() {
            return Err(RepositoryCacheError::UnsafeDirectory);
        }
        Ok(())
    }
    /// Stage exact bytes under <root>/<digest-prefix>/<digest>.json. Root must be private per-user storage.
    pub fn stage_payload(
        root: impl AsRef<Path>,
        payload: &[u8],
        expected: &str,
    ) -> Result<StagedKnowledgePayload, RepositoryCacheError> {
        validate_digest(expected)?;
        if payload.is_empty() || payload.len() > MAX_KNOWLEDGE_PAYLOAD_BYTES {
            return Err(RepositoryCacheError::PayloadSize);
        }
        let digest = digest_hex(payload);
        if digest != expected {
            return Err(RepositoryCacheError::DigestMismatch);
        }
        let root = root.as_ref();
        fs::create_dir_all(root)?;
        require_dir(root)?;
        let root = fs::canonicalize(root)?;
        let shard = root.join(&digest[..2]);
        if !shard.exists() {
            match fs::create_dir(&shard) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        require_dir(&shard)?;
        let dest = shard.join(format!("{digest}.json"));
        match fs::symlink_metadata(&dest) {
            Ok(_) => {
                verify_file(&dest, &digest)?;
                return Ok(StagedKnowledgePayload {
                    sha256: digest,
                    byte_length: payload.len(),
                    path: dest,
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let n = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temp = shard.join(format!(".{digest}.{}.{}.tmp", std::process::id(), n));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        let result = (|| -> Result<(), std::io::Error> {
            file.write_all(payload)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temp, &dest)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result?;
        Ok(StagedKnowledgePayload {
            sha256: digest,
            byte_length: payload.len(),
            path: dest,
        })
    }
    /// Re-hash staged bytes immediately before handing them to the signature verifier.
    pub fn read_staged_payload(
        item: &StagedKnowledgePayload,
    ) -> Result<Vec<u8>, RepositoryCacheError> {
        validate_digest(&item.sha256)?;
        verify_file(&item.path, &item.sha256)?;
        let mut f = File::open(&item.path)?;
        let mut bytes = Vec::with_capacity(item.byte_length.min(MAX_KNOWLEDGE_PAYLOAD_BYTES));
        (&mut f)
            .take((MAX_KNOWLEDGE_PAYLOAD_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.is_empty() || bytes.len() > MAX_KNOWLEDGE_PAYLOAD_BYTES {
            return Err(RepositoryCacheError::PayloadSize);
        }
        if digest_hex(&bytes) != item.sha256 {
            return Err(RepositoryCacheError::CorruptEntry);
        }
        Ok(bytes)
    }
    fn verify_file(path: &Path, expected: &str) -> Result<(), RepositoryCacheError> {
        let m = fs::symlink_metadata(path)?;
        if m.file_type().is_symlink()
            || !m.is_file()
            || m.len() == 0
            || m.len() > MAX_KNOWLEDGE_PAYLOAD_BYTES as u64
        {
            return Err(RepositoryCacheError::CorruptEntry);
        }
        let mut file = File::open(path)?;
        let mut bytes = Vec::with_capacity(m.len() as usize);
        (&mut file)
            .take((MAX_KNOWLEDGE_PAYLOAD_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_KNOWLEDGE_PAYLOAD_BYTES || digest_hex(&bytes) != expected {
            return Err(RepositoryCacheError::CorruptEntry);
        }
        Ok(())
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        fn root() -> PathBuf {
            let n = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            std::env::temp_dir().join(format!("clean-phone-cache-{}-{n}", std::process::id()))
        }
        #[test]
        fn stages_and_reads() {
            let r = root();
            let p = b"payload";
            let d = digest_hex(p);
            let s = stage_payload(&r, p, &d).unwrap();
            assert_eq!(read_staged_payload(&s).unwrap(), p);
            fs::remove_dir_all(r).unwrap();
        }
        #[test]
        fn rejects_invalid_digest_size_and_mismatch() {
            let r = root();
            assert!(matches!(
                stage_payload(&r, b"x", &"A".repeat(64)),
                Err(RepositoryCacheError::InvalidDigest)
            ));
            assert!(matches!(
                stage_payload(&r, b"x", &"0".repeat(64)),
                Err(RepositoryCacheError::DigestMismatch)
            ));
            assert!(matches!(
                stage_payload(
                    &r,
                    &vec![b'x'; MAX_KNOWLEDGE_PAYLOAD_BYTES + 1],
                    &"0".repeat(64)
                ),
                Err(RepositoryCacheError::PayloadSize)
            ));
            assert!(!r.exists());
        }
        #[test]
        fn detects_corruption() {
            let r = root();
            let p = b"payload";
            let d = digest_hex(p);
            let s = stage_payload(&r, p, &d).unwrap();
            fs::write(&s.path, b"tampered").unwrap();
            assert!(matches!(
                read_staged_payload(&s),
                Err(RepositoryCacheError::CorruptEntry)
            ));
            fs::remove_dir_all(r).unwrap();
        }
        #[test]
        fn reuses_identical_entry() {
            let r = root();
            let p = b"same";
            let d = digest_hex(p);
            let a = stage_payload(&r, p, &d).unwrap();
            let b = stage_payload(&r, p, &d).unwrap();
            assert_eq!(a.path, b.path);
            fs::remove_dir_all(r).unwrap();
        }
    }
}
