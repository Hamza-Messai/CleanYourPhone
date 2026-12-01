//! Application boundary for durable signed-knowledge verification.
//!
//! Verification records anti-rollback state but does not activate a pack, promote editorial
//! trust, or authorize device operations. Callers must separately apply source review policy.

use std::sync::Arc;

use clean_your_phone_knowledge::{
    KeyRevocationStatement, KeyRotationStatement, SignedKnowledgePack,
    SignedSourceRevocationSnapshot, SourceRevocationStatement, VerifiedKnowledgePack,
};
use clean_your_phone_trust_store::{RevocationSnapshotStatus, SqliteTrustStore, TrustStoreError};

#[derive(Clone)]
pub struct SignedKnowledgeService {
    store: Arc<SqliteTrustStore>,
}

impl SignedKnowledgeService {
    pub fn new(store: Arc<SqliteTrustStore>) -> Self {
        Self { store }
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
        self.store.verify_and_accept(signed, payload, now_unix, client_version)
    }

    /// Applies an offline root-authorized release-key rotation statement.
    pub fn apply_key_rotation(&self, statement: &KeyRotationStatement) -> Result<(), TrustStoreError> {
        self.store.apply_rotation(statement)
    }

    /// Applies an offline root-authorized key revocation statement.
    pub fn apply_key_revocation(&self, statement: &KeyRevocationStatement) -> Result<(), TrustStoreError> {
        self.store.apply_revocation(statement)
    }

    /// Applies an offline root-authorized source revocation statement.
    pub fn apply_source_revocation(&self, statement: &SourceRevocationStatement) -> Result<(), TrustStoreError> {
        self.store.apply_source_revocation(statement)
    }

    /// Verifies and atomically applies a root-signed revocation snapshot.
    pub fn apply_revocation_snapshot(
        &self,
        snapshot: &SignedSourceRevocationSnapshot,
        now_unix: u64,
    ) -> Result<RevocationSnapshotStatus, TrustStoreError> {
        self.store.apply_source_revocation_snapshot(snapshot, now_unix)
    }

    /// Requires a currently valid (maximum 24-hour) signed revocation snapshot.
    pub fn require_fresh_revocation_snapshot(
        &self,
        now_unix: u64,
    ) -> Result<RevocationSnapshotStatus, TrustStoreError> {
        self.store.require_fresh_revocation_snapshot(now_unix)
    }

    pub fn accepted_sequence(&self, source_id: &str) -> Result<Option<u64>, TrustStoreError> {
        self.store.highest_accepted_sequence(source_id)
    }

    pub fn source_revocation_sequence(&self, source_id: &str) -> Result<Option<u64>, TrustStoreError> {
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
        let public_key_hex = signing.verifying_key().to_bytes().iter()
            .map(|byte| format!("{byte:02x}")).collect::<String>();
        let store = SqliteTrustStore::open_in_memory(vec![PinnedKey {
            key_id: "service-test-root".into(),
            public_key_hex,
            role: KeyRole::Root,
            valid_from_sequence: 1,
            revoked_at_sequence: None,
        }]).unwrap();
        let service = SignedKnowledgeService::new(Arc::new(store));
        assert_eq!(service.accepted_sequence("not-yet-accepted").unwrap(), None);
    }
}
