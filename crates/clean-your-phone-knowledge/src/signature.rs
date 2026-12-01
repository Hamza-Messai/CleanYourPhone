//! Ed25519 verification for signed, data-only knowledge packs.
//!
//! Verification does not fetch, persist, activate, or execute knowledge. A valid signature
//! establishes byte provenance only; it is not a safety verdict or mutation authorization.

use crate::{KnowledgePack, TrustLevel, ValidationStatus, parse_pack};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

const MANIFEST_DOMAIN: &[u8] = b"CleanYourPhone knowledge manifest v1\0";
const ROTATION_DOMAIN: &[u8] = b"CleanYourPhone release-key rotation v1\0";
const ROOT_ROTATION_DOMAIN: &[u8] = b"CleanYourPhone root-key rotation v1\0";
const REVOCATION_DOMAIN: &[u8] = b"CleanYourPhone key revocation v1\0";
const SOURCE_REVOCATION_DOMAIN: &[u8] = b"CleanYourPhone source revocation v1\0";
const REVOCATION_SNAPSHOT_DOMAIN: &[u8] = b"CleanYourPhone revocation snapshot v1\0";
const REPOSITORY_INDEX_DOMAIN: &[u8] = b"CleanYourPhone signed repository index v1\0";
const MAX_PACK_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Error, Clone, Eq, PartialEq)]
pub enum SignatureError {
    #[error("invalid key metadata")]
    InvalidKey,
    #[error("duplicate key identifier")]
    DuplicateKey,
    #[error("no trusted root key is configured")]
    MissingRootKey,
    #[error("unknown signing key")]
    UnknownKey,
    #[error("signing key is not authorized")]
    UnauthorizedKey,
    #[error("signing key is revoked or outside its validity window")]
    KeyNotValid,
    #[error("malformed key or signature encoding")]
    InvalidEncoding,
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("manifest metadata is invalid")]
    InvalidManifest,
    #[error("manifest is expired or not yet valid")]
    ManifestTime,
    #[error("client version is below the manifest minimum")]
    ClientVersion,
    #[error("payload digest does not match")]
    DigestMismatch,
    #[error("manifest does not describe this knowledge pack")]
    PackBindingMismatch,
    #[error("knowledge pack exceeds the size limit")]
    PackTooLarge,
    #[error("knowledge pack is not valid UTF-8")]
    InvalidUtf8,
    #[error("knowledge pack is invalid: {0}")]
    InvalidPack(String),
    #[error("knowledge sequence is not newer than the accepted sequence")]
    Rollback,
    #[error("key rotation statement is invalid")]
    InvalidRotation,
    #[error("root rotation statement is invalid")]
    InvalidRootRotation,
    #[error("key revocation statement is invalid")]
    InvalidRevocation,
    #[error("the final active root key cannot be revoked")]
    LastRootKey,
    #[error("source revocation statement is invalid")]
    InvalidSourceRevocation,
    #[error("revocation snapshot is invalid")]
    InvalidRevocationSnapshot,
    #[error("signed repository index is invalid")]
    InvalidRepositoryIndex,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyRole {
    Root,
    Release,
}

/// Public metadata only. Private key material must never be represented by this type.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedKey {
    pub key_id: String,
    /// 32 public-key bytes as 64 lowercase hexadecimal characters.
    pub public_key_hex: String,
    pub role: KeyRole,
    pub valid_from_sequence: u64,
    pub revoked_at_sequence: Option<u64>,
}

impl PinnedKey {
    fn public_key(&self) -> Result<VerifyingKey, SignatureError> {
        if !valid_key_id(&self.key_id)
            || self.public_key_hex.len() != 64
            || !self
                .public_key_hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || self
                .revoked_at_sequence
                .is_some_and(|n| n <= self.valid_from_sequence)
        {
            return Err(SignatureError::InvalidKey);
        }
        let bytes: [u8; 32] = decode_hex(&self.public_key_hex)?
            .try_into()
            .map_err(|_| SignatureError::InvalidEncoding)?;
        VerifyingKey::from_bytes(&bytes).map_err(|_| SignatureError::InvalidEncoding)
    }

    fn valid_for(&self, sequence: u64) -> bool {
        sequence >= self.valid_from_sequence
            && self.revoked_at_sequence.is_none_or(|n| sequence < n)
    }
}

/// Returns the compiled production trust roots. The fingerprint is checked against the
/// raw Ed25519 public-key bytes before the key can enter the trust store. This function
/// contains public material only; root signing keys must remain offline.
pub fn production_root_keys() -> Result<Vec<PinnedKey>, SignatureError> {
    const KEY_ID: &str = "root-168f760836b17abc";
    const PUBLIC_KEY_HEX: &str = "2dcdf1857c4fc69dadcd38e5420d61521e1170adee077a970354de56ee71819f";
    const EXPECTED_FINGERPRINT: &str =
        "168f760836b17abc01019b08dbf3ef427ffd5da857cd8b47e05b4f6b139809fb";

    let public_key = decode_hex(PUBLIC_KEY_HEX)?;
    if public_key.len() != 32 || hex(&Sha256::digest(&public_key)) != EXPECTED_FINGERPRINT {
        return Err(SignatureError::InvalidKey);
    }
    let root = PinnedKey {
        key_id: KEY_ID.into(),
        public_key_hex: PUBLIC_KEY_HEX.into(),
        role: KeyRole::Root,
        valid_from_sequence: 1,
        revoked_at_sequence: None,
    };
    Keyring::new(vec![root.clone()])?;
    Ok(vec![root])
}

/// A keyring is supplied by trusted application wiring, never by imported pack data.
#[derive(Clone, Debug)]
pub struct Keyring {
    keys: BTreeMap<String, PinnedKey>,
}

impl Keyring {
    pub fn new(keys: Vec<PinnedKey>) -> Result<Self, SignatureError> {
        let mut registry = BTreeMap::new();
        for key in keys {
            key.public_key()?;
            if registry.insert(key.key_id.clone(), key).is_some() {
                return Err(SignatureError::DuplicateKey);
            }
        }
        if !registry
            .values()
            .any(|k| k.role == KeyRole::Root && k.revoked_at_sequence.is_none())
        {
            return Err(SignatureError::MissingRootKey);
        }
        Ok(Self { keys: registry })
    }

    pub fn keys(&self) -> impl Iterator<Item = &PinnedKey> {
        self.keys.values()
    }

    fn verify(
        &self,
        key_id: &str,
        role: KeyRole,
        sequence: u64,
        message: &[u8],
        signature_hex: &str,
    ) -> Result<(), SignatureError> {
        let key = self.keys.get(key_id).ok_or(SignatureError::UnknownKey)?;
        if key.role != role {
            return Err(SignatureError::UnauthorizedKey);
        }
        if !key.valid_for(sequence) {
            return Err(SignatureError::KeyNotValid);
        }
        if signature_hex.len() != 128 || !signature_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(SignatureError::InvalidEncoding);
        }
        let bytes: [u8; 64] = decode_hex(signature_hex)?
            .try_into()
            .map_err(|_| SignatureError::InvalidEncoding)?;
        key.public_key()?
            .verify_strict(message, &Signature::from_bytes(&bytes))
            .map_err(|_| SignatureError::InvalidSignature)
    }

    /// Adds a release key only when authorized by a currently valid pinned root.
    pub fn apply_rotation(&self, statement: &KeyRotationStatement) -> Result<Self, SignatureError> {
        if statement.new_key.role != KeyRole::Release
            || statement.new_key.revoked_at_sequence.is_some()
            || statement.new_key.valid_from_sequence != statement.sequence
            || self.keys.contains_key(&statement.new_key.key_id)
        {
            return Err(SignatureError::InvalidRotation);
        }
        statement
            .new_key
            .public_key()
            .map_err(|_| SignatureError::InvalidRotation)?;
        let message = statement.signing_bytes()?;
        self.verify(
            &statement.root_key_id,
            KeyRole::Root,
            statement.sequence,
            &message,
            &statement.signature_hex,
        )
        .map_err(|_| SignatureError::InvalidRotation)?;
        let mut next = self.clone();
        next.keys
            .insert(statement.new_key.key_id.clone(), statement.new_key.clone());
        Ok(next)
    }

    /// Rotates an active root using a statement signed by the outgoing root.
    /// The new root becomes valid exactly when the old root is revoked.
    pub fn apply_root_rotation(
        &self,
        statement: &RootRotationStatement,
    ) -> Result<Self, SignatureError> {
        if statement.effective_sequence <= statement.sequence
            || statement.new_root.role != KeyRole::Root
            || statement.new_root.revoked_at_sequence.is_some()
            || statement.new_root.valid_from_sequence != statement.effective_sequence
            || self.keys.contains_key(&statement.new_root.key_id)
            || self
                .keys
                .values()
                .any(|key| key.public_key_hex == statement.new_root.public_key_hex)
        {
            return Err(SignatureError::InvalidRootRotation);
        }
        statement
            .new_root
            .public_key()
            .map_err(|_| SignatureError::InvalidRootRotation)?;
        let old_root = self
            .keys
            .get(&statement.old_root_key_id)
            .ok_or(SignatureError::InvalidRootRotation)?;
        if old_root.role != KeyRole::Root
            || !old_root.valid_for(statement.sequence)
            || statement.effective_sequence <= old_root.valid_from_sequence
            || statement.new_root.public_key_hex == old_root.public_key_hex
        {
            return Err(SignatureError::InvalidRootRotation);
        }
        let message = statement.signing_bytes()?;
        self.verify(
            &statement.old_root_key_id,
            KeyRole::Root,
            statement.sequence,
            &message,
            &statement.signature_hex,
        )
        .map_err(|_| SignatureError::InvalidRootRotation)?;

        let mut next = self.clone();
        next.keys
            .get_mut(&statement.old_root_key_id)
            .ok_or(SignatureError::InvalidRootRotation)?
            .revoked_at_sequence = Some(statement.effective_sequence);
        next.keys.insert(
            statement.new_root.key_id.clone(),
            statement.new_root.clone(),
        );
        if !next
            .keys
            .values()
            .any(|key| key.role == KeyRole::Root && key.revoked_at_sequence.is_none())
        {
            return Err(SignatureError::MissingRootKey);
        }
        Ok(next)
    }

    /// Verifies a root-signed source revocation statement without changing key state.
    pub fn verify_source_revocation(
        &self,
        statement: &SourceRevocationStatement,
    ) -> Result<(), SignatureError> {
        let message = statement.signing_bytes()?;
        self.verify(
            &statement.root_key_id,
            KeyRole::Root,
            statement.effective_sequence,
            &message,
            &statement.signature_hex,
        )
        .map_err(|_| SignatureError::InvalidSourceRevocation)
    }

    /// Verifies a root-signed snapshot and every included source-revocation statement.
    pub fn verify_source_revocation_snapshot(
        &self,
        snapshot: &SignedSourceRevocationSnapshot,
        now_unix: u64,
    ) -> Result<(), SignatureError> {
        if now_unix < snapshot.issued_at_unix
            || now_unix >= snapshot.expires_at_unix
            || now_unix - snapshot.issued_at_unix > 86_400
        {
            return Err(SignatureError::InvalidRevocationSnapshot);
        }
        let bytes = snapshot.signing_bytes()?;
        self.verify(
            &snapshot.root_key_id,
            KeyRole::Root,
            snapshot.sequence,
            &bytes,
            &snapshot.signature_hex,
        )
        .map_err(|_| SignatureError::InvalidRevocationSnapshot)?;
        for statement in &snapshot.statements {
            self.verify_source_revocation(statement)?;
        }
        Ok(())
    }

    /// Applies a root-authorized key revocation. The effective sequence is inclusive.
    pub fn apply_revocation(
        &self,
        statement: &KeyRevocationStatement,
    ) -> Result<Self, SignatureError> {
        let target = self
            .keys
            .get(&statement.revoked_key_id)
            .ok_or(SignatureError::UnknownKey)?;
        if statement.effective_sequence <= target.valid_from_sequence {
            return Err(SignatureError::InvalidRevocation);
        }
        if target.role == KeyRole::Root
            && self
                .keys
                .values()
                .filter(|k| k.role == KeyRole::Root && k.revoked_at_sequence.is_none())
                .count()
                <= 1
        {
            return Err(SignatureError::LastRootKey);
        }
        if statement.effective_sequence == 0
            || statement.reason.trim().is_empty()
            || statement.reason.len() > 256
            || statement.reason.chars().any(char::is_control)
        {
            return Err(SignatureError::InvalidRevocation);
        }
        let message = statement.signing_bytes()?;
        self.verify(
            &statement.root_key_id,
            KeyRole::Root,
            statement.effective_sequence,
            &message,
            &statement.signature_hex,
        )
        .map_err(|_| SignatureError::InvalidRevocation)?;
        let mut next = self.clone();
        let target = next
            .keys
            .get_mut(&statement.revoked_key_id)
            .ok_or(SignatureError::UnknownKey)?;
        if target
            .revoked_at_sequence
            .is_some_and(|n| n <= statement.effective_sequence)
        {
            return Err(SignatureError::InvalidRevocation);
        }
        target.revoked_at_sequence = Some(statement.effective_sequence);
        Ok(next)
    }
}

/// Canonical signed metadata. JSON serialization is not signed; signing_bytes is authoritative.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPackManifest {
    pub source_id: String,
    pub pack_id: String,
    pub pack_version: String,
    pub sequence: u64,
    pub payload_sha256: String,
    pub key_id: String,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub min_client_version: String,
}

impl SignedPackManifest {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, SignatureError> {
        if !valid_slug(&self.source_id)
            || !valid_slug(&self.pack_id)
            || !valid_key_id(&self.key_id)
            || !valid_version(&self.pack_version)
            || !valid_version(&self.min_client_version)
            || self.sequence == 0
            || self.created_at_unix == 0
            || self.expires_at_unix <= self.created_at_unix
            || self.payload_sha256.len() != 64
            || !self
                .payload_sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(SignatureError::InvalidManifest);
        }
        let mut out = MANIFEST_DOMAIN.to_vec();
        put_u32(&mut out, 1);
        for value in [&self.source_id, &self.pack_id, &self.pack_version] {
            put_field(&mut out, value)?;
        }
        out.extend_from_slice(&self.sequence.to_be_bytes());
        put_field(&mut out, &self.payload_sha256)?;
        put_field(&mut out, &self.key_id)?;
        out.extend_from_slice(&self.created_at_unix.to_be_bytes());
        out.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        put_field(&mut out, &self.min_client_version)?;
        Ok(out)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedKnowledgePack {
    pub manifest: SignedPackManifest,
    pub signature_hex: String,
}

#[derive(Clone, Debug)]
pub struct VerifiedKnowledgePack {
    pub pack: KnowledgePack,
    pub manifest: SignedPackManifest,
    pub payload_sha256: String,
}

/// Verifies exact payload bytes. The optional high-water mark is safe only when loaded from
/// a trusted durable monotonic store. This function never activates or persists a pack.
pub fn verify_signed_pack(
    signed: &SignedKnowledgePack,
    pack_bytes: &[u8],
    keyring: &Keyring,
    now_unix: u64,
    client_version: &str,
    highest_accepted_sequence: Option<u64>,
) -> Result<VerifiedKnowledgePack, SignatureError> {
    if pack_bytes.len() > MAX_PACK_BYTES {
        return Err(SignatureError::PackTooLarge);
    }
    let m = &signed.manifest;
    if now_unix < m.created_at_unix || now_unix >= m.expires_at_unix {
        return Err(SignatureError::ManifestTime);
    }
    if compare_versions(client_version, &m.min_client_version).is_none_or(|v| v.is_lt()) {
        return Err(SignatureError::ClientVersion);
    }
    if highest_accepted_sequence.is_some_and(|n| m.sequence <= n) {
        return Err(SignatureError::Rollback);
    }
    keyring.verify(
        &m.key_id,
        KeyRole::Release,
        m.sequence,
        &m.signing_bytes()?,
        &signed.signature_hex,
    )?;
    let digest = hex(&Sha256::digest(pack_bytes));
    if digest != m.payload_sha256 {
        return Err(SignatureError::DigestMismatch);
    }
    let json = std::str::from_utf8(pack_bytes).map_err(|_| SignatureError::InvalidUtf8)?;
    let mut pack = parse_pack(json).map_err(|e| SignatureError::InvalidPack(e.to_string()))?;
    if pack.source.source_id != m.source_id
        || pack.pack_id != m.pack_id
        || pack.pack_version != m.pack_version
    {
        return Err(SignatureError::PackBindingMismatch);
    }
    pack.source.validation = ValidationStatus::SignatureValid;
    // Cryptographic provenance does not imply editorial review or automatic activation.
    pack.source.trust = TrustLevel::Unverified;
    Ok(VerifiedKnowledgePack {
        pack,
        manifest: m.clone(),
        payload_sha256: digest,
    })
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRotationStatement {
    pub root_key_id: String,
    pub sequence: u64,
    pub new_key: PinnedKey,
    pub signature_hex: String,
}

impl KeyRotationStatement {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, SignatureError> {
        if self.new_key.role != KeyRole::Release
            || self.new_key.revoked_at_sequence.is_some()
            || self.new_key.valid_from_sequence != self.sequence
        {
            return Err(SignatureError::InvalidRotation);
        }
        self.new_key.public_key()?;
        let mut out = ROTATION_DOMAIN.to_vec();
        put_field(&mut out, &self.root_key_id)?;
        out.extend_from_slice(&self.sequence.to_be_bytes());
        put_field(&mut out, &self.new_key.key_id)?;
        put_field(&mut out, &self.new_key.public_key_hex)?;
        out.push(1);
        out.extend_from_slice(&self.new_key.valid_from_sequence.to_be_bytes());
        Ok(out)
    }
}

/// Root-authorized transition from one pinned root to its successor.
/// The outgoing root signs at sequence; the new root takes over at effective_sequence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootRotationStatement {
    pub old_root_key_id: String,
    pub sequence: u64,
    pub effective_sequence: u64,
    pub new_root: PinnedKey,
    pub signature_hex: String,
}

impl RootRotationStatement {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, SignatureError> {
        if !valid_key_id(&self.old_root_key_id)
            || self.sequence == 0
            || self.effective_sequence <= self.sequence
            || self.new_root.role != KeyRole::Root
            || self.new_root.revoked_at_sequence.is_some()
            || self.new_root.valid_from_sequence != self.effective_sequence
        {
            return Err(SignatureError::InvalidRootRotation);
        }
        self.new_root
            .public_key()
            .map_err(|_| SignatureError::InvalidRootRotation)?;
        let mut out = ROOT_ROTATION_DOMAIN.to_vec();
        put_field(&mut out, &self.old_root_key_id)?;
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.effective_sequence.to_be_bytes());
        put_field(&mut out, &self.new_root.key_id)?;
        put_field(&mut out, &self.new_root.public_key_hex)?;
        out.extend_from_slice(&self.new_root.valid_from_sequence.to_be_bytes());
        Ok(out)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRevocationStatement {
    pub root_key_id: String,
    pub revoked_key_id: String,
    pub effective_sequence: u64,
    pub issued_at_unix: u64,
    pub reason: String,
    pub signature_hex: String,
}

impl KeyRevocationStatement {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, SignatureError> {
        if !valid_key_id(&self.root_key_id)
            || !valid_key_id(&self.revoked_key_id)
            || self.issued_at_unix == 0
            || self.effective_sequence == 0
            || self.reason.trim().is_empty()
            || self.reason.len() > 256
            || self.reason.chars().any(char::is_control)
        {
            return Err(SignatureError::InvalidRevocation);
        }
        let mut out = REVOCATION_DOMAIN.to_vec();
        put_field(&mut out, &self.root_key_id)?;
        put_field(&mut out, &self.revoked_key_id)?;
        out.extend_from_slice(&self.effective_sequence.to_be_bytes());
        out.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        put_field(&mut out, &self.reason)?;
        Ok(out)
    }
}

/// Root-authorized revocation of a knowledge source from an inclusive sequence onward.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRevocationStatement {
    pub root_key_id: String,
    pub source_id: String,
    pub effective_sequence: u64,
    pub issued_at_unix: u64,
    pub reason: String,
    pub signature_hex: String,
}

impl SourceRevocationStatement {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, SignatureError> {
        if !valid_key_id(&self.root_key_id)
            || !valid_slug(&self.source_id)
            || self.effective_sequence == 0
            || self.issued_at_unix == 0
            || self.reason.trim().is_empty()
            || self.reason.len() > 256
            || self.reason.chars().any(char::is_control)
        {
            return Err(SignatureError::InvalidSourceRevocation);
        }
        let mut out = SOURCE_REVOCATION_DOMAIN.to_vec();
        put_field(&mut out, &self.root_key_id)?;
        put_field(&mut out, &self.source_id)?;
        out.extend_from_slice(&self.effective_sequence.to_be_bytes());
        out.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        put_field(&mut out, &self.reason)?;
        Ok(out)
    }
}

/// Root-signed, monotonically sequenced snapshot of source revocations.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSourceRevocationSnapshot {
    pub root_key_id: String,
    pub sequence: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub statements: Vec<SourceRevocationStatement>,
    pub signature_hex: String,
}

impl SignedSourceRevocationSnapshot {
    /// Canonical bytes bind the ordered statement contents and their individual signatures.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, SignatureError> {
        if !valid_key_id(&self.root_key_id)
            || self.sequence == 0
            || self.issued_at_unix == 0
            || self.expires_at_unix <= self.issued_at_unix
            || self.expires_at_unix - self.issued_at_unix > 86_400
            || self.statements.len() > 10_000
        {
            return Err(SignatureError::InvalidRevocationSnapshot);
        }
        let mut out = REVOCATION_SNAPSHOT_DOMAIN.to_vec();
        put_field(&mut out, &self.root_key_id)?;
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        out.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        put_u32(
            &mut out,
            u32::try_from(self.statements.len())
                .map_err(|_| SignatureError::InvalidRevocationSnapshot)?,
        );
        let mut previous: Option<&str> = None;
        for statement in &self.statements {
            if previous.is_some_and(|value| value >= statement.source_id.as_str())
                || statement.issued_at_unix > self.issued_at_unix
            {
                return Err(SignatureError::InvalidRevocationSnapshot);
            }
            previous = Some(&statement.source_id);
            let bytes = statement.signing_bytes()?;
            put_u32(
                &mut out,
                u32::try_from(bytes.len())
                    .map_err(|_| SignatureError::InvalidRevocationSnapshot)?,
            );
            out.extend_from_slice(&bytes);
            put_field(&mut out, &statement.signature_hex)?;
        }
        Ok(out)
    }
}

fn put_field(out: &mut Vec<u8>, value: &str) -> Result<(), SignatureError> {
    let len = u32::try_from(value.len()).map_err(|_| SignatureError::InvalidManifest)?;
    put_u32(out, len);
    out.extend_from_slice(value.as_bytes());
    Ok(())
}
fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}
fn valid_key_id(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && v.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

/// One immutable pack-manifest reference advertised by a root-signed repository index.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryIndexEntry {
    pub source_id: String,
    pub pack_id: String,
    pub pack_version: String,
    pub pack_sequence: u64,
    pub manifest_path: String,
    pub manifest_sha256: String,
}

impl RepositoryIndexEntry {
    fn validate(&self) -> Result<(), SignatureError> {
        if !valid_slug(&self.source_id)
            || !valid_slug(&self.pack_id)
            || !valid_version(&self.pack_version)
            || self.pack_sequence == 0
            || self.manifest_sha256.len() != 64
            || !self
                .manifest_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || self.manifest_path.is_empty()
            || self.manifest_path.len() > 512
            || self.manifest_path.starts_with('/')
            || self.manifest_path.contains('\\')
            || self.manifest_path.contains('?')
            || self.manifest_path.contains('#')
            || self.manifest_path.split('/').any(|part| {
                part.is_empty()
                    || part == "."
                    || part == ".."
                    || !part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            })
        {
            return Err(SignatureError::InvalidRepositoryIndex);
        }
        Ok(())
    }
}

/// Root-signed, bounded discovery document. Entries are canonicalized by source and pack ID.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedKnowledgeRepositoryIndex {
    pub root_key_id: String,
    pub sequence: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub entries: Vec<RepositoryIndexEntry>,
    pub signature_hex: String,
}

impl SignedKnowledgeRepositoryIndex {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, SignatureError> {
        if !valid_key_id(&self.root_key_id)
            || self.sequence == 0
            || self.issued_at_unix == 0
            || self.expires_at_unix <= self.issued_at_unix
            || self.expires_at_unix - self.issued_at_unix > 86_400
            || self.entries.is_empty()
            || self.entries.len() > 4096
        {
            return Err(SignatureError::InvalidRepositoryIndex);
        }
        let mut out = REPOSITORY_INDEX_DOMAIN.to_vec();
        put_field(&mut out, &self.root_key_id)?;
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        out.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        put_u32(
            &mut out,
            u32::try_from(self.entries.len())
                .map_err(|_| SignatureError::InvalidRepositoryIndex)?,
        );
        let mut previous: Option<(&str, &str)> = None;
        for entry in &self.entries {
            entry.validate()?;
            let identity = (entry.source_id.as_str(), entry.pack_id.as_str());
            if previous.is_some_and(|value| value >= identity) {
                return Err(SignatureError::InvalidRepositoryIndex);
            }
            previous = Some(identity);
            put_field(&mut out, &entry.source_id)?;
            put_field(&mut out, &entry.pack_id)?;
            put_field(&mut out, &entry.pack_version)?;
            out.extend_from_slice(&entry.pack_sequence.to_be_bytes());
            put_field(&mut out, &entry.manifest_path)?;
            put_field(&mut out, &entry.manifest_sha256)?;
        }
        Ok(out)
    }

    /// Verify root authorization, freshness, and an optional caller-persisted anti-rollback mark.
    /// This method is read-only; it never persists the sequence or activates listed packs.
    pub fn verify(
        &self,
        keyring: &Keyring,
        now_unix: u64,
        highest_accepted_sequence: Option<u64>,
    ) -> Result<(), SignatureError> {
        if now_unix < self.issued_at_unix
            || now_unix >= self.expires_at_unix
            || now_unix - self.issued_at_unix > 86_400
            || highest_accepted_sequence.is_some_and(|n| self.sequence <= n)
        {
            return Err(SignatureError::InvalidRepositoryIndex);
        }
        let bytes = self.signing_bytes()?;
        keyring
            .verify(
                &self.root_key_id,
                KeyRole::Root,
                self.sequence,
                &bytes,
                &self.signature_hex,
            )
            .map_err(|_| SignatureError::InvalidRepositoryIndex)
    }
}

fn valid_slug(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 96
        && v.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}
fn valid_version(v: &str) -> bool {
    let p: Vec<_> = v.split('.').collect();
    p.len() == 3
        && p.iter()
            .all(|x| !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit()))
}
fn compare_versions(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    fn parse(v: &str) -> Option<[u64; 3]> {
        let p: Vec<_> = v.split('.').collect();
        if p.len() != 3 {
            return None;
        }
        Some([p[0].parse().ok()?, p[1].parse().ok()?, p[2].parse().ok()?])
    }
    Some(parse(a)?.cmp(&parse(b)?))
}
fn decode_hex(v: &str) -> Result<Vec<u8>, SignatureError> {
    let (chunks, remainder) = v.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(SignatureError::InvalidEncoding);
    }
    chunks
        .iter()
        .map(|pair| {
            let h = (pair[0] as char)
                .to_digit(16)
                .ok_or(SignatureError::InvalidEncoding)?;
            let l = (pair[1] as char)
                .to_digit(16)
                .ok_or(SignatureError::InvalidEncoding)?;
            Ok(((h << 4) | l) as u8)
        })
        .collect()
}
fn hex(v: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(v.len() * 2);
    for b in v {
        out.push(H[(b >> 4) as usize] as char);
        out.push(H[(b & 15) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn production_root_matches_the_owner_supplied_fingerprint() {
        let roots = production_root_keys().unwrap();
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].key_id, "root-168f760836b17abc");
        assert_eq!(
            roots[0].public_key_hex,
            "2dcdf1857c4fc69dadcd38e5420d61521e1170adee077a970354de56ee71819f"
        );
        let bytes = decode_hex(&roots[0].public_key_hex).unwrap();
        assert_eq!(
            hex(&Sha256::digest(bytes)),
            "168f760836b17abc01019b08dbf3ef427ffd5da857cd8b47e05b4f6b139809fb"
        );
        assert_eq!(roots[0].role, KeyRole::Root);
        assert_eq!(roots[0].valid_from_sequence, 1);
    }

    fn sk(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }
    fn record(id: &str, role: KeyRole, key: &SigningKey, from: u64) -> PinnedKey {
        PinnedKey {
            key_id: id.into(),
            public_key_hex: hex(key.verifying_key().as_bytes()),
            role,
            valid_from_sequence: from,
            revoked_at_sequence: None,
        }
    }
    fn fixture() -> (Vec<u8>, SignedKnowledgePack, Keyring, SigningKey) {
        let root = sk(11);
        let release = sk(22);
        let bytes = include_bytes!("../data/baseline.v1.json").to_vec();
        let pack = parse_pack(std::str::from_utf8(&bytes).unwrap()).unwrap();
        let manifest = SignedPackManifest {
            source_id: pack.source.source_id,
            pack_id: pack.pack_id,
            pack_version: pack.pack_version,
            sequence: 1,
            payload_sha256: hex(&Sha256::digest(&bytes)),
            key_id: "release-1".into(),
            created_at_unix: 100,
            expires_at_unix: 1000,
            min_client_version: "0.1.0".into(),
        };
        let signature = release.sign(&manifest.signing_bytes().unwrap());
        let signed = SignedKnowledgePack {
            manifest,
            signature_hex: hex(&signature.to_bytes()),
        };
        let keys = Keyring::new(vec![
            record("root-1", KeyRole::Root, &root, 1),
            record("release-1", KeyRole::Release, &release, 1),
        ])
        .unwrap();
        (bytes, signed, keys, root)
    }

    #[test]
    fn root_signed_repository_index_validates_order_paths_freshness_and_rollback() {
        let (_, _, keys, root) = fixture();
        let mut index = SignedKnowledgeRepositoryIndex {
            root_key_id: "root-1".into(),
            sequence: 7,
            issued_at_unix: 100,
            expires_at_unix: 900,
            entries: vec![RepositoryIndexEntry {
                source_id: "community".into(),
                pack_id: "android-core".into(),
                pack_version: "1.2.3".into(),
                pack_sequence: 4,
                manifest_path: "manifests/android-core-1.2.3.json".into(),
                manifest_sha256: "a".repeat(64),
            }],
            signature_hex: String::new(),
        };
        index.signature_hex = hex(&root.sign(&index.signing_bytes().unwrap()).to_bytes());
        assert!(index.verify(&keys, 500, Some(6)).is_ok());
        assert_eq!(
            index.verify(&keys, 500, Some(7)).unwrap_err(),
            SignatureError::InvalidRepositoryIndex
        );
        assert_eq!(
            index.verify(&keys, 900, None).unwrap_err(),
            SignatureError::InvalidRepositoryIndex
        );

        let mut traversal = index.clone();
        traversal.entries[0].manifest_path = "../outside.json".into();
        assert_eq!(
            traversal.signing_bytes().unwrap_err(),
            SignatureError::InvalidRepositoryIndex
        );

        let mut duplicate = index.clone();
        duplicate.entries.push(duplicate.entries[0].clone());
        assert_eq!(
            duplicate.signing_bytes().unwrap_err(),
            SignatureError::InvalidRepositoryIndex
        );
    }

    #[test]
    fn verifies_exact_payload_without_promoting_editorial_trust() {
        let (bytes, signed, keys, _) = fixture();
        let result = verify_signed_pack(&signed, &bytes, &keys, 500, "0.1.0", None).unwrap();
        assert_eq!(
            result.pack.source.validation,
            ValidationStatus::SignatureValid
        );
        assert_eq!(result.pack.source.trust, TrustLevel::Unverified);
    }
    #[test]
    fn rejects_tampering_expiry_unknown_key_and_rollback() {
        let (bytes, signed, keys, _) = fixture();
        let mut altered = bytes.clone();
        altered.push(b' ');
        assert_eq!(
            verify_signed_pack(&signed, &altered, &keys, 500, "0.1.0", None).unwrap_err(),
            SignatureError::DigestMismatch
        );
        assert_eq!(
            verify_signed_pack(&signed, &bytes, &keys, 1000, "0.1.0", None).unwrap_err(),
            SignatureError::ManifestTime
        );
        assert_eq!(
            verify_signed_pack(&signed, &bytes, &keys, 500, "0.1.0", Some(1)).unwrap_err(),
            SignatureError::Rollback
        );
        let mut unknown = signed.clone();
        unknown.manifest.key_id = "unknown".into();
        assert_eq!(
            verify_signed_pack(&unknown, &bytes, &keys, 500, "0.1.0", None).unwrap_err(),
            SignatureError::UnknownKey
        );
    }
    #[test]
    fn root_rotation_requires_outgoing_root_signature_and_transfers_at_effective_sequence() {
        let (_, _, keys, old_root) = fixture();
        let next_root = sk(44);
        let mut statement = RootRotationStatement {
            old_root_key_id: "root-1".into(),
            sequence: 2,
            effective_sequence: 3,
            new_root: record("root-2", KeyRole::Root, &next_root, 3),
            signature_hex: String::new(),
        };
        statement.signature_hex = hex(&old_root
            .sign(&statement.signing_bytes().unwrap())
            .to_bytes());

        let rotated = keys.apply_root_rotation(&statement).unwrap();
        assert!(
            !rotated
                .keys()
                .find(|key| key.key_id == "root-1")
                .unwrap()
                .valid_for(3)
        );
        assert!(
            rotated
                .keys()
                .find(|key| key.key_id == "root-2")
                .unwrap()
                .valid_for(3)
        );

        let forged = RootRotationStatement {
            signature_hex: "00".repeat(64),
            ..statement.clone()
        };
        assert_eq!(
            keys.apply_root_rotation(&forged).unwrap_err(),
            SignatureError::InvalidRootRotation
        );

        let mut bad_overlap = statement.clone();
        bad_overlap.effective_sequence = 2;
        bad_overlap.new_root.valid_from_sequence = 2;
        assert_eq!(
            bad_overlap.signing_bytes().unwrap_err(),
            SignatureError::InvalidRootRotation
        );
        let mut same_key = statement;
        same_key.new_root.public_key_hex = old_root
            .verifying_key()
            .to_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        same_key.signature_hex = hex(&old_root.sign(&same_key.signing_bytes().unwrap()).to_bytes());
        assert_eq!(
            keys.apply_root_rotation(&same_key).unwrap_err(),
            SignatureError::InvalidRootRotation
        );
    }

    #[test]
    fn root_can_rotate_and_revoke_release_keys() {
        let (_, _, keys, root) = fixture();
        let next = sk(33);
        let mut rotation = KeyRotationStatement {
            root_key_id: "root-1".into(),
            sequence: 2,
            new_key: record("release-2", KeyRole::Release, &next, 2),
            signature_hex: String::new(),
        };
        rotation.signature_hex = hex(&root.sign(&rotation.signing_bytes().unwrap()).to_bytes());
        let rotated = keys.apply_rotation(&rotation).unwrap();
        let mut revoke = KeyRevocationStatement {
            root_key_id: "root-1".into(),
            revoked_key_id: "release-1".into(),
            effective_sequence: 3,
            issued_at_unix: 200,
            reason: "scheduled replacement".into(),
            signature_hex: String::new(),
        };
        revoke.signature_hex = hex(&root.sign(&revoke.signing_bytes().unwrap()).to_bytes());
        let revoked = rotated.apply_revocation(&revoke).unwrap();
        assert!(
            !revoked
                .keys()
                .find(|k| k.key_id == "release-1")
                .unwrap()
                .valid_for(3)
        );
    }
    #[test]
    fn revoked_release_key_cannot_verify_at_or_after_effective_sequence() {
        let (_, _, keys, root) = fixture();
        let mut revoke = KeyRevocationStatement {
            root_key_id: "root-1".into(),
            revoked_key_id: "release-1".into(),
            effective_sequence: 3,
            issued_at_unix: 200,
            reason: "compromised key".into(),
            signature_hex: String::new(),
        };
        revoke.signature_hex = hex(&root.sign(&revoke.signing_bytes().unwrap()).to_bytes());
        let updated = keys.apply_revocation(&revoke).unwrap();
        let release = sk(22);
        let message = b"test after revocation";
        let signature = hex(&release.sign(message).to_bytes());
        assert_eq!(
            updated
                .verify("release-1", KeyRole::Release, 3, message, &signature)
                .unwrap_err(),
            SignatureError::KeyNotValid
        );
    }

    #[test]
    fn refuses_to_revoke_the_only_trusted_root() {
        let (_, _, keys, root) = fixture();
        let mut revoke = KeyRevocationStatement {
            root_key_id: "root-1".into(),
            revoked_key_id: "root-1".into(),
            effective_sequence: 3,
            issued_at_unix: 200,
            reason: "rotation".into(),
            signature_hex: String::new(),
        };
        revoke.signature_hex = hex(&root.sign(&revoke.signing_bytes().unwrap()).to_bytes());
        assert_eq!(
            keys.apply_revocation(&revoke).unwrap_err(),
            SignatureError::LastRootKey
        );
    }

    #[test]
    fn requires_root_and_rejects_duplicate_key_ids() {
        let release = sk(22);
        let rec = record("release-1", KeyRole::Release, &release, 1);
        assert_eq!(
            Keyring::new(vec![rec.clone()]).unwrap_err(),
            SignatureError::MissingRootKey
        );
        let root = sk(11);
        assert_eq!(
            Keyring::new(vec![
                record("root-1", KeyRole::Root, &root, 1),
                rec.clone(),
                rec
            ])
            .unwrap_err(),
            SignatureError::DuplicateKey
        );
    }
    #[test]
    fn rejects_old_client_version() {
        let (bytes, signed, keys, _) = fixture();
        assert_eq!(
            verify_signed_pack(&signed, &bytes, &keys, 500, "0.0.9", None).unwrap_err(),
            SignatureError::ClientVersion
        );
    }
    #[test]
    fn signed_key_metadata_rejects_unknown_json_fields() {
        let json = r#"{
            "key_id":"root-1",
            "public_key_hex":"0000000000000000000000000000000000000000000000000000000000000000",
            "role":"root",
            "valid_from_sequence":1,
            "revoked_at_sequence":null,
            "unexpected":true
        }"#;
        assert!(serde_json::from_str::<PinnedKey>(json).is_err());
    }

    #[test]
    fn revocation_snapshot_requires_sorted_unique_source_ids() {
        let make = |source_id: &str| SourceRevocationStatement {
            root_key_id: "root-1".into(),
            source_id: source_id.into(),
            effective_sequence: 2,
            issued_at_unix: 100,
            reason: "compromised".into(),
            signature_hex: "00".repeat(64),
        };
        let mut snapshot = SignedSourceRevocationSnapshot {
            root_key_id: "root-1".into(),
            sequence: 1,
            issued_at_unix: 100,
            expires_at_unix: 200,
            statements: vec![make("z-source"), make("a-source")],
            signature_hex: "00".repeat(64),
        };
        assert_eq!(
            snapshot.signing_bytes().unwrap_err(),
            SignatureError::InvalidRevocationSnapshot
        );
        snapshot.statements.reverse();
        assert!(snapshot.signing_bytes().is_ok());
        snapshot.statements.push(make("z-source"));
        assert_eq!(
            snapshot.signing_bytes().unwrap_err(),
            SignatureError::InvalidRevocationSnapshot
        );
    }
}
