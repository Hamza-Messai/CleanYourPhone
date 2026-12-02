//! HTTPS-only, bounded transport for signed knowledge repository metadata and payloads.
//! Network bytes remain untrusted until the caller verifies signatures and policy.
use crate::signed_knowledge::repository_cache::{
    MAX_KNOWLEDGE_PAYLOAD_BYTES, RepositoryCacheError, StagedKnowledgePayload, stage_payload,
};
use crate::signed_knowledge::{SignedKnowledgeService, VerifiedRepositoryResponse};
use clean_your_phone_knowledge::{
    RepositoryIndexEntry, RootRotationStatement, SignedKnowledgePack,
    SignedKnowledgeRepositoryIndex, SignedSourceRevocationSnapshot,
};
use clean_your_phone_trust_store::{RevocationSnapshotStatus, TrustStoreError};
use reqwest::header::{ETAG, HeaderValue, IF_NONE_MATCH};
use reqwest::{Client, StatusCode, Url, redirect::Policy};
use sha2::{Digest, Sha256};
use std::{path::Path, time::Duration};
use thiserror::Error;

const MAX_SNAPSHOT_BYTES: usize = 2 * 1024 * 1024;
const MAX_ROOT_ROTATION_BYTES: usize = 256 * 1024;
const MAX_ROOT_ROTATION_STATEMENTS: usize = 64;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_ATTEMPTS: usize = 3;
const MAX_ETAG_BYTES: usize = 1024;

/// Result of a conditional repository fetch. `NotModified` means the caller may reuse
/// only the exact previously cached bytes associated with the supplied validator.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConditionalFetch {
    NotModified {
        etag: Option<String>,
    },
    Modified {
        bytes: Vec<u8>,
        etag: Option<String>,
    },
}

/// Typed result for a conditional signed-manifest request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConditionalManifestFetch {
    NotModified {
        etag: Option<String>,
    },
    Modified {
        manifest: SignedKnowledgePack,
        etag: Option<String>,
    },
}

/// Result for a manifest whose exact bytes are bound by the currently verified repository index.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConditionalIndexedManifestFetch {
    NotModified {
        manifest: SignedKnowledgePack,
        etag: Option<String>,
    },
    Modified {
        manifest: SignedKnowledgePack,
        etag: Option<String>,
    },
}

/// Typed result for a root-verified repository discovery index.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConditionalRepositoryIndexFetch {
    NotModified {
        index: SignedKnowledgeRepositoryIndex,
        etag: Option<String>,
    },
    Modified {
        index: SignedKnowledgeRepositoryIndex,
        etag: Option<String>,
    },
}

#[derive(Debug, Error)]
pub enum RepositoryClientError {
    #[error("invalid repository base URL or endpoint path")]
    InvalidUrl,
    #[error("signed manifest metadata or signature encoding is invalid")]
    InvalidManifest,
    #[error("root-rotation document is empty or exceeds the statement limit")]
    InvalidRootRotationDocument,
    #[error("indexed manifest does not match its signed index entry")]
    IndexBindingMismatch,
    #[error("ETag validator is invalid or exceeds the configured limit")]
    InvalidEtag,
    #[error("HTTPS client construction failed: {0}")]
    Client(#[from] reqwest::Error),
    #[error("repository returned HTTP status {0}")]
    HttpStatus(StatusCode),
    #[error("repository response exceeded the configured size limit")]
    ResponseTooLarge,
    #[error("repository response omitted or misreported content length")]
    InvalidContentLength,
    #[error("payload SHA-256 does not match the signed descriptor")]
    DigestMismatch,
    #[error("expected SHA-256 must be 64 lowercase hexadecimal characters")]
    InvalidDigest,
    #[error("repository response was empty")]
    EmptyResponse,
    #[error("repository response JSON is invalid: {0}")]
    Json(#[from] serde_json::Error),
    #[error("cache staging failed: {0}")]
    Cache(#[from] RepositoryCacheError),
    #[error("signed revocation snapshot was rejected: {0}")]
    Trust(#[from] TrustStoreError),
}

#[derive(Clone)]
pub struct KnowledgeRepositoryClient {
    base_url: Url,
    http: Client,
}

impl KnowledgeRepositoryClient {
    /// Configure one HTTPS origin. Redirects are disabled; credentials, query, and fragments
    /// are rejected. The base path is retained as a fixed repository prefix.
    pub fn new(base_url: &str) -> Result<Self, RepositoryClientError> {
        let parsed = Url::parse(base_url).map_err(|_| RepositoryClientError::InvalidUrl)?;
        if parsed.scheme() != "https"
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || parsed.cannot_be_a_base()
        {
            return Err(RepositoryClientError::InvalidUrl);
        }
        let mut base_url = parsed;
        if !base_url.path().ends_with('/') {
            let path = format!("{}/", base_url.path());
            base_url.set_path(&path);
        }
        let http = Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .redirect(Policy::none())
            .https_only(true)
            .build()?;
        Ok(Self { base_url, http })
    }

    /// Fetch, verify, and durably accept a root-signed discovery index.
    /// A 304 response is not re-accepted: callers must retain the exact previously verified index.
    pub async fn fetch_signed_repository_index(
        &self,
        service: &SignedKnowledgeService,
        relative_path: &str,
        if_none_match: Option<&str>,
        now_unix: u64,
    ) -> Result<ConditionalRepositoryIndexFetch, RepositoryClientError> {
        let origin = self.base_url.origin().ascii_serialization();
        let cached = service.latest_cached_repository_response(&origin, relative_path, now_unix)?;
        let validator_owned = if_none_match
            .map(str::to_owned)
            .or_else(|| cached.as_ref().map(|item| item.etag.clone()));
        let validator = validator_owned.as_deref();
        match self
            .fetch_bounded_conditional(relative_path, MAX_SNAPSHOT_BYTES, validator)
            .await?
        {
            ConditionalFetch::NotModified { etag } => {
                let validator = etag
                    .as_deref()
                    .or(validator)
                    .ok_or(RepositoryClientError::InvalidEtag)?;
                let cached = match service.load_cached_repository_response(
                    &origin,
                    relative_path,
                    validator,
                    now_unix,
                ) {
                    Ok(value) => value,
                    Err(error) => {
                        service.clear_repository_response_cache(&origin, relative_path)?;
                        return Err(error.into());
                    }
                };
                let index: SignedKnowledgeRepositoryIndex =
                    match serde_json::from_slice(&cached.body) {
                        Ok(value) => value,
                        Err(error) => {
                            service.clear_repository_response_cache(&origin, relative_path)?;
                            return Err(error.into());
                        }
                    };
                let binding = match index.signing_bytes() {
                    Ok(value) => value,
                    Err(_) => {
                        service.clear_repository_response_cache(&origin, relative_path)?;
                        return Err(RepositoryClientError::InvalidManifest);
                    }
                };
                if cached.sequence != index.sequence
                    || cached.binding_sha256 != sha256_hex(&binding)
                {
                    service.clear_repository_response_cache(&origin, relative_path)?;
                    return Err(RepositoryClientError::IndexBindingMismatch);
                }
                if let Err(error) = service.confirm_cached_repository_index(&index, now_unix) {
                    service.clear_repository_response_cache(&origin, relative_path)?;
                    return Err(error.into());
                }
                Ok(ConditionalRepositoryIndexFetch::NotModified {
                    index,
                    etag: Some(cached.etag),
                })
            }
            ConditionalFetch::Modified { bytes, etag } => {
                let index: SignedKnowledgeRepositoryIndex = serde_json::from_slice(&bytes)?;
                service.accept_repository_index(&index, now_unix)?;
                if let Some(ref validator) = etag {
                    let binding = index
                        .signing_bytes()
                        .map_err(|_| RepositoryClientError::InvalidManifest)?;
                    service.store_verified_repository_response(VerifiedRepositoryResponse {
                        origin: &origin,
                        path: relative_path,
                        etag: validator,
                        body: &bytes,
                        binding_sha256: &sha256_hex(&binding),
                        sequence: index.sequence,
                        expires_at_unix: index.expires_at_unix,
                        now_unix,
                    })?;
                } else {
                    service.clear_repository_response_cache(&origin, relative_path)?;
                }
                Ok(ConditionalRepositoryIndexFetch::Modified { index, etag })
            }
        }
    }

    /// Fetch an indexed manifest. A 304 is usable only when the exact cached bytes match
    /// the current root-signed index entry and the persisted ETag/cache binding.
    pub async fn fetch_indexed_manifest(
        &self,
        service: &SignedKnowledgeService,
        index: &SignedKnowledgeRepositoryIndex,
        entry: &RepositoryIndexEntry,
        if_none_match: Option<&str>,
        now_unix: u64,
    ) -> Result<ConditionalIndexedManifestFetch, RepositoryClientError> {
        service.confirm_cached_repository_index(index, now_unix)?;
        if !index.entries.contains(entry) {
            return Err(RepositoryClientError::IndexBindingMismatch);
        }
        let origin = self.base_url.origin().ascii_serialization();
        let cached =
            service.latest_cached_repository_response(&origin, &entry.manifest_path, now_unix)?;
        let validator_owned = if_none_match
            .map(str::to_owned)
            .or_else(|| cached.as_ref().map(|item| item.etag.clone()));
        let validator = validator_owned.as_deref();
        match self
            .fetch_bounded_conditional(&entry.manifest_path, MAX_SNAPSHOT_BYTES, validator)
            .await?
        {
            ConditionalFetch::NotModified { etag } => {
                let validator = etag
                    .as_deref()
                    .or(validator)
                    .ok_or(RepositoryClientError::InvalidEtag)?;
                let cached = match service.load_cached_repository_response(
                    &origin,
                    &entry.manifest_path,
                    validator,
                    now_unix,
                ) {
                    Ok(value) => value,
                    Err(error) => {
                        service.clear_repository_response_cache(&origin, &entry.manifest_path)?;
                        return Err(error.into());
                    }
                };
                if cached.binding_sha256 != entry.manifest_sha256
                    || cached.sequence != entry.pack_sequence
                    || sha256_hex(&cached.body) != entry.manifest_sha256
                {
                    service.clear_repository_response_cache(&origin, &entry.manifest_path)?;
                    return Err(RepositoryClientError::IndexBindingMismatch);
                }
                let manifest: SignedKnowledgePack = match serde_json::from_slice(&cached.body) {
                    Ok(value) => value,
                    Err(error) => {
                        service.clear_repository_response_cache(&origin, &entry.manifest_path)?;
                        return Err(error.into());
                    }
                };
                if let Err(error) = validate_indexed_manifest(&manifest, entry) {
                    service.clear_repository_response_cache(&origin, &entry.manifest_path)?;
                    return Err(error);
                }
                if now_unix < manifest.manifest.created_at_unix
                    || now_unix >= manifest.manifest.expires_at_unix
                {
                    service.clear_repository_response_cache(&origin, &entry.manifest_path)?;
                    return Err(RepositoryClientError::InvalidManifest);
                }
                Ok(ConditionalIndexedManifestFetch::NotModified {
                    manifest,
                    etag: Some(cached.etag),
                })
            }
            ConditionalFetch::Modified { bytes, etag } => {
                if sha256_hex(&bytes) != entry.manifest_sha256 {
                    return Err(RepositoryClientError::IndexBindingMismatch);
                }
                let manifest: SignedKnowledgePack = serde_json::from_slice(&bytes)?;
                validate_indexed_manifest(&manifest, entry)?;
                if now_unix < manifest.manifest.created_at_unix
                    || now_unix >= manifest.manifest.expires_at_unix
                {
                    return Err(RepositoryClientError::InvalidManifest);
                }
                if let Some(ref validator) = etag {
                    service.store_verified_repository_response(VerifiedRepositoryResponse {
                        origin: &origin,
                        path: &entry.manifest_path,
                        etag: validator,
                        body: &bytes,
                        binding_sha256: &entry.manifest_sha256,
                        sequence: entry.pack_sequence,
                        expires_at_unix: manifest.manifest.expires_at_unix,
                        now_unix,
                    })?;
                } else {
                    service.clear_repository_response_cache(&origin, &entry.manifest_path)?;
                }
                Ok(ConditionalIndexedManifestFetch::Modified { manifest, etag })
            }
        }
    }

    /// Fetch a signed pack manifest envelope. This parses transport JSON only; it does not
    /// establish trust. The caller must fetch the digest-bound payload and pass both to the
    /// durable signature verifier before considering review or activation.
    pub async fn fetch_signed_manifest(
        &self,
        relative_path: &str,
        if_none_match: Option<&str>,
    ) -> Result<ConditionalManifestFetch, RepositoryClientError> {
        let fetched = self
            .fetch_bounded_conditional(relative_path, MAX_SNAPSHOT_BYTES, if_none_match)
            .await?;
        match fetched {
            ConditionalFetch::NotModified { etag } => {
                Ok(ConditionalManifestFetch::NotModified { etag })
            }
            ConditionalFetch::Modified { bytes, etag } => {
                let manifest: SignedKnowledgePack = serde_json::from_slice(&bytes)?;
                // Validate canonical manifest metadata before exposing it to callers.
                manifest
                    .manifest
                    .signing_bytes()
                    .map_err(|_| RepositoryClientError::InvalidManifest)?;
                if manifest.signature_hex.len() != 128
                    || !manifest
                        .signature_hex
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit())
                {
                    return Err(RepositoryClientError::InvalidManifest);
                }
                Ok(ConditionalManifestFetch::Modified { manifest, etag })
            }
        }
    }

    /// Fetch and atomically apply a root-signed revocation snapshot.
    /// A failed fetch, parse, signature, sequence, or freshness check returns an error.
    pub async fn refresh_revocations(
        &self,
        service: &SignedKnowledgeService,
        relative_path: &str,
        now_unix: u64,
    ) -> Result<RevocationSnapshotStatus, RepositoryClientError> {
        let bytes = self
            .fetch_bounded(relative_path, MAX_SNAPSHOT_BYTES)
            .await?;
        let snapshot: SignedSourceRevocationSnapshot = serde_json::from_slice(&bytes)?;
        Ok(service.apply_revocation_snapshot(&snapshot, now_unix)?)
    }

    /// Fetch an ordered root-rotation document and apply each statement through the durable
    /// trust store. The document is transport data, not trusted until every statement verifies.
    /// A failed later statement may leave a valid prefix committed; retrying is safe because
    /// exact previously accepted statements are idempotent and conflicting same-sequence records fail closed.
    pub async fn fetch_and_apply_root_rotations(
        &self,
        service: &SignedKnowledgeService,
        relative_path: &str,
    ) -> Result<usize, RepositoryClientError> {
        let bytes = self
            .fetch_bounded(relative_path, MAX_ROOT_ROTATION_BYTES)
            .await?;
        let statements = parse_root_rotation_document(&bytes)?;
        service
            .apply_root_rotations(&statements)
            .map_err(RepositoryClientError::Trust)
    }

    /// Fetch exact payload bytes and stage them only after checking the signed descriptor digest.
    /// The returned item is staged, not verified or activated.
    pub async fn fetch_payload_to_cache(
        &self,
        relative_path: &str,
        expected_sha256: &str,
        cache_root: impl AsRef<Path>,
    ) -> Result<StagedKnowledgePayload, RepositoryClientError> {
        validate_sha256(expected_sha256)?;
        let bytes = self
            .fetch_bounded(relative_path, MAX_KNOWLEDGE_PAYLOAD_BYTES)
            .await?;
        let actual = sha256_hex(&bytes);
        if actual != expected_sha256 {
            return Err(RepositoryClientError::DigestMismatch);
        }
        Ok(stage_payload(cache_root, &bytes, expected_sha256)?)
    }

    async fn fetch_bounded(
        &self,
        relative_path: &str,
        limit: usize,
    ) -> Result<Vec<u8>, RepositoryClientError> {
        match self
            .fetch_bounded_conditional(relative_path, limit, None)
            .await?
        {
            ConditionalFetch::Modified { bytes, .. } => Ok(bytes),
            ConditionalFetch::NotModified { .. } => {
                Err(RepositoryClientError::HttpStatus(StatusCode::NOT_MODIFIED))
            }
        }
    }

    /// Conditional GET with bounded retries for transient transport/server failures only.
    /// A 304 response is returned without a body; callers must retain their matching cache entry.
    async fn fetch_bounded_conditional(
        &self,
        relative_path: &str,
        limit: usize,
        if_none_match: Option<&str>,
    ) -> Result<ConditionalFetch, RepositoryClientError> {
        let url = self.endpoint(relative_path)?;
        let validator = if_none_match.map(validate_etag).transpose()?;

        for attempt in 0..MAX_ATTEMPTS {
            let mut request = self.http.get(url.clone());
            if let Some(value) = validator.clone() {
                request = request.header(IF_NONE_MATCH, value);
            }
            let response = match request.send().await {
                Ok(response) => response,
                Err(error)
                    if attempt + 1 < MAX_ATTEMPTS && (error.is_timeout() || error.is_connect()) =>
                {
                    tokio::time::sleep(Duration::from_millis(200_u64 << attempt)).await;
                    continue;
                }
                Err(error) => return Err(RepositoryClientError::Client(error)),
            };

            if response.status() == StatusCode::NOT_MODIFIED {
                return Ok(ConditionalFetch::NotModified {
                    etag: response
                        .headers()
                        .get(ETAG)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned),
                });
            }
            if matches!(
                response.status().as_u16(),
                408 | 429 | 500 | 502 | 503 | 504
            ) && attempt + 1 < MAX_ATTEMPTS
            {
                tokio::time::sleep(Duration::from_millis(200_u64 << attempt)).await;
                continue;
            }
            if response.status().is_redirection() || !response.status().is_success() {
                return Err(RepositoryClientError::HttpStatus(response.status()));
            }
            if let Some(length) = response.content_length() {
                if length == 0 {
                    return Err(RepositoryClientError::EmptyResponse);
                }
                if length > limit as u64 {
                    return Err(RepositoryClientError::ResponseTooLarge);
                }
            }
            let etag = response
                .headers()
                .get(ETAG)
                .and_then(|value| value.to_str().ok())
                .filter(|value| value.len() <= MAX_ETAG_BYTES)
                .map(str::to_owned);
            let mut response = response;
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                if chunk.is_empty() {
                    continue;
                }
                if bytes.len().saturating_add(chunk.len()) > limit {
                    return Err(RepositoryClientError::ResponseTooLarge);
                }
                bytes.extend_from_slice(&chunk);
            }
            if bytes.is_empty() {
                return Err(RepositoryClientError::EmptyResponse);
            }
            return Ok(ConditionalFetch::Modified { bytes, etag });
        }
        Err(RepositoryClientError::HttpStatus(
            StatusCode::SERVICE_UNAVAILABLE,
        ))
    }

    fn endpoint(&self, relative_path: &str) -> Result<Url, RepositoryClientError> {
        if relative_path.is_empty()
            || relative_path.starts_with('/')
            || relative_path.contains('\\')
            || relative_path.contains('?')
            || relative_path.contains('#')
        {
            return Err(RepositoryClientError::InvalidUrl);
        }
        let mut url = self.base_url.clone();
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|_| RepositoryClientError::InvalidUrl)?;
            segments.pop_if_empty();
            for segment in relative_path.split('/') {
                if segment.is_empty()
                    || segment == "."
                    || segment == ".."
                    || !segment
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                {
                    return Err(RepositoryClientError::InvalidUrl);
                }
                segments.push(segment);
            }
        }
        if url.scheme() != "https"
            || url.host_str() != self.base_url.host_str()
            || url.port_or_known_default() != self.base_url.port_or_known_default()
        {
            return Err(RepositoryClientError::InvalidUrl);
        }
        Ok(url)
    }
}

fn parse_root_rotation_document(
    bytes: &[u8],
) -> Result<Vec<RootRotationStatement>, RepositoryClientError> {
    let statements: Vec<RootRotationStatement> = serde_json::from_slice(bytes)?;
    if statements.len() > MAX_ROOT_ROTATION_STATEMENTS {
        return Err(RepositoryClientError::InvalidRootRotationDocument);
    }
    Ok(statements)
}

fn validate_indexed_manifest(
    manifest: &SignedKnowledgePack,
    entry: &RepositoryIndexEntry,
) -> Result<(), RepositoryClientError> {
    if manifest.manifest.source_id != entry.source_id
        || manifest.manifest.pack_id != entry.pack_id
        || manifest.manifest.pack_version != entry.pack_version
        || manifest.manifest.sequence != entry.pack_sequence
    {
        return Err(RepositoryClientError::IndexBindingMismatch);
    }
    manifest
        .manifest
        .signing_bytes()
        .map_err(|_| RepositoryClientError::InvalidManifest)?;
    if manifest.signature_hex.len() != 128
        || !manifest
            .signature_hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        return Err(RepositoryClientError::InvalidManifest);
    }
    Ok(())
}

fn validate_etag(value: &str) -> Result<HeaderValue, RepositoryClientError> {
    if value.is_empty()
        || value.len() > MAX_ETAG_BYTES
        || value.bytes().any(|byte| byte == b'\r' || byte == b'\n')
    {
        return Err(RepositoryClientError::InvalidEtag);
    }
    value
        .parse::<HeaderValue>()
        .map_err(|_| RepositoryClientError::InvalidEtag)
}

fn validate_sha256(value: &str) -> Result<(), RepositoryClientError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(RepositoryClientError::InvalidDigest);
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_rotation_document_accepts_empty_noop_and_bounds_nonempty_arrays() {
        assert!(parse_root_rotation_document(b"[]").unwrap().is_empty());
        assert!(parse_root_rotation_document(b"not-json").is_err());
        let valid = r#"{"old_root_key_id":"root-old","sequence":1,"effective_sequence":2,"new_root":{"key_id":"root-new","public_key_hex":"0000000000000000000000000000000000000000000000000000000000000000","role":"root","valid_from_sequence":2,"revoked_at_sequence":null},"signature_hex":"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"}"#;
        let too_many = format!(
            "[{}]",
            vec![valid; MAX_ROOT_ROTATION_STATEMENTS + 1].join(",")
        );
        assert!(matches!(
            parse_root_rotation_document(too_many.as_bytes()),
            Err(RepositoryClientError::InvalidRootRotationDocument)
        ));
        let unknown_field = br#"[{"old_root_key_id":"root-old","sequence":1,"effective_sequence":2,"new_root":{"key_id":"root-new","public_key_hex":"0000000000000000000000000000000000000000000000000000000000000000","role":"root","valid_from_sequence":2,"revoked_at_sequence":null},"signature_hex":"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000","unexpected":true}]"#;
        assert!(parse_root_rotation_document(unknown_field).is_err());
    }

    #[test]
    fn etag_validator_rejects_empty_oversized_and_header_injection_values() {
        assert!(validate_etag("\"revision-1\"").is_ok());
        assert!(validate_etag("").is_err());
        assert!(validate_etag("bad\r\nIf-None-Match: *").is_err());
        assert!(validate_etag(&"x".repeat(MAX_ETAG_BYTES + 1)).is_err());
    }

    #[test]
    fn retry_policy_is_strictly_bounded() {
        assert_eq!(MAX_ATTEMPTS, 3);
        assert!(Duration::from_millis(200_u64 << 1) < REQUEST_TIMEOUT);
        assert!(Duration::from_millis(200_u64 << 2) < REQUEST_TIMEOUT);
    }

    #[test]
    fn accepts_only_https_repository_origins_without_credentials_or_query() {
        assert!(KnowledgeRepositoryClient::new("https://updates.example.org/clean/").is_ok());
        assert!(matches!(
            KnowledgeRepositoryClient::new("http://updates.example.org/"),
            Err(RepositoryClientError::InvalidUrl)
        ));
        assert!(matches!(
            KnowledgeRepositoryClient::new("https://user:pass@updates.example.org/"),
            Err(RepositoryClientError::InvalidUrl)
        ));
        assert!(matches!(
            KnowledgeRepositoryClient::new("https://updates.example.org/?token=x"),
            Err(RepositoryClientError::InvalidUrl)
        ));
    }

    #[test]
    fn endpoint_rejects_traversal_absolute_paths_and_url_components() {
        let client = KnowledgeRepositoryClient::new("https://updates.example.org/base/").unwrap();
        assert!(client.endpoint("v1/revocations/snapshot.json").is_ok());
        for path in [
            "../secret",
            "/outside",
            "v1/../secret",
            "https://evil.example/x",
            "v1/file.json?x=1",
            "v1\\file",
        ] {
            assert!(
                matches!(
                    client.endpoint(path),
                    Err(RepositoryClientError::InvalidUrl)
                ),
                "accepted {path}"
            );
        }
    }

    #[test]
    fn sha256_descriptor_is_strict_lowercase_hex() {
        assert!(validate_sha256(&"a".repeat(64)).is_ok());
        assert!(validate_sha256(&"A".repeat(64)).is_err());
        assert!(validate_sha256(&"g".repeat(64)).is_err());
    }
}
