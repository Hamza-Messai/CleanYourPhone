# HTTPS knowledge repository client

The application repository client is configured with one HTTPS base origin and a fixed optional path prefix. It rejects non-HTTPS URLs, credentials, query strings, and fragments. Redirects are disabled, TLS certificate validation remains enabled, and requests have connection and total timeouts.

Every endpoint is a caller-selected relative path made only of ASCII alphanumeric, dash, underscore, and dot segments. Empty segments, absolute paths, dot segments, backslashes, query/fragment delimiters, and URL-like inputs are rejected. The endpoint remains on the configured scheme, host, and port.

Responses are streamed into bounded memory. Revocation snapshot JSON is limited to 2 MiB; knowledge payloads are limited to 16 MiB. A payload must match the expected lowercase SHA-256 before it is passed to the content-addressed cache. The revocation snapshot is parsed and then verified/applied by SignedKnowledgeService; invalid signatures, stale snapshots, and sequence rollback fail closed.

This client does not follow redirects, discover arbitrary repository origins, download archives, execute content, activate packs, or mutate Android devices. Callers must supply a trusted configured repository origin and exact relative endpoint paths. Automatic refresh scheduling and offline cache policy remain future work; signed repository index discovery is implemented below. SQLite-backed ETag/conditional requests and bounded transient GET retries are implemented below.


## Conditional refresh and retry behavior

Signed repository indexes and index-bound manifests use a durable SQLite response cache. The client reuses a persisted ETag after restart when the caller does not supply one. Cache records bind the HTTPS origin and relative path to the ETag, exact response bytes, recomputed SHA-256, signed binding digest, monotonic sequence, and expiry. The cache is bounded to 2 MiB per representation and stores only index/manifest metadata, not pack payloads.

A `304 Not Modified` is accepted only if the exact cached bytes are present, unexpired, and pass a fresh digest check. For an index, the cached envelope is re-parsed, its root signature is re-verified, and its canonical digest/sequence/validity must equal the persisted accepted index checkpoint. For a manifest, the exact raw-byte digest, source/pack/version/sequence, and expiry must match the current root-signed index entry. A 304 does not advance trust state and never acts as signature evidence by itself. If the validator has no matching local representation, the operation fails closed; the caller should retry without a validator.

GET requests retry at most three attempts for connection/time-out failures and HTTP 408, 429, 500, 502, 503, or 504 responses, with short bounded exponential delays. Redirects, other HTTP errors, malformed metadata, size-limit failures, digest mismatches, and trust failures are not retried. No retry is performed for payload writes because this client performs only GET requests. There is no background scheduler or automatic activation.


## Root-key rotation distribution

The client can fetch a bounded JSON array of up to 64 `RootRotationStatement` values (256 KiB maximum) from a configured relative HTTPS endpoint. An empty array is a valid no-op. The trust store accepts exact previously recorded statements idempotently only when the parsed statement and its signing-byte SHA-256 both match the durable record; conflicting content at an already used effective sequence fails closed. New statements are committed one at a time. If a later statement fails, the already accepted prefix remains durable, and the next response may safely repeat the complete chain because exact prior entries are idempotent. Every new transition still requires a valid signature from the currently active outgoing root. This feed cannot recover a lost or compromised sole root and is not a substitute for an independently authenticated root-recovery channel.

## Signed repository index discovery

The client can retrieve a root-signed `SignedKnowledgeRepositoryIndex`. Its canonical, domain-separated Ed25519 signature binds the root key ID, monotonic index sequence, issue/expiry times, and an ordered list of entries. The format rejects unknown JSON fields, duplicate or unsorted source/pack identities, unsafe relative manifest paths, malformed versions/digests, empty indexes, and more than 4,096 entries. Index validity is limited to 24 hours.

The application trust service verifies the index against persisted public roots and atomically stores its sequence, canonical-content digest, validity window, and last-checked time in SQLite schema v5. Schema v6 adds the bounded response cache; existing schema v1-v5 databases migrate forward without replacing configured roots. Replayed index sequences and local clock rollback are rejected. This checkpoint is separate from per-source pack sequence state.

Each index entry binds source ID, pack ID, version, pack sequence, relative manifest path, and SHA-256 of the exact manifest response bytes. The client checks both the raw-byte digest and the parsed manifest identity before returning the release-signed envelope. The manifest's release signature and payload digest still require the normal durable `verify_and_record` path.

A 304 response contains no bytes and does not advance trust state. The exact previously cached representation is loaded and revalidated against its signed binding before it is returned. There is still no background refresh scheduler and no automatic activation. Cache writes occur only after index acceptance or exact manifest binding to a root-signed index entry; release-signature and payload verification remain the normal separate verification step.


## Coordinated trust refresh order

`repository_refresh::refresh_due` fetches and applies the configured root-rotation feed on every invocation before it evaluates or fetches revocation snapshots and the signed repository index. This order matters because a successor root may be required to verify the next trust documents. Exact replays are safe no-ops; conflicting same-sequence records fail closed. If root rotation retrieval or application fails, revocation and index refresh are not attempted in that invocation. Revocations are then refreshed before the index, and any failure stops the sequence. The coordinator does not activate packs. A host lifecycle still needs to construct the production trust store/client from explicit configuration and invoke this coordinator; no automatic network access is enabled by the library itself.
