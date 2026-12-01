# HTTPS knowledge repository client

The application repository client is configured with one HTTPS base origin and a fixed optional path prefix. It rejects non-HTTPS URLs, credentials, query strings, and fragments. Redirects are disabled, TLS certificate validation remains enabled, and requests have connection and total timeouts.

Every endpoint is a caller-selected relative path made only of ASCII alphanumeric, dash, underscore, and dot segments. Empty segments, absolute paths, dot segments, backslashes, query/fragment delimiters, and URL-like inputs are rejected. The endpoint remains on the configured scheme, host, and port.

Responses are streamed into bounded memory. Revocation snapshot JSON is limited to 2 MiB; knowledge payloads are limited to 16 MiB. A payload must match the expected lowercase SHA-256 before it is passed to the content-addressed cache. The revocation snapshot is parsed and then verified/applied by SignedKnowledgeService; invalid signatures, stale snapshots, and sequence rollback fail closed.

This client does not follow redirects, discover arbitrary repository origins, download archives, execute content, activate packs, or mutate Android devices. Callers must supply a trusted configured repository origin and exact relative endpoint paths. Automatic refresh scheduling and offline cache policy remain future work; signed repository index discovery is implemented below. Caller-managed ETag/conditional requests and bounded transient GET retries are implemented below.


## Conditional refresh and retry behavior

Signed manifest envelopes can be fetched with an optional caller-supplied `If-None-Match` validator. A `304 Not Modified` result carries no content; the caller may reuse only the exact cached response previously associated with that validator. The client does not maintain an implicit cache or treat a 304 as proof that cached bytes remain trusted. A changed response returns its ETag alongside the parsed, structurally validated signed envelope. Signature verification and durable anti-rollback acceptance remain a separate step.

GET requests retry at most three attempts for connection/time-out failures and HTTP 408, 429, 500, 502, 503, or 504 responses, with short bounded exponential delays. Redirects, other HTTP errors, malformed metadata, size-limit failures, digest mismatches, and trust failures are not retried. No retry is performed for payload writes because this client performs only GET requests. There is no background scheduler or automatic activation.


## Signed repository index discovery

The client can retrieve a root-signed `SignedKnowledgeRepositoryIndex`. Its canonical, domain-separated Ed25519 signature binds the root key ID, monotonic index sequence, issue/expiry times, and an ordered list of entries. The format rejects unknown JSON fields, duplicate or unsorted source/pack identities, unsafe relative manifest paths, malformed versions/digests, empty indexes, and more than 4,096 entries. Index validity is limited to 24 hours.

The application trust service verifies the index against persisted public roots and atomically stores its sequence, canonical-content digest, validity window, and last-checked time in SQLite schema v5. Existing schema v1-v4 databases migrate forward without replacing configured roots. Replayed index sequences and local clock rollback are rejected. This checkpoint is separate from per-source pack sequence state.

Each index entry binds source ID, pack ID, version, pack sequence, relative manifest path, and SHA-256 of the exact manifest response bytes. The client checks both the raw-byte digest and the parsed manifest identity before returning the release-signed envelope. The manifest's release signature and payload digest still require the normal durable `verify_and_record` path.

A 304 response contains no bytes and does not advance trust state. The caller must retain the exact previously verified representation associated with the validator. The client has no hidden cache, no background refresh scheduler, and no automatic activation.
