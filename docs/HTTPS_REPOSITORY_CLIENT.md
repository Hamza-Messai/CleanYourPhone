# HTTPS knowledge repository client

The application repository client is configured with one HTTPS base origin and a fixed optional path prefix. It rejects non-HTTPS URLs, credentials, query strings, and fragments. Redirects are disabled, TLS certificate validation remains enabled, and requests have connection and total timeouts.

Every endpoint is a caller-selected relative path made only of ASCII alphanumeric, dash, underscore, and dot segments. Empty segments, absolute paths, dot segments, backslashes, query/fragment delimiters, and URL-like inputs are rejected. The endpoint remains on the configured scheme, host, and port.

Responses are streamed into bounded memory. Revocation snapshot JSON is limited to 2 MiB; knowledge payloads are limited to 16 MiB. A payload must match the expected lowercase SHA-256 before it is passed to the content-addressed cache. The revocation snapshot is parsed and then verified/applied by SignedKnowledgeService; invalid signatures, stale snapshots, and sequence rollback fail closed.

This client does not follow redirects, discover arbitrary repository origins, download archives, execute content, activate packs, or mutate Android devices. Callers must supply a trusted configured repository origin and exact relative endpoint paths. Automatic refresh scheduling, ETag/conditional requests, retry/backoff policy, signed repository index discovery, and offline cache policy remain future work.
