# Repository payload cache boundary

The application provides a local content-addressed staging primitive for exact knowledge payload bytes. It is not a network downloader, signature verifier, editorial review, or activation workflow.

Payloads are stored under a digest-derived path: <cache-root>/<first-two-SHA256-hex>/<SHA256>.json. Non-empty payloads are limited to 16 MiB. The caller-supplied lowercase SHA-256 must match before bytes are written. A unique temporary file is flushed and renamed into place. Existing entries are re-hashed before reuse, and staged bytes are re-hashed again when read.

The cache rejects symbolic-link roots, shard directories, and entry files. The caller must select a private per-user cache directory and enforce restrictive OS permissions. This code does not set Windows ACLs or Unix permissions and does not defend against a hostile process that can write to the cache directory or privileged local tampering.

Required future sequence:
1. Fetch through a strict HTTPS transport with configured origins, redirect limits, timeouts, and bounded streaming.
2. Stage exact bytes using the signed descriptor digest.
3. Re-read staged bytes and verify the signed pack with SignedKnowledgeService.
4. Validate schema/provenance and apply editorial review separately.
5. Keep the pack inactive until an explicit reviewed activation workflow exists.

A successful cache write must never be displayed as a verified/trusted pack. A fresh signed revocation snapshot remains mandatory before new signed-pack acceptance.

Not implemented: HTTPS transport, automatic refresh, OS-native directory/ACL setup, signature verification in the cache, editorial review, activation, or device mutation.
