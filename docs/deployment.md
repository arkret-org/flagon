# Deploying the read-only Directory

This service implements only the public Realm read bundle. Deploying it does
not enroll any Realm or populate a fresh index. Do not import old
`directory_resources` rows: their Station authority and opt-in were not
verified against the current governance contract.

Set `DATABASE_URL`, `FLAGON_SERVICE_DID`, and the operator-verified
`FLAGON_SERVICE_METHOD_HISTORY_HEAD` and `FLAGON_SERVICE_VERSION_ID`.
Set `FLAGON_PUBLIC_BASE_URL` to the external origin, such as
`https://directory.example.org`. The TLS proxy must preserve the original
authority, request target and body. Only describe operations are anonymous.
Realm search and resolve require fresh service-to-service HTTP signatures.
Set `FLAGON_READER_KEYS` to a JSON array of operator-verified current reader
keys. Every entry has exactly three strings. `verification_method` is the
service DID URL with a key fragment, `trust_domain` is its Arkret trust domain
ID, and `public_key` is the unpadded base64url encoding of the corresponding
32-byte Ed25519 public key. Verify authority and key status outside Flagon
before deployment. Replace revoked or rotated pins on every replica before
resuming service. An empty or absent list denies all signed reads. Replicas
must share the same PostgreSQL database and schema for replay protection.
Production should set `FLAGON_TRUST_DOMAIN` explicitly and
`FLAGON_DEVELOPMENT_MODE=false`. See `.env.example` for the supported
listener, CORS, connection-pool, and Realm query-rate-limit knobs. Run the offline migration as described in [operations](operations.md).
The production server requires the current schema before it can start.

The admin listener defaults to 127.0.0.1:7782 (FLAGON_ADMIN_BIND). Restrict
access to operators over TLS. The nginx console proxies the same-origin
/_flagon/admin/ path to FLAGON_ADMIN_UPSTREAM. Preserve the original path
and query without rewriting or reordering. If using a separate trusted
frontend, list serialized HTTP(S) origins separated by commas in
FLAGON_CORS_ALLOW_ORIGIN. Do not put paths or wildcards in this list.

Only development mode accepts FLAGON_ADMIN_TOKEN. Production accepts
Authorization bearer credentials in the form
"hmac:<key_id>:<unix_seconds>:<nonce>:<mac>". Use an active admin_tokens
key with at least 32 cryptographically random bytes and a 1–128 character ASCII identifier (letters, digits, dash, dot,
underscore) and a fresh 16-byte random nonce encoded as 32 lowercase hex
characters per request. Compute HMAC-SHA256 over the UTF-8 bytes of
"<key_id>:<unix_seconds>:<nonce>:GET:<path_and_query>" and encode the tag
in standard Base64 without padding. Send within the configured clock skew
(1–60 seconds, default 60). Replay claims are shared across replicas.
Never log credentials or forward a signing secret as a bearer token.

Validate the release before exposure:

```bash
cargo check --all-targets
cargo test --workspace
```

The real-PostgreSQL test checks the exact fresh schema whitelist and that the
public Realm index is empty. CI runs this test explicitly. Retired
announce/withdraw operation selectors remain unknown and fail closed.

After starting with the current fresh schema, follow [private index maintenance](operations.md) to populate the index. The maintenance process uses a separately provisioned PostgreSQL role and opens no HTTP listener.

[Published images, tag selection and digest pinning](container-images.md)
