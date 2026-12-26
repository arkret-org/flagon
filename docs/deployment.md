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
listener, CORS, connection-pool, and Realm query-rate-limit knobs. The
fresh-install squash migration is applied at startup. Treat schema replacement
as a development clean break, not as a production migration plan; recover an
existing production database from a reviewed backup and migration procedure.

`/_flagon/admin/audit` and `audit/verify` require admin authentication.
`FLAGON_ADMIN_TOKEN` is honored only when development mode is true. Production
uses an active rotating HMAC credential from `admin_tokens`. Serve the API behind TLS and restrict
browser CORS to trusted origins.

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
