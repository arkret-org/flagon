# flagon

Arkret v1 Directory Service for public Realm discovery. The service is
deliberately read-only: it advertises the read-only Directory profile and the
`ak.operation_bundle.directory_service.public_read.v1` three-operation bundle
(`describe`, `search_realms`, `resolve_realm`). There is no Directory HTTP-core
write bundle. The public index starts empty. Older, unverified rows are never
migrated or exposed. Use the local `flagon-index` process to confirm and load
public metadata; see [operations](docs/operations.md).

The Directory is a rebuildable discovery hint, not a source of membership,
join, history, capability, or current-governance authority. The centrally
governing Station is authoritative for each Realm. Organization, Actor,
Applet, Handle, private-contact/PSI, source-callback, and exact-event lookup
surfaces are retired. The old `announce` and `withdraw` operations, their write
DTOs, governance proof, and announce identifier namespace are not current-v1
protocol and remain unknown to this service.

## Endpoints

- `GET /_arkret/describe` and `GET /_arkret/find/directory/describe`:
  service description and its exact supported profile and operation bundles.
- `POST /_arkret/find/directory/realms/search` and `POST /_arkret/find/directory/realms/resolve`:
  public Realm metadata reads. With a fresh database they return no results.
- `GET /_flagon/admin/audit` and `audit/verify`: authenticated, read-only
  operator audit feed and digest-chain verification on the separate admin listener (default `127.0.0.1:7782`). History follows descending audit IDs, independently of wall-clock changes.
  Pass `next_before` as `before` to page backward. Keep the initial `next_after`
  and pass it as `after` for ascending updates, advancing only after consuming
  a page. `since` starts an ascending read after an RFC3339 timestamp. The returned
  opaque cursor retains that time filter across subsequent pages. Choose
  one selector per request. `has_more` indicates another page in that direction.
  The verifier reads 128 rows at a time in one repeatable-read snapshot.
- `GET /health`, `/healthz`, `/readyz`, and the separate metrics listener `/metrics`.
- `GET /.well-known/arkret/openapi.{json,yaml}` only when built with
  `--features openapi`. These are simplified implementation docs, not the
  [normative Arkret contracts](https://arkret.org/). Both URLs return 404 in the
  default build; use `/_arkret/describe` for protocol discovery in either mode.

No admin route can directly edit the index. No announce, withdraw, PCD, or
non-Realm query route is mounted.

## Local setup

Install Rust and PostgreSQL, copy `.env.example` to `.env`, and set
`DATABASE_URL`, `FLAGON_SERVICE_DID`, plus operator-verified
`FLAGON_SERVICE_METHOD_HISTORY_HEAD` and `FLAGON_SERVICE_VERSION_ID`. These
commitments must not be guessed from the DID text. For a disposable local
database, set `FLAGON_DEVELOPMENT_MODE=true` and run `cargo run -p server`.
Production requires two database roles. See [role grants](docs/operations.md#private-index-maintenance).
Use a UTF-8 PostgreSQL database with ICU and the
[`pg_trgm` extension](docs/operations.md#public-realm-search) in the public schema.

```bash
DATABASE_URL="$SCHEMA_OWNER_URL" cargo run -p server --bin flagon-index -- migrate
DATABASE_URL="$RUNTIME_URL" cargo run -p server
```

For a local PostgreSQL container, set the required service identity variables
and run `scripts/dev-up.sh`. The Glory/Sapid operator audit console is built with
`python scripts/build-admin-web.py --release`; see [admin setup](crates/admin/README.md)
for the static server command. A static
`FLAGON_ADMIN_TOKEN` is development-only; production audit access uses an
active rotating HMAC key from `admin_tokens`.

## Validation

```bash
createdb flagon_test
createdb flagon_openapi_test
cargo check --all-targets
FLAGON_TEST_DATABASE_URL=postgres://localhost/flagon_test cargo test --workspace
FLAGON_TEST_DATABASE_URL=postgres://localhost/flagon_openapi_test cargo test -p server --features openapi
```

Use a dedicated empty PostgreSQL database, separate from the service runtime.
The ordinary schema test applies the current migrations and verifies that
only the empty public Realm index, revision counter, cursors, limits, audit, admin credentials, and
Diesel's migration ledger are present. Missing `FLAGON_TEST_DATABASE_URL` fails
explicitly; the test is not skipped and requires no Docker daemon.

## Implementation

`crates/server` contains the Salvo read service, PostgreSQL migration, and
audit-chain verifier; `crates/contracts` contains only audit admin DTOs;
`crates/admin` is the audit-only Glory/Sapid console. Prometheus on
`FLAGON_METRICS_BIND` reports the mounted Realm query operations. The index
can be populated only through deployment-private maintenance that is not an
Arkret interoperability surface and is never advertised by ServiceDescribe.

Apache-2.0.

## Container images

Before the first stable release or to follow `main`, run `docker pull ghcr.io/arkret-org/flagon-server:edge` (or use `:main`).
Only the highest stable release marked Latest on GitHub can update `:latest`.
Pin deployments to `ghcr.io/arkret-org/flagon-server@sha256:<digest>` from the release notes.
[Tag matrix, registries and token rotation](docs/container-images.md)
