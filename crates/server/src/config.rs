//! Environment-driven configuration.
//!
//! Read-only service configuration. There are no ingest policy knobs.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use arkret_models_identity::ResolutionCommitment;
use arkret_wire::{Did, DidCoreId, project_did_to_core_id};
const CONFIG_ARG: &str = "--config";
const NO_ENV_OVERRIDES_ARG: &str = "--no-env-overrides";

#[derive(Default)]
pub struct Settings(std::collections::BTreeMap<String, String>);

impl Settings {
    pub fn load() -> anyhow::Result<Self> {
        let args = std::env::args().collect::<Vec<_>>();
        let mut env = Self::default();
        if let Some(path) = config_path_from_args(&args)? {
            env.0.extend(read_config_environment(&path)?);
            if !args.iter().any(|arg| arg == NO_ENV_OVERRIDES_ARG) {
                env.0.extend(relevant_environment());
            }
        } else {
            if let Ok(entries) = dotenvy::dotenv_iter() {
                for item in entries {
                    let (key, value) = item?;
                    if is_allowed_config_key(&key) {
                        env.0.entry(key).or_insert(value);
                    }
                }
            }
            env.0.extend(relevant_environment());
        }
        if let Some(bind) = arg_value("--bind") {
            env.set("FLAGON_BIND", &bind);
        }
        Ok(env)
    }
    pub fn set(&mut self, key: &str, value: &str) {
        self.0.insert(key.to_owned(), value.to_owned());
    }
    pub fn get(&self, key: &str) -> Result<String, std::env::VarError> {
        self.0
            .get(key)
            .cloned()
            .ok_or(std::env::VarError::NotPresent)
    }
}

fn config_path_from_args(args: &[String]) -> anyhow::Result<Option<PathBuf>> {
    let mut index = 1;
    while index < args.len() {
        let arg = &args[index];
        if arg == CONFIG_ARG {
            let value = args
                .get(index + 1)
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| anyhow::anyhow!("--config requires a file path"))?;
            return Ok(Some(PathBuf::from(value)));
        }
        if let Some(value) = arg.strip_prefix("--config=") {
            if value.trim().is_empty() {
                anyhow::bail!("--config requires a file path");
            }
            return Ok(Some(PathBuf::from(value)));
        }
        index += 1;
    }
    Ok(None)
}

fn read_config_environment(path: &Path) -> anyhow::Result<Vec<(String, String)>> {
    let mut values = Vec::new();
    for entry in dotenvy::from_path_iter(path)
        .map_err(|error| anyhow::anyhow!("failed to read config {}: {error}", path.display()))?
    {
        let (key, value) = entry.map_err(|error| {
            anyhow::anyhow!("failed to parse config {}: {error}", path.display())
        })?;
        if !is_allowed_config_key(&key) {
            anyhow::bail!(
                "config {} contains unsupported key {key}; expected FLAGON_*, ARKRET_PQ_TLS_DEPLOYMENT_PROBE, DATABASE_URL, or RUST_LOG",
                path.display()
            );
        }
        values.push((key, value));
    }
    Ok(values)
}

fn is_allowed_config_key(key: &str) -> bool {
    key.starts_with("FLAGON_")
        || matches!(
            key,
            "ARKRET_PQ_TLS_DEPLOYMENT_PROBE" | "DATABASE_URL" | "RUST_LOG"
        )
}

pub const PQ_TLS_DEPLOYMENT_PROBE_ENV: &str = "ARKRET_PQ_TLS_DEPLOYMENT_PROBE";
pub const PQ_TLS_SUCCESS_VALUES: [&str; 3] = ["verified", "x25519mlkem768", "tls13+x25519mlkem768"];
pub const PQ_TLS_APPLIES_TO_PROFILES: [&str; 4] = [
    arkret_wire::ProfileId::HIGH_SECURITY_ORGANIZATION_V1,
    arkret_wire::ProfileId::SOVEREIGN_DEPLOYMENT_V1,
    arkret_wire::ProfileId::SOVEREIGN_ENCLAVE_V1,
    arkret_wire::ProfileId::ISOLATED_SOVEREIGN_NETWORK_V1,
];

pub fn is_valid_pq_tls_probe_value(value: &str) -> bool {
    PQ_TLS_SUCCESS_VALUES.contains(&value.trim())
}

pub fn requires_pq_tls_probe(profiles: &[String]) -> bool {
    profiles
        .iter()
        .any(|profile| PQ_TLS_APPLIES_TO_PROFILES.contains(&profile.trim()))
}

fn relevant_environment() -> Vec<(String, String)> {
    std::env::vars()
        .filter(|(key, _)| is_allowed_config_key(key))
        .collect()
}

/// Operator-verified current Directory reader keys, indexed by DID URL.
#[derive(Clone, Debug, Default)]
pub struct ReaderKeys(std::collections::BTreeMap<String, ReaderKey>);

#[derive(Clone, Debug)]
pub(crate) struct ReaderKey {
    pub source: DidCoreId,
    pub domain: arkret_wire::TrustDomainId,
    pub bytes: [u8; 32],
}

impl ReaderKeys {
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Pin {
            verification_method: arkret_wire::DidUrl,
            trust_domain: arkret_wire::TrustDomainId,
            public_key: String,
        }
        let mut keys = Self::default();
        for pin in serde_json::from_str::<Vec<Pin>>(raw)? {
            let id = pin.verification_method.as_str();
            let (did, _) = id
                .split_once('#')
                .filter(|(_, f)| !f.is_empty())
                .ok_or_else(|| anyhow::anyhow!("reader method must identify a DID fragment"))?;
            let source = project_did_to_core_id(&Did::new(did.to_owned())?)?;
            let bytes: [u8; 32] = URL_SAFE_NO_PAD
                .decode(pin.public_key)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid reader Ed25519 key length"))?;
            arkret_signatures::http_signature::public_key_from_bytes(&bytes)?;
            let key = ReaderKey {
                source,
                domain: pin.trust_domain,
                bytes,
            };
            anyhow::ensure!(
                keys.0.insert(id.to_owned(), key).is_none(),
                "duplicate reader method"
            );
        }
        Ok(keys)
    }

    pub(crate) fn get(&self, method: &str) -> Option<&ReaderKey> {
        self.0.get(method)
    }
}

#[derive(Clone, Debug)]
pub struct AppConfig {
    pub bind: SocketAddr,
    pub metrics_bind: SocketAddr,
    pub admin_bind: SocketAddr,
    pub public_base_url: String,
    /// Stable business identity projected from [`Self::service_did`].
    /// This is never interpreted as a network locator.
    pub service_id: DidCoreId,
    /// Current resolvable service DID retained for method verification and
    /// DID-URL verification-method construction.
    pub service_did: Did,
    /// Operator-verified current resolution commitment published by
    /// `ServiceDescribe`. Flagon never manufactures history heads or version
    /// identifiers from the DID text.
    pub service_resolution: ResolutionCommitment,
    /// Typed trust domain advertised in `/directory/describe`.
    pub trust_domain: String,
    pub reader_keys: ReaderKeys,
    pub database_url: String,
    pub cors_allow_origins: Vec<String>,
    pub admin_token: Option<String>,
    /// Maximum accepted HMAC clock skew, capped at 60 seconds.
    pub admin_token_rotation_window: std::time::Duration,
    pub development_mode: bool,

    /// Query-face rate limit (per IP, per 60s window). Applies to every
    /// `ak.directory.search_*` / `ak.directory.resolve_*` endpoint. 0
    /// means disabled. Env: `FLAGON_QUERY_MAX_QUERIES_PER_IP_PER_MIN`.
    pub query_max_queries_per_ip_per_min: u32,
    /// Per-`resource_id` resolve rate limit. Cools off enumeration
    /// attempts against a single resource without affecting general
    /// search traffic. 0 means disabled. Env:
    /// `FLAGON_QUERY_MAX_RESOLVES_PER_RESOURCE_PER_MIN`.
    pub query_max_resolves_per_resource_per_min: u32,

    /// P2E.6 — diesel + r2d2 connection pool tunables. Operators surface
    /// these as env vars; see `docs/scaling.md` for sizing guidance and
    /// `Db::connect_with` for the live behaviour.
    pub db_pool: DbPoolConfig,
    /// Separate audit pool, limited to four connections.
    pub admin_db_pool_max_size: u32,
    /// P5 — list of IPs that are allowed to inject `X-Forwarded-For`
    /// (or equivalent) when the rate-limiter resolves a client address.
    /// When unset, the rate-limiter trusts `req.remote_addr()` only.
    /// Env: `FLAGON_TRUSTED_PROXY` (comma-separated IPs).
    pub trusted_proxy: Option<Vec<IpAddr>>,
    /// Optional high-security / sovereign deployment profiles claimed by this deployment.
    /// Env: `FLAGON_DEPLOYMENT_PROFILES` (comma-separated profile ids).
    pub deployment_profiles: Vec<String>,
    /// Optional PQ-hybrid TLS deployment probe evidence.
    /// Env: `ARKRET_PQ_TLS_DEPLOYMENT_PROBE`.
    pub pq_hybrid_tls_probe: Option<String>,
}

/// Pool sizing knobs for the diesel + deadpool PostgreSQL connection pool.
/// Every field is overridable via env. Defaults match the "small
/// production" sizing recommended in `docs/scaling.md`.
#[derive(Clone, Debug)]
pub struct DbPoolConfig {
    /// Hard ceiling on concurrent Postgres connections this flagon
    /// instance will open, excluding the separate admin pool.
    /// Default: 16. Env: `FLAGON_DB_POOL_MAX_SIZE`.
    pub max_size: u32,
    /// How long `pool.get()` waits for an available connection before
    /// returning a `Timeout` error. Tune this together with the
    /// query rate limit so a burst can't tarpit the request thread.
    /// Default: 5 s. Env: `FLAGON_DB_POOL_CONNECTION_TIMEOUT_SECS`.
    pub connection_timeout: Duration,
}

impl Default for DbPoolConfig {
    fn default() -> Self {
        Self {
            max_size: 16,
            connection_timeout: Duration::from_secs(5),
        }
    }
}

impl AppConfig {
    pub fn from_settings(env: &Settings) -> anyhow::Result<Self> {
        let bind = env
            .get("FLAGON_BIND")
            .ok()
            .unwrap_or_else(|| "0.0.0.0:7781".to_string());
        let bind: SocketAddr = bind
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid FLAGON_BIND={bind}: {e}"))?;
        let admin_bind = env
            .get("FLAGON_ADMIN_BIND")
            .unwrap_or_else(|_| "127.0.0.1:7782".into())
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid FLAGON_ADMIN_BIND: {e}"))?;
        let metrics_bind = env
            .get("FLAGON_METRICS_BIND")
            .unwrap_or_else(|_| "127.0.0.1:9095".to_string());
        let metrics_bind: SocketAddr = metrics_bind
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid FLAGON_METRICS_BIND={metrics_bind}: {e}"))?;

        let public_base_url = env
            .get("FLAGON_PUBLIC_BASE_URL")
            .unwrap_or_else(|_| format!("http://{bind}"));

        // The configured identity is the current resolvable DID. Business
        // DTOs and persistence keys use only its adapter-projected core id.
        let service_did_raw = required_non_empty_env(env, "FLAGON_SERVICE_DID")?;
        let service_did = Did::new(service_did_raw.clone())
            .map_err(|error| anyhow::anyhow!("FLAGON_SERVICE_DID is not a valid DID: {error}"))?;
        let service_id = project_did_to_core_id(&service_did).map_err(|error| {
            anyhow::anyhow!("FLAGON_SERVICE_DID has no active method adapter: {error}")
        })?;
        let method_history_head =
            required_non_empty_env(env, "FLAGON_SERVICE_METHOD_HISTORY_HEAD")?;
        let version_id = required_non_empty_env(env, "FLAGON_SERVICE_VERSION_ID")?;
        let service_resolution = ResolutionCommitment {
            did: service_did.clone(),
            method_history_head,
            version_id,
        };

        // Required trust domain on ServiceDescribe. Operators
        // SHOULD set FLAGON_TRUST_DOMAIN explicitly; the fallback only
        // exists so the in-process conformance harness keeps booting.
        let trust_domain = env
            .get("FLAGON_TRUST_DOMAIN")
            .unwrap_or_else(|_| "ak:trust_domain:local.test".to_owned());
        if arkret_wire::TrustDomainId::new(trust_domain.clone()).is_err() {
            anyhow::bail!(
                "FLAGON_TRUST_DOMAIN={trust_domain} is not a valid `ak:trust_domain:` identifier"
            );
        }

        let database_url = env
            .get("DATABASE_URL")
            .map_err(|_| anyhow::anyhow!("DATABASE_URL is required"))?;

        let mut cors_allow_origins = Vec::new();
        if let Ok(list) = env.get("FLAGON_CORS_ALLOW_ORIGIN") {
            for raw in list.split(',').map(str::trim) {
                let origin = url::Url::parse(raw)
                    .map_err(|_| anyhow::anyhow!("invalid FLAGON_CORS_ALLOW_ORIGIN"))?;
                anyhow::ensure!(
                    matches!(origin.scheme(), "http" | "https")
                        && !raw.contains('*')
                        && raw == origin.origin().ascii_serialization(),
                    "FLAGON_CORS_ALLOW_ORIGIN requires serialized HTTP(S) origins"
                );
                cors_allow_origins.push(raw.to_owned());
            }
        }
        let development_mode = read_bool(env, "FLAGON_DEVELOPMENT_MODE", false)?;
        let admin_token = if development_mode {
            env.get("FLAGON_ADMIN_TOKEN")
                .ok()
                .filter(|token| !token.trim().is_empty())
        } else {
            if env
                .get("FLAGON_ADMIN_TOKEN")
                .ok()
                .is_some_and(|token| !token.trim().is_empty())
            {
                tracing::warn!(
                    "FLAGON_ADMIN_TOKEN is ignored when FLAGON_DEVELOPMENT_MODE=false; \
                     provision rotating HMAC admin credentials in admin_tokens instead"
                );
            }
            None
        };
        let admin_token_rotation_window_secs =
            read_u64(env, "FLAGON_ADMIN_TOKEN_ROTATION_WINDOW_SECS", 60)?;
        let admin_token_rotation_window =
            Duration::from_secs(admin_token_rotation_window_secs.clamp(1, 60));

        // Query-face rate limit (per IP). Default 600/min keeps every
        // realistic browser dashboard happy while breaking obvious
        // enumeration sweeps. Set to 0 to disable.
        let query_max_queries_per_ip_per_min =
            read_u32(env, "FLAGON_QUERY_MAX_QUERIES_PER_IP_PER_MIN", 600)?;
        let query_max_resolves_per_resource_per_min =
            read_u32(env, "FLAGON_QUERY_MAX_RESOLVES_PER_RESOURCE_PER_MIN", 120)?;

        // P2E.6 — db pool tunables.
        let defaults = DbPoolConfig::default();
        let admin_db_pool_max_size = read_u32(env, "FLAGON_ADMIN_DB_POOL_MAX_SIZE", 4)?;
        if !(1..=4).contains(&admin_db_pool_max_size) {
            anyhow::bail!("FLAGON_ADMIN_DB_POOL_MAX_SIZE must be between 1 and 4");
        }
        let pool_max = read_u32(env, "FLAGON_DB_POOL_MAX_SIZE", defaults.max_size)?;
        if pool_max == 0 {
            anyhow::bail!("FLAGON_DB_POOL_MAX_SIZE must be > 0");
        }
        let pool_connection_timeout_secs = read_u64(
            env,
            "FLAGON_DB_POOL_CONNECTION_TIMEOUT_SECS",
            defaults.connection_timeout.as_secs(),
        )?;
        if pool_connection_timeout_secs == 0 {
            anyhow::bail!("FLAGON_DB_POOL_CONNECTION_TIMEOUT_SECS must be > 0");
        }
        let db_pool = DbPoolConfig {
            max_size: pool_max,
            connection_timeout: Duration::from_secs(pool_connection_timeout_secs),
        };

        // P5 — trusted proxy allowlist for the rate-limiter.
        let trusted_proxy = parse_trusted_proxy(env.get("FLAGON_TRUSTED_PROXY").ok())?;
        let deployment_profiles = env
            .get("FLAGON_DEPLOYMENT_PROFILES")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(ToOwned::to_owned)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let pq_hybrid_tls_probe = env.get(PQ_TLS_DEPLOYMENT_PROBE_ENV).ok();
        if let Some(probe) = pq_hybrid_tls_probe.as_deref()
            && !is_valid_pq_tls_probe_value(probe)
        {
            anyhow::bail!(
                "{PQ_TLS_DEPLOYMENT_PROBE_ENV} must be one of verified, x25519mlkem768, or tls13+x25519mlkem768"
            );
        }
        if requires_pq_tls_probe(&deployment_profiles)
            && !pq_hybrid_tls_probe
                .as_deref()
                .is_some_and(is_valid_pq_tls_probe_value)
        {
            anyhow::bail!(
                "high-security or sovereign deployment profiles require {PQ_TLS_DEPLOYMENT_PROBE_ENV} to confirm X25519MLKEM768 without classical fallback"
            );
        }

        Ok(Self {
            bind,
            metrics_bind,
            admin_bind,
            public_base_url,
            service_id,
            service_did,
            service_resolution,
            trust_domain,
            reader_keys: ReaderKeys::parse(
                &env.get("FLAGON_READER_KEYS")
                    .unwrap_or_else(|_| "[]".into()),
            )?,
            database_url,
            cors_allow_origins,
            admin_token,
            admin_token_rotation_window,
            development_mode,
            query_max_queries_per_ip_per_min,
            query_max_resolves_per_resource_per_min,
            db_pool,
            admin_db_pool_max_size,
            trusted_proxy,
            deployment_profiles,
            pq_hybrid_tls_probe,
        })
    }
}

/// Parse `FLAGON_TRUSTED_PROXY` into a list of IPs that the
/// rate-limiter trusts as the source of `X-Forwarded-For`. Empty /
/// unset returns `Ok(None)` which means "trust only the direct
/// `remote_addr`".
fn parse_trusted_proxy(value: Option<String>) -> anyhow::Result<Option<Vec<IpAddr>>> {
    let Some(raw) = value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let mut out = Vec::new();
    for part in raw.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let ip: IpAddr = part
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid FLAGON_TRUSTED_PROXY entry `{part}`: {e}"))?;
        out.push(ip);
    }
    if out.is_empty() {
        Ok(None)
    } else {
        Ok(Some(out))
    }
}

fn required_non_empty_env(env: &Settings, key: &str) -> anyhow::Result<String> {
    env.get(key)
        .map_err(|_| anyhow::anyhow!("{key} is required"))
        .and_then(|value| {
            let value = value.trim();
            if value.is_empty() {
                anyhow::bail!("{key} must not be empty");
            }
            Ok(value.to_owned())
        })
}

fn read_bool(env: &Settings, key: &str, default: bool) -> anyhow::Result<bool> {
    match env.get(key) {
        Ok(v) => match v.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" | "" => Ok(false),
            other => Err(anyhow::anyhow!("invalid boolean {key}={other}")),
        },
        Err(_) => Ok(default),
    }
}

fn read_u32(env: &Settings, key: &str, default: u32) -> anyhow::Result<u32> {
    u32::try_from(read_u64(env, key, u64::from(default))?)
        .map_err(|_| anyhow::anyhow!("{key} exceeds the 32-bit unsigned range"))
}

fn read_u64(env: &Settings, key: &str, default: u64) -> anyhow::Result<u64> {
    match env.get(key) {
        Ok(v) if v.is_empty() => Ok(default),
        Ok(v) => {
            u64::from_str(v.trim()).map_err(|e| anyhow::anyhow!("invalid integer {key}={v}: {e}"))
        }
        Err(_) => Ok(default),
    }
}

fn arg_value(name: &str) -> Option<String> {
    let mut args = std::env::args();
    while let Some(arg) = args.next() {
        if arg == name {
            return args.next();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn operator_configuration_rejects_invalid_posture_and_values() -> anyhow::Result<()> {
        let mut env = Settings::default();
        for (key, value) in [
            ("FLAGON_BIND", "127.0.0.1:7781"),
            ("FLAGON_METRICS_BIND", "127.0.0.1:9095"),
            ("FLAGON_SERVICE_DID", "did:web:directory.test"),
            ("FLAGON_SERVICE_METHOD_HISTORY_HEAD", "verified-head"),
            ("FLAGON_SERVICE_VERSION_ID", "verified-version"),
            ("DATABASE_URL", "postgres://localhost/unused"),
            ("FLAGON_TRUST_DOMAIN", "ak:trust_domain:local.test"),
            ("FLAGON_DEVELOPMENT_MODE", "false"),
            ("FLAGON_ADMIN_TOKEN", "development-only-secret"),
            ("FLAGON_ADMIN_TOKEN_ROTATION_WINDOW_SECS", "1"),
            ("FLAGON_QUERY_MAX_QUERIES_PER_IP_PER_MIN", "100"),
            ("FLAGON_QUERY_MAX_RESOLVES_PER_RESOURCE_PER_MIN", "20"),
            ("FLAGON_DB_POOL_MAX_SIZE", "2"),
            ("FLAGON_ADMIN_DB_POOL_MAX_SIZE", "2"),
            ("FLAGON_DB_POOL_CONNECTION_TIMEOUT_SECS", "1"),
            ("FLAGON_TRUSTED_PROXY", "127.0.0.1, ::1"),
        ] {
            env.set(key, value);
        }
        let good = AppConfig::from_settings(&env)?;
        assert!(good.admin_token.is_none());
        assert_eq!(good.admin_db_pool_max_size, 2);
        assert_eq!(good.admin_token_rotation_window, Duration::from_secs(1));
        assert_eq!(good.trusted_proxy.as_ref().unwrap().len(), 2);
        for (key, invalid, restore) in [
            ("FLAGON_BIND", "invalid", "127.0.0.1:7781"),
            ("FLAGON_METRICS_BIND", "invalid", "127.0.0.1:9095"),
            ("FLAGON_SERVICE_DID", "invalid", "did:web:directory.test"),
            ("FLAGON_SERVICE_METHOD_HISTORY_HEAD", " ", "verified-head"),
            ("FLAGON_TRUST_DOMAIN", "bad", "ak:trust_domain:local.test"),
            ("FLAGON_DEVELOPMENT_MODE", "maybe", "false"),
            ("FLAGON_DB_POOL_MAX_SIZE", "0", "2"),
            ("FLAGON_ADMIN_DB_POOL_MAX_SIZE", "0", "2"),
            ("FLAGON_ADMIN_DB_POOL_MAX_SIZE", "5", "2"),
            (
                "FLAGON_QUERY_MAX_QUERIES_PER_IP_PER_MIN",
                "4294967296",
                "100",
            ),
            (
                "FLAGON_QUERY_MAX_RESOLVES_PER_RESOURCE_PER_MIN",
                "4294967296",
                "20",
            ),
            ("FLAGON_DB_POOL_CONNECTION_TIMEOUT_SECS", "0", "1"),
            ("FLAGON_TRUSTED_PROXY", "localhost", "127.0.0.1, ::1"),
            (
                "ARKRET_PQ_TLS_DEPLOYMENT_PROBE",
                "classical-only",
                "x25519mlkem768",
            ),
            (
                "FLAGON_QUERY_MAX_QUERIES_PER_IP_PER_MIN",
                "not-an-integer",
                "100",
            ),
        ] {
            env.set(key, invalid);
            assert!(
                AppConfig::from_settings(&env).is_err(),
                "invalid {key} must fail closed"
            );
            env.set(key, restore);
        }
        env.set(
            "FLAGON_DEPLOYMENT_PROFILES",
            "ak.profile.sovereign_deployment.v1",
        );
        assert!(AppConfig::from_settings(&env).is_ok());
        env.set("ARKRET_PQ_TLS_DEPLOYMENT_PROBE", "");
        assert!(AppConfig::from_settings(&env).is_err());
        assert_eq!(
            config_path_from_args(&["flagon".into(), "--config=a.env".into()])?,
            Some("a.env".into())
        );
        assert_eq!(
            config_path_from_args(&["flagon".into(), "--config".into(), "a.env".into()])?,
            Some("a.env".into())
        );
        assert!(config_path_from_args(&["flagon".into(), "--config".into()]).is_err());
        assert!(config_path_from_args(&["flagon".into(), "--config=".into()]).is_err());
        assert!(
            config_path_from_args(&["flagon".into(), "--bind".into(), "127.0.0.1:0".into()])?
                .is_none()
        );
        let path =
            std::env::temp_dir().join(format!("flagon-config-test-{}.env", std::process::id()));
        std::fs::write(
            &path,
            "FLAGON_BIND=127.0.0.1:0\nDATABASE_URL=postgres://localhost/unused\nRUST_LOG=info\n",
        )?;
        assert_eq!(read_config_environment(&path)?.len(), 3);
        std::fs::write(&path, "UNSUPPORTED_SECRET=not-used\n")?;
        assert!(read_config_environment(&path).is_err());
        std::fs::write(&path, "malformed [ config\n")?;
        assert!(read_config_environment(&path).is_err());
        std::fs::remove_file(path)?;
        assert!(parse_trusted_proxy(None)?.is_none());
        assert!(parse_trusted_proxy(Some(" , ".into()))?.is_none());
        for boolean in ["true", "YES", "on", "1"] {
            env.set("FLAGON_DEVELOPMENT_MODE", boolean);
            assert!(read_bool(&env, "FLAGON_DEVELOPMENT_MODE", false)?);
        }
        for boolean in ["false", "OFF", "0", ""] {
            env.set("FLAGON_DEVELOPMENT_MODE", boolean);
            assert!(!read_bool(&env, "FLAGON_DEVELOPMENT_MODE", true)?);
        }
        env.set("FLAGON_QUERY_MAX_QUERIES_PER_IP_PER_MIN", "");
        assert_eq!(
            read_u64(&env, "FLAGON_QUERY_MAX_QUERIES_PER_IP_PER_MIN", 42)?,
            42
        );
        Ok(())
    }
}
