use crate::{
    httpx::validate::{Validation, normalize_email, strip, utf16_length},
    postgres::DatabaseConfig,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{SigningKey, VerifyingKey, pkcs8::DecodePrivateKey};
use ipnet::IpNet;
use reqwest::Url;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, fmt, net::IpAddr, path::Path, time::Duration};
use tracing::Level;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    All,
    Api,
    Identity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppEnv {
    Dev,
    Prod,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustProxy {
    None,
    Native,
}

#[derive(Clone)]
pub struct Config {
    pub app_env: AppEnv,
    pub target: Target,
    pub bind_address: IpAddr,
    pub port: u16,
    pub management_port: u16,
    pub log_level: Level,
    pub http_log_level: Option<Level>,
    pub database: DatabaseConfig,
    pub access_token_ttl: Duration,
    pub refresh_token_ttl: Duration,
    pub cors_origins: Vec<String>,
    pub trust_proxy: TrustProxy,
    pub trusted_proxies: Vec<IpNet>,
    pub body_limit: usize,
    pub rate_limit_max: u32,
    pub auth_rate_limit_max: u32,
    pub swagger_enabled: bool,
    pub admin_email: String,
    pub admin_password: String,
    pub identity_url: Option<Url>,
    pub jwt_private_key_file: String,
    pub jwt_public_keys_file: String,
    pub internal_token: String,
    pub max_in_flight: u32,
    pub hash_concurrency: u32,
    pub trace_sampling_probability: f64,
    pub tracing_disabled: bool,
    pub otel_service_name: String,
    pub otel_endpoint: Option<Url>,
    pub shutdown_propagation_delay: Duration,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("app_env", &self.app_env)
            .field("target", &self.target)
            .field("bind_address", &self.bind_address)
            .field("port", &self.port)
            .field("management_port", &self.management_port)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct ConfigError(Vec<String>);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.join("\n"))
    }
}
impl std::error::Error for ConfigError {}

const TRUSTED: &str = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,100.64.0.0/10,127.0.0.0/8,fc00::/7,fe80::/10,::1/128";

struct Reader<F> {
    lookup: F,
    errors: Vec<String>,
}

impl<F: Fn(&str) -> Option<String>> Reader<F> {
    fn value(&self, key: &str, default: &str) -> String {
        (self.lookup)(key).unwrap_or_else(|| default.into())
    }
    fn fail(&mut self, key: &str, message: &str) {
        self.errors.push(format!("{key}: {message}"));
    }
    fn choice(&mut self, key: &str, default: &str, choices: &[&str]) -> String {
        let value = self.value(key, default);
        if choices.contains(&value.as_str()) {
            value
        } else {
            self.fail(key, &format!("must be one of {}", choices.join(", ")));
            default.into()
        }
    }
    fn integer(&mut self, key: &str, default: u32, max: u32) -> u32 {
        match self.value(key, &default.to_string()).parse::<u32>() {
            Ok(n) if (1..=max).contains(&n) => n,
            _ => {
                self.fail(key, &format!("must be an integer between 1 and {max}"));
                default
            }
        }
    }
    fn boolean(&mut self, key: &str, default: bool) -> bool {
        match self
            .value(key, if default { "true" } else { "false" })
            .as_str()
        {
            "1" | "t" | "T" | "true" | "TRUE" | "True" => true,
            "0" | "f" | "F" | "false" | "FALSE" | "False" => false,
            _ => {
                self.fail(key, "must be a boolean");
                default
            }
        }
    }
    fn level(&mut self, key: &str, value: &str) -> Level {
        match value.to_ascii_uppercase().as_str() {
            "DEBUG" => Level::DEBUG,
            "INFO" => Level::INFO,
            "WARN" => Level::WARN,
            "ERROR" => Level::ERROR,
            _ => {
                self.fail(key, "must be DEBUG, INFO, WARN or ERROR");
                Level::INFO
            }
        }
    }
    fn duration(&mut self, key: &str, default: &str) -> Duration {
        match parse_duration(&self.value(key, default)) {
            Some(d) if d >= Duration::from_secs(1) => d,
            _ => {
                self.fail(key, "must be a duration of at least 1s (units s, m, h, d)");
                parse_duration(default).unwrap()
            }
        }
    }
    fn probability(&mut self, key: &str, default: f64) -> f64 {
        match self.value(key, &default.to_string()).parse::<f64>() {
            Ok(n) if (0.0..=1.0).contains(&n) => n,
            _ => {
                self.fail(key, "must be a probability between 0 and 1");
                default
            }
        }
    }
}

pub fn worker_count() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from)
}

pub fn parse_duration(value: &str) -> Option<Duration> {
    let (number, multiplier) = match value.as_bytes().last()? {
        b's' => (value.strip_suffix('s')?, 1),
        b'm' => (value.strip_suffix('m')?, 60),
        b'h' => (value.strip_suffix('h')?, 3600),
        b'd' => (value.strip_suffix('d')?, 86400),
        _ => return None,
    };
    let nanos = number
        .parse::<i64>()
        .ok()?
        .checked_mul(multiplier)?
        .checked_mul(1_000_000_000)?;
    Some(Duration::from_nanos(nanos.try_into().ok()?))
}

pub fn parse_size(value: &str) -> Option<usize> {
    let number = value.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let multiplier = match value[number.len()..].to_ascii_uppercase().as_str() {
        "" | "B" => 1,
        "KB" => 1 << 10,
        "MB" => 1 << 20,
        "GB" => 1 << 30,
        "TB" => 1 << 40,
        _ => return None,
    };
    let bytes = number.parse::<i64>().ok()?.checked_mul(multiplier)?;
    if bytes < 1 {
        return None;
    }
    bytes.try_into().ok()
}

// Go's shutdown delay accepts fractional and compound durations as well as zero.
fn shutdown_duration(value: &str) -> Option<Duration> {
    let negative = value.starts_with('-');
    let mut rest = value.strip_prefix(['+', '-']).unwrap_or(value);
    if rest.is_empty() {
        return None;
    }
    if rest == "0" {
        return Some(Duration::ZERO);
    }
    let mut nanos = 0u64;
    while !rest.is_empty() {
        let end = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(rest.len());
        let number = &rest[..end];
        rest = &rest[end..];
        let (unit, factor) = [
            ("ns", 1u64),
            ("us", 1000),
            ("µs", 1000),
            ("μs", 1000),
            ("ms", 1_000_000),
            ("s", 1_000_000_000),
            ("m", 60_000_000_000),
            ("h", 3_600_000_000_000),
        ]
        .into_iter()
        .find(|(u, _)| rest.starts_with(u))?;
        let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
        if number.is_empty()
            || whole.is_empty() && fraction.is_empty()
            || !whole
                .bytes()
                .chain(fraction.bytes())
                .all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let whole = if whole.is_empty() {
            0
        } else {
            whole.parse::<u64>().ok()?
        };
        nanos = nanos.checked_add(whole.checked_mul(factor)?)?;
        if !fraction.is_empty() {
            // Keep enough decimal digits to resolve every supported unit to ns.
            let digits = &fraction[..fraction.len().min(19)];
            let part =
                digits.parse::<u128>().ok()? * u128::from(factor) / 10u128.pow(digits.len() as u32);
            nanos = nanos.checked_add(part as u64)?;
        }
        rest = &rest[unit.len()..];
    }
    if negative && nanos != 0 || nanos > i64::MAX as u64 {
        return None;
    }
    Some(Duration::from_nanos(nanos))
}

fn split_values(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(strip)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn http_url(value: &str) -> Option<Url> {
    let url = Url::parse(value).ok()?;
    (matches!(url.scheme(), "http" | "https")
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.port() != Some(0)
        && url.query().is_none()
        && url.fragment().is_none())
    .then_some(url)
}

fn valid_origin(value: &str) -> bool {
    if matches!(value, "*" | "null") {
        return true;
    }
    let value = value.strip_suffix(":[*]").unwrap_or(value);
    http_url(value).is_some_and(|url| url.path() == "/")
}

fn valid_private_key(path: &str) -> bool {
    std::fs::read_to_string(path)
        .ok()
        .is_some_and(|pem| SigningKey::from_pkcs8_pem(&pem).is_ok())
}

fn valid_public_keys(path: &str) -> bool {
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    let Ok(set) = serde_json::from_slice::<Value>(&bytes) else {
        return false;
    };
    set["keys"].as_array().is_some_and(|keys| {
        keys.iter().all(|key| {
            if key["kty"] != "OKP"
                || key["crv"] != "Ed25519"
                || key.get("d").is_some()
                || key.get("alg").is_some_and(|v| v != "EdDSA" && v != "")
                || key.get("use").is_some_and(|v| v != "sig" && v != "")
            {
                return false;
            }
            let Some(x) = key["x"].as_str() else {
                return false;
            };
            let Ok(bytes) = URL_SAFE_NO_PAD.decode(x) else {
                return false;
            };
            let Ok(bytes) = <[u8; 32]>::try_from(bytes) else {
                return false;
            };
            if VerifyingKey::from_bytes(&bytes).is_err() {
                return false;
            }
            let thumbprint = URL_SAFE_NO_PAD.encode(Sha256::digest(format!(
                r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#
            )));
            key.get("kid").is_none_or(|v| v == "" || v == &thumbprint)
        })
    })
}

fn read_dotenv(path: &Path) -> (HashMap<String, String>, Vec<String>) {
    let mut values = HashMap::new();
    let mut errors = Vec::new();
    match dotenvy::from_path_iter(path) {
        Ok(iter) => {
            for entry in iter {
                match entry {
                    Ok((key, value)) => {
                        values.insert(key, value);
                    }
                    Err(_) => errors.push("invalid .env assignment".into()),
                }
            }
        }
        Err(dotenvy::Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(_) => errors.push("could not read .env".into()),
    }
    (values, errors)
}

pub fn healthcheck_port() -> Option<u16> {
    let (file, _) = read_dotenv(Path::new(".env"));
    let value = std::env::var("MANAGEMENT_PORT")
        .ok()
        .or_else(|| file.get("MANAGEMENT_PORT").cloned())
        .unwrap_or_else(|| "8081".into());
    value.parse::<u16>().ok().filter(|port| *port != 0)
}

impl Config {
    pub fn load(args: impl IntoIterator<Item = String>) -> Result<Self, ConfigError> {
        Self::load_with_overrides(args, &HashMap::new())
    }

    pub fn load_with_overrides(
        args: impl IntoIterator<Item = String>,
        overrides: &HashMap<String, String>,
    ) -> Result<Self, ConfigError> {
        let (file, mut errors) = read_dotenv(Path::new(".env"));
        let result = Self::from_sources(
            |key| {
                overrides
                    .get(key)
                    .cloned()
                    .or_else(|| std::env::var(key).ok())
                    .or_else(|| file.get(key).cloned())
            },
            args,
        );
        match result {
            Ok(config) if errors.is_empty() => Ok(config),
            Ok(_) => Err(ConfigError(errors)),
            Err(mut e) => {
                errors.append(&mut e.0);
                Err(ConfigError(errors))
            }
        }
    }

    pub fn from_sources<F, I, A>(lookup: F, args: I) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
        I: IntoIterator<Item = A>,
        A: AsRef<str>,
    {
        let mut r = Reader {
            lookup,
            errors: Vec::new(),
        };
        let app_env = if r.choice("APP_ENV", "dev", &["dev", "prod"]) == "prod" {
            AppEnv::Prod
        } else {
            AppEnv::Dev
        };
        let mut target = r.value("TARGET", "all");
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let arg = arg.as_ref();
            if matches!(arg, "--target" | "-target") {
                if let Some(value) = args.next() {
                    target = value.as_ref().into();
                } else {
                    r.fail("command line", "target flag requires a value");
                }
            } else if let Some(value) = arg
                .strip_prefix("--target=")
                .or_else(|| arg.strip_prefix("-target="))
            {
                target = value.into();
            } else {
                r.fail(
                    "command line",
                    "expected only --target=all, --target=api or --target=identity",
                );
            }
        }
        let target = match target.as_str() {
            "all" => Target::All,
            "api" => Target::Api,
            "identity" => Target::Identity,
            _ => {
                r.fail("TARGET", "must be all, api or identity");
                Target::All
            }
        };
        let port = r.integer("PORT", 8080, 65535) as u16;
        let management_port = r.integer("MANAGEMENT_PORT", 8081, 65535) as u16;
        if port == management_port {
            r.fail("MANAGEMENT_PORT", "must differ from PORT");
        }
        let bind_address = r
            .value("BIND_ADDRESS", "0.0.0.0")
            .parse()
            .unwrap_or_else(|_| {
                r.fail("BIND_ADDRESS", "must be an IP address");
                IpAddr::from([0, 0, 0, 0])
            });
        let log_level = r.level("LOG_LEVEL", &r.value("LOG_LEVEL", "INFO"));
        let http_log_level =
            (r.lookup)("LOGGING_LEVEL_HTTP").map(|v| r.level("LOGGING_LEVEL_HTTP", &v));
        let max = i32::MAX as u32;
        let database = DatabaseConfig {
            url: r.value("DATABASE_URL", ""),
            username: r.value("DATABASE_USERNAME", ""),
            password: r.value("DATABASE_PASSWORD", ""),
            max_connections: r.integer("DATABASE_POOL_MAX", 10, max),
        };
        if let Err(error) = database.connect_options() {
            r.errors.push(error.into());
        }
        let access_token_ttl = r.duration("ACCESS_TOKEN_TTL", "15m");
        let refresh_token_ttl = r.duration("REFRESH_TOKEN_TTL", "30d");
        let cors_origins = split_values(&r.value("CORS_ORIGINS", ""));
        if cors_origins.iter().any(|s| !valid_origin(s)) {
            r.fail("CORS_ORIGINS", "must contain valid origin patterns");
        }
        let trust_proxy = if r.choice("TRUST_PROXY", "none", &["none", "native"]) == "native" {
            TrustProxy::Native
        } else {
            TrustProxy::None
        };
        let mut trusted_proxies = Vec::new();
        for entry in split_values(&r.value("TRUSTED_PROXIES", TRUSTED)) {
            match entry.parse::<IpNet>() {
                Ok(net) => trusted_proxies.push(net.trunc()),
                Err(_) => r.fail("TRUSTED_PROXIES", "must contain CIDR prefixes"),
            }
        }
        let body_limit = parse_size(&r.value("BODY_LIMIT", "100KB")).unwrap_or_else(|| {
            r.fail(
                "BODY_LIMIT",
                "must be a positive byte size (B, KB, MB, GB, TB)",
            );
            102400
        });
        let rate_limit_max = r.integer("RATE_LIMIT_MAX", 100, max);
        let auth_rate_limit_max = r.integer("AUTH_RATE_LIMIT_MAX", 10, max);
        let swagger_enabled = r.boolean("SWAGGER_ENABLED", app_env == AppEnv::Dev);
        let mut trace_sampling_probability = r.probability(
            "MANAGEMENT_TRACING_SAMPLING_PROBABILITY",
            if app_env == AppEnv::Prod { 0.1 } else { 1. },
        );
        if r.value("OTEL_TRACES_SAMPLER", "") == "parentbased_traceidratio" {
            trace_sampling_probability =
                r.probability("OTEL_TRACES_SAMPLER_ARG", trace_sampling_probability);
        }
        let tracing_disabled = !r.boolean("MANAGEMENT_TRACING_ENABLED", true);
        let otel_service_name = r.value("OTEL_SERVICE_NAME", "rust-starter-production");
        let endpoint = r.value("OTEL_EXPORTER_OTLP_ENDPOINT", "");
        let otel_endpoint = if endpoint.is_empty() {
            None
        } else {
            let url = http_url(&endpoint);
            if url.is_none() {
                r.fail(
                    "OTEL_EXPORTER_OTLP_ENDPOINT",
                    "must be an absolute HTTP or HTTPS URL",
                );
            }
            url
        };
        let admin_email = normalize_email(&r.value("ADMIN_EMAIL", ""));
        let admin_password = r.value("ADMIN_PASSWORD", "");
        let mut validation = Validation::default();
        validation.email("ADMIN_EMAIL", Some(&admin_email));
        validation.size("ADMIN_EMAIL", Some(&admin_email), 0, 254);
        for issue in validation.issues() {
            r.fail(&issue.path, &issue.message);
        }
        if !admin_password.is_empty() && utf16_length(&admin_password) < 8 {
            r.fail("ADMIN_PASSWORD", "must be at least 8 characters");
        }
        let identity = r.value("IDENTITY_URL", "");
        let identity_url = if identity.is_empty() {
            if target == Target::Api {
                r.fail("IDENTITY_URL", "is required for the api target");
            }
            None
        } else {
            let url = http_url(&identity);
            if url.is_none() {
                r.fail("IDENTITY_URL", "must be an absolute HTTP or HTTPS URL");
            }
            url
        };
        let (jwt_private_key_file, jwt_public_keys_file) = if target == Target::Api {
            (String::new(), String::new())
        } else {
            let private = r.value("JWT_PRIVATE_KEY_FILE", "");
            let public = r.value("JWT_PUBLIC_KEYS_FILE", "");
            if private.is_empty() {
                r.fail("JWT_PRIVATE_KEY_FILE", "is required for all and identity (PKCS#8 PEM Ed25519; JWT_SECRET is unsupported)");
            } else if !valid_private_key(&private) {
                r.fail(
                    "JWT_PRIVATE_KEY_FILE",
                    "must contain a readable PKCS#8 PEM Ed25519 private key",
                );
            }
            if !public.is_empty() && !valid_public_keys(&public) {
                r.fail(
                    "JWT_PUBLIC_KEYS_FILE",
                    "must contain a readable Ed25519 public JWK set",
                );
            }
            (private, public)
        };
        let internal_token = r.value("INTERNAL_TOKEN", "");
        if (target != Target::All || !internal_token.is_empty())
            && internal_token.chars().count() < 32
        {
            r.fail(
                "INTERNAL_TOKEN",
                "must be at least 32 characters (required for api and identity)",
            );
        }
        if !internal_token.is_empty() && !internal_token.bytes().all(|b| b.is_ascii_graphic()) {
            r.fail(
                "INTERNAL_TOKEN",
                "must contain only visible ASCII characters",
            );
        }
        let max_in_flight = r.integer("MAX_IN_FLIGHT", 64, max);
        let hash_concurrency = r.integer("HASH_CONCURRENCY", worker_count().min(2) as u32, max);
        let shutdown_propagation_delay =
            shutdown_duration(&r.value("SHUTDOWN_PROPAGATION_DELAY", "1s")).unwrap_or_else(|| {
                r.fail(
                    "SHUTDOWN_PROPAGATION_DELAY",
                    "must be a nonnegative duration",
                );
                Duration::from_secs(1)
            });
        if !r.errors.is_empty() {
            return Err(ConfigError(r.errors));
        }
        Ok(Self {
            app_env,
            target,
            bind_address,
            port,
            management_port,
            log_level,
            http_log_level,
            database,
            access_token_ttl,
            refresh_token_ttl,
            cors_origins,
            trust_proxy,
            trusted_proxies,
            body_limit,
            rate_limit_max,
            auth_rate_limit_max,
            swagger_enabled,
            admin_email,
            admin_password,
            identity_url,
            jwt_private_key_file,
            jwt_public_keys_file,
            internal_token,
            max_in_flight,
            hash_concurrency,
            trace_sampling_probability,
            tracing_disabled,
            otel_service_name,
            otel_endpoint,
            shutdown_propagation_delay,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::dev_key::ensure_key;

    fn parse(values: &[(&str, &str)], args: &[&str]) -> Result<Config, ConfigError> {
        Config::from_sources(
            |key| {
                values
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| v.to_string())
            },
            args,
        )
    }

    #[test]
    fn defaults() {
        let directory = tempfile::tempdir().unwrap();
        let key = directory.path().join("key.pem");
        ensure_key(&key).unwrap();
        let c = parse(
            &[
                ("DATABASE_URL", "postgres://localhost/starter"),
                ("JWT_PRIVATE_KEY_FILE", key.to_str().unwrap()),
            ],
            &[],
        )
        .unwrap();
        assert_eq!(c.app_env, AppEnv::Dev);
        assert_eq!(c.target, Target::All);
        assert_eq!((c.port, c.management_port), (8080, 8081));
        assert_eq!(c.bind_address, IpAddr::from([0, 0, 0, 0]));
        assert_eq!(c.log_level, Level::INFO);
        assert_eq!(c.database.max_connections, 10);
        assert_eq!(c.access_token_ttl, Duration::from_secs(900));
        assert_eq!(c.refresh_token_ttl, Duration::from_secs(30 * 86400));
        assert_eq!(c.body_limit, 102400);
        assert_eq!((c.rate_limit_max, c.auth_rate_limit_max), (100, 10));
        assert!(c.swagger_enabled);
        assert_eq!(c.trace_sampling_probability, 1.);
        assert_eq!(c.otel_service_name, "rust-starter-production");
        assert_eq!(c.max_in_flight, 64);
        assert_eq!(c.hash_concurrency as usize, worker_count().min(2));
        assert_eq!(c.trusted_proxies.len(), 9);
        assert_eq!(c.trust_proxy, TrustProxy::None);
        assert_eq!(c.shutdown_propagation_delay, Duration::from_secs(1));
    }

    #[test]
    fn overrides() {
        let values = [
            ("APP_ENV", "prod"),
            ("TARGET", "identity"),
            ("PORT", "1234"),
            ("MANAGEMENT_PORT", "1235"),
            ("BIND_ADDRESS", "127.0.0.1"),
            ("LOG_LEVEL", "DEBUG"),
            ("DATABASE_URL", "jdbc:postgresql://localhost/starter"),
            ("DATABASE_USERNAME", "user"),
            ("DATABASE_PASSWORD", "secret"),
            ("DATABASE_POOL_MAX", "3"),
            ("ACCESS_TOKEN_TTL", "1s"),
            ("REFRESH_TOKEN_TTL", "2d"),
            (
                "CORS_ORIGINS",
                " https://a.example.com , ,https://*.example.com ",
            ),
            ("TRUST_PROXY", "native"),
            ("TRUSTED_PROXIES", "127.0.0.0/8, ::1/128"),
            ("BODY_LIMIT", "2MB"),
            ("RATE_LIMIT_MAX", "9"),
            ("AUTH_RATE_LIMIT_MAX", "2"),
            ("ADMIN_EMAIL", " Admin@EXAMPLE.COM "),
            ("ADMIN_PASSWORD", "😀😀😀😀"),
            ("IDENTITY_URL", "http://localhost:9090"),
            ("MAX_IN_FLIGHT", "8"),
            ("HASH_CONCURRENCY", "1"),
            ("SHUTDOWN_PROPAGATION_DELAY", "0s"),
            ("INTERNAL_TOKEN", "abcdefghijklmnopqrstuvwxyz123456"),
        ];
        for args in [
            &["-target=api"][..],
            &["--target=api"],
            &["-target", "api"],
            &["--target", "api"],
        ] {
            let c = parse(&values, args).unwrap();
            assert_eq!(c.app_env, AppEnv::Prod);
            assert_eq!(c.trace_sampling_probability, 0.1);
            assert!(!c.swagger_enabled);
            assert_eq!(c.target, Target::Api);
            assert_eq!((c.port, c.management_port), (1234, 1235));
            assert_eq!(c.bind_address, IpAddr::from([127, 0, 0, 1]));
            assert_eq!(c.log_level, Level::DEBUG);
            assert_eq!(c.database.username, "user");
            assert_eq!(c.database.password, "secret");
            assert_eq!(c.database.max_connections, 3);
            assert_eq!(c.access_token_ttl, Duration::from_secs(1));
            assert_eq!(c.refresh_token_ttl, Duration::from_secs(172800));
            assert_eq!(c.body_limit, 2 << 20);
            assert_eq!(c.trust_proxy, TrustProxy::Native);
            assert_eq!(c.trusted_proxies.len(), 2);
            assert_eq!(c.admin_email, "admin@example.com");
            assert_eq!(c.admin_password, "😀😀😀😀");
            assert_eq!((c.rate_limit_max, c.auth_rate_limit_max), (9, 2));
            assert_eq!((c.max_in_flight, c.hash_concurrency), (8, 1));
            assert_eq!(c.identity_url.unwrap().as_str(), "http://localhost:9090/");
            assert_eq!(c.shutdown_propagation_delay, Duration::ZERO);
            assert_eq!(
                c.cors_origins,
                ["https://a.example.com", "https://*.example.com"]
            );
        }
        let mut values = values.to_vec();
        values.push(("SWAGGER_ENABLED", "TRUE"));
        assert!(parse(&values, &["--target=api"]).unwrap().swagger_enabled);
    }

    #[test]
    fn all_errors_without_secrets() {
        let directory = tempfile::tempdir().unwrap();
        let key = directory.path().join("bad.pem");
        std::fs::write(&key, "short-jwt-key").unwrap();
        let values = [
            ("APP_ENV", "staging"),
            ("TARGET", "all"),
            ("PORT", "invalid"),
            ("MANAGEMENT_PORT", "-1"),
            ("LOG_LEVEL", "TRACE-invalid"),
            (
                "DATABASE_URL",
                "postgres://user:urlsecret-123@localhost:invalid/db",
            ),
            ("DATABASE_PASSWORD", "dbsecret-123"),
            ("DATABASE_POOL_MAX", "0"),
            ("ACCESS_TOKEN_TTL", "0s"),
            ("REFRESH_TOKEN_TTL", "9999999999999999999d"),
            ("CORS_ORIGINS", "not-an-origin"),
            ("TRUST_PROXY", "bad"),
            ("TRUSTED_PROXIES", "bad-cidr"),
            ("BODY_LIMIT", "9999999999999999999TB"),
            ("RATE_LIMIT_MAX", "0"),
            ("AUTH_RATE_LIMIT_MAX", "-1"),
            ("SWAGGER_ENABLED", "maybe"),
            ("ADMIN_EMAIL", "invalid"),
            ("ADMIN_PASSWORD", "pw-1234"),
            ("IDENTITY_URL", "file:///secret"),
            ("JWT_PUBLIC_KEYS_FILE", "/nonexistent"),
            ("JWT_PRIVATE_KEY_FILE", key.to_str().unwrap()),
            ("JWT_SECRET", "legacy-short-jwt"),
            ("MAX_IN_FLIGHT", "0"),
            ("HASH_CONCURRENCY", "0"),
            ("SHUTDOWN_PROPAGATION_DELAY", "-1s"),
            ("INTERNAL_TOKEN", "secret-token"),
            ("BIND_ADDRESS", "not-an-ip"),
            ("MANAGEMENT_TRACING_SAMPLING_PROBABILITY", "NaN"),
            ("MANAGEMENT_TRACING_ENABLED", "maybe"),
        ];
        let message = parse(&values, &[]).err().unwrap().to_string();
        for (field, _) in values {
            if !matches!(field, "TARGET" | "DATABASE_PASSWORD" | "JWT_SECRET") {
                assert!(
                    message.contains(&format!("{field}:")),
                    "missing issue for {field}"
                );
            }
        }
        for secret in [
            "pw-1234",
            "dbsecret-123",
            "urlsecret-123",
            "short-jwt-key",
            "legacy-short-jwt",
            "secret-token",
        ] {
            assert!(!message.contains(secret), "secret exposed");
        }
    }

    #[test]
    fn target_requirements() {
        let message = parse(
            &[
                ("TARGET", "api"),
                ("DATABASE_URL", "postgres://localhost/starter"),
            ],
            &[],
        )
        .err()
        .unwrap()
        .to_string();
        assert!(message.contains("IDENTITY_URL"));
        assert!(message.contains("INTERNAL_TOKEN"));
        assert!(!message.contains("JWT_PRIVATE_KEY_FILE"));
        assert!(
            parse(
                &[
                    ("TARGET", "invalid"),
                    ("DATABASE_URL", "postgres://localhost/starter")
                ],
                &[]
            )
            .err()
            .unwrap()
            .to_string()
            .contains("TARGET")
        );
        let c = parse(
            &[
                ("TARGET", "api"),
                ("DATABASE_URL", "postgres://localhost/starter"),
                ("IDENTITY_URL", "http://identity:8090"),
                ("INTERNAL_TOKEN", "abcdefghijklmnopqrstuvwxyz123456"),
                ("JWT_PRIVATE_KEY_FILE", "/unmounted-private-key.pem"),
                ("JWT_PUBLIC_KEYS_FILE", "/unmounted-public-keys.json"),
            ],
            &[],
        )
        .unwrap();
        assert!(c.jwt_private_key_file.is_empty() && c.jwt_public_keys_file.is_empty());
    }

    #[test]
    fn dotenv_precedence() {
        let directory = tempfile::tempdir().unwrap();
        let key = directory.path().join("key.pem");
        ensure_key(&key).unwrap();
        let path = directory.path().join(".env");
        std::fs::write(&path, format!("PORT=5678\nTARGET=identity\nDATABASE_URL=postgres://localhost/starter\nJWT_PRIVATE_KEY_FILE={}\nADMIN_PASSWORD='  secret  '\n",key.display())).unwrap();
        let (file, errors) = read_dotenv(&path);
        assert!(errors.is_empty());
        assert_eq!(file["PORT"], "5678");
        assert_eq!(file["ADMIN_PASSWORD"], "  secret  ");
        let process = HashMap::from([("PORT", "4321")]);
        let c = Config::from_sources(
            |key| {
                process
                    .get(key)
                    .map(|s| s.to_string())
                    .or_else(|| file.get(key).cloned())
            },
            ["-target=all"],
        )
        .unwrap();
        assert_eq!(c.port, 4321);
        assert_eq!(c.admin_password, "  secret  ");
        assert_eq!(c.target, Target::All);
    }

    #[test]
    fn parser_boundaries() {
        assert_eq!(parse_size("100kb"), Some(102400));
        assert_eq!(parse_size("9223372036854775807"), Some(i64::MAX as usize));
        for s in [
            "0",
            "-1",
            "9223372036854775808B",
            "9223372036854775807KB",
            "1.5KB",
            "1KiB",
        ] {
            assert_eq!(parse_size(s), None);
        }
        assert_eq!(parse_duration("1d"), Some(Duration::from_secs(86400)));
        for s in ["", "-1s", "1ms", "1.2h", "9223372037s"] {
            assert_eq!(parse_duration(s), None);
        }
        assert_eq!(
            shutdown_duration("1m2.5s"),
            Some(Duration::from_millis(62500))
        );
        assert_eq!(shutdown_duration("1ms"), Some(Duration::from_millis(1)));
        assert_eq!(shutdown_duration("-1s"), None);
    }
}
