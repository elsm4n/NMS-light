use std::{net::SocketAddr, path::Path, time::Duration};

use config::{Config, Environment};
use ipnet::IpNet;
use serde::Deserialize;

use crate::state::{AuthSecurityConfig, HttpSecurityConfig, WebhookDispatcherConfig};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DataRetentionConfig {
    pub metrics_compress_after_days: Option<u32>,
    pub metrics_retention_days: Option<u32>,
    pub outbox_retention_days: Option<u32>,
    pub alert_events_retention_days: Option<u32>,
}

impl DataRetentionConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        for (name, value) in [
            (
                "NMS_METRICS_COMPRESS_AFTER_DAYS",
                self.metrics_compress_after_days,
            ),
            ("NMS_METRICS_RETENTION_DAYS", self.metrics_retention_days),
            ("NMS_OUTBOX_RETENTION_DAYS", self.outbox_retention_days),
            (
                "NMS_ALERT_EVENTS_RETENTION_DAYS",
                self.alert_events_retention_days,
            ),
        ] {
            if let Some(days) = value
                && days > 3_650
            {
                anyhow::bail!("{name} must be between 0 (disabled) and 3650 days");
            }
        }
        if let (Some(compress_days), Some(retention_days)) = (
            self.metrics_compress_after_days.filter(|&d| d > 0),
            self.metrics_retention_days.filter(|&d| d > 0),
        ) && compress_days >= retention_days
        {
            anyhow::bail!(
                "NMS_METRICS_COMPRESS_AFTER_DAYS must be smaller than NMS_METRICS_RETENTION_DAYS"
            );
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct RawSettings {
    database_url: String,
    db_max_connections: Option<u32>,
    listen_addr: String,
    jwt_secret: String,
    credential_key_hex: String,
    credential_legacy_keys_hex: String,
    cors_allowed_origins: String,
    http_request_timeout_seconds: u64,
    discovery_cidrs: String,
    max_probe_concurrency: usize,
    discovery_max_concurrency: Option<usize>,
    webhook_max_attempts: i32,
    webhook_max_concurrency: usize,
    metrics_compress_after_days: Option<u32>,
    metrics_retention_days: Option<u32>,
    outbox_retention_days: Option<u32>,
    alert_events_retention_days: Option<u32>,
    auth_rate_limit_window_seconds: u64,
    login_rate_limit_per_ip: usize,
    login_rate_limit_per_email: usize,
    ws_ticket_rate_limit_per_user: usize,
    trust_proxy: bool,
    bootstrap_admin_email: Option<String>,
    bootstrap_admin_password: Option<String>,
}

pub struct AppConfig {
    pub database_url: String,
    pub db_max_connections: u32,
    pub listen_addr: SocketAddr,
    pub jwt_secret: String,
    pub credential_key: [u8; 32],
    pub credential_legacy_keys: Vec<[u8; 32]>,
    pub http_security: HttpSecurityConfig,
    pub discovery_networks: Vec<IpNet>,
    pub max_probe_concurrency: usize,
    pub discovery_max_concurrency: usize,
    pub webhook_dispatcher: WebhookDispatcherConfig,
    pub data_retention: DataRetentionConfig,
    pub auth_security: AuthSecurityConfig,
    pub bootstrap_admin_email: Option<String>,
    pub bootstrap_admin_password: Option<String>,
}

impl AppConfig {
    pub fn from_env() -> anyhow::Result<Self> {
        if Path::new(".env").exists() {
            dotenvy::dotenv()?;
        }

        let defaults = AuthSecurityConfig::default();
        let http_defaults = HttpSecurityConfig::default();
        let webhook_defaults = WebhookDispatcherConfig::default();
        let mut raw: RawSettings = Config::builder()
            .set_default("listen_addr", "127.0.0.1:8080")?
            .set_default("credential_legacy_keys_hex", "")?
            .set_default("cors_allowed_origins", "")?
            .set_default(
                "http_request_timeout_seconds",
                http_defaults.request_timeout.as_secs(),
            )?
            .set_default("discovery_cidrs", "")?
            .set_default("max_probe_concurrency", 32)?
            .set_default("webhook_max_attempts", webhook_defaults.max_attempts)?
            .set_default(
                "webhook_max_concurrency",
                webhook_defaults.max_concurrency as i64,
            )?
            .set_default(
                "auth_rate_limit_window_seconds",
                defaults.rate_limit_window.as_secs(),
            )?
            .set_default("login_rate_limit_per_ip", defaults.login_max_per_ip as i64)?
            .set_default(
                "login_rate_limit_per_email",
                defaults.login_max_per_email as i64,
            )?
            .set_default(
                "ws_ticket_rate_limit_per_user",
                defaults.ws_ticket_max_per_user as i64,
            )?
            .set_default("trust_proxy", defaults.trust_proxy)?
            .add_source(
                Environment::with_prefix("NMS")
                    .prefix_separator("_")
                    .separator("__"),
            )
            .build()?
            .try_deserialize()?;

        let listen_addr = raw.listen_addr.parse::<SocketAddr>()?;
        let discovery_networks = parse_discovery_networks(&raw.discovery_cidrs)?;
        let cors_allowed_origins = parse_cors_allowed_origins(&raw.cors_allowed_origins)?;
        if !(1..=300).contains(&raw.http_request_timeout_seconds) {
            anyhow::bail!("NMS_HTTP_REQUEST_TIMEOUT_SECONDS must be between 1 and 300");
        }
        if !(1..=512).contains(&raw.max_probe_concurrency) {
            anyhow::bail!("NMS_MAX_PROBE_CONCURRENCY must be between 1 and 512");
        }
        let discovery_max_concurrency = resolve_discovery_max_concurrency(
            raw.discovery_max_concurrency,
            raw.max_probe_concurrency,
        )?;
        let db_max_connections =
            resolve_db_max_connections(raw.db_max_connections, raw.max_probe_concurrency)?;
        if !(1..=100).contains(&raw.webhook_max_attempts) {
            anyhow::bail!("NMS_WEBHOOK_MAX_ATTEMPTS must be between 1 and 100");
        }
        if !(1..=64).contains(&raw.webhook_max_concurrency) {
            anyhow::bail!("NMS_WEBHOOK_MAX_CONCURRENCY must be between 1 and 64");
        }
        let data_retention = DataRetentionConfig {
            metrics_compress_after_days: raw.metrics_compress_after_days,
            metrics_retention_days: raw.metrics_retention_days,
            outbox_retention_days: raw.outbox_retention_days,
            alert_events_retention_days: raw.alert_events_retention_days,
        };
        data_retention.validate()?;
        if !(1..=3_600).contains(&raw.auth_rate_limit_window_seconds) {
            anyhow::bail!("NMS_AUTH_RATE_LIMIT_WINDOW_SECONDS must be between 1 and 3600");
        }
        if !(1..=10_000).contains(&raw.login_rate_limit_per_ip)
            || !(1..=10_000).contains(&raw.login_rate_limit_per_email)
            || !(1..=10_000).contains(&raw.ws_ticket_rate_limit_per_user)
        {
            anyhow::bail!("auth rate limits must be between 1 and 10000");
        }
        if raw.jwt_secret.len() < 32 {
            anyhow::bail!("NMS_JWT_SECRET must contain at least 32 bytes");
        }

        let credential_key = decode_hex_key(&raw.credential_key_hex, "NMS_CREDENTIAL_KEY_HEX")?;
        let credential_legacy_keys = parse_legacy_credential_keys(&raw.credential_legacy_keys_hex)?;
        zeroize::Zeroize::zeroize(&mut raw.credential_key_hex);
        zeroize::Zeroize::zeroize(&mut raw.credential_legacy_keys_hex);

        if raw.bootstrap_admin_email.is_some() != raw.bootstrap_admin_password.is_some() {
            anyhow::bail!(
                "NMS_BOOTSTRAP_ADMIN_EMAIL and NMS_BOOTSTRAP_ADMIN_PASSWORD must be set together"
            );
        }

        let auth_security = AuthSecurityConfig {
            rate_limit_window: Duration::from_secs(raw.auth_rate_limit_window_seconds),
            login_max_per_ip: raw.login_rate_limit_per_ip,
            login_max_per_email: raw.login_rate_limit_per_email,
            ws_ticket_max_per_user: raw.ws_ticket_rate_limit_per_user,
            max_ws_tickets_per_user: defaults.max_ws_tickets_per_user,
            trust_proxy: raw.trust_proxy,
        };
        let http_security = HttpSecurityConfig {
            cors_allowed_origins,
            request_timeout: Duration::from_secs(raw.http_request_timeout_seconds),
        };
        let webhook_dispatcher = WebhookDispatcherConfig {
            max_attempts: raw.webhook_max_attempts,
            max_concurrency: raw.webhook_max_concurrency,
        };

        Ok(Self {
            database_url: raw.database_url,
            db_max_connections,
            listen_addr,
            jwt_secret: raw.jwt_secret,
            credential_key,
            credential_legacy_keys,
            http_security,
            discovery_networks,
            max_probe_concurrency: raw.max_probe_concurrency,
            discovery_max_concurrency,
            webhook_dispatcher,
            data_retention,
            auth_security,
            bootstrap_admin_email: raw.bootstrap_admin_email,
            bootstrap_admin_password: raw.bootstrap_admin_password,
        })
    }
}

pub fn resolve_db_max_connections(
    configured: Option<u32>,
    max_probe_concurrency: usize,
) -> anyhow::Result<u32> {
    match configured {
        Some(value) => {
            if !(1..=512).contains(&value) {
                anyhow::bail!("NMS_DB_MAX_CONNECTIONS must be between 1 and 512");
            }
            Ok(value)
        }
        None => Ok((max_probe_concurrency as u32)
            .saturating_add(8)
            .clamp(20, 100)),
    }
}

pub fn resolve_discovery_max_concurrency(
    configured: Option<usize>,
    max_probe_concurrency: usize,
) -> anyhow::Result<usize> {
    match configured {
        Some(value) => {
            if !(1..=64).contains(&value) {
                anyhow::bail!("NMS_DISCOVERY_MAX_CONCURRENCY must be between 1 and 64");
            }
            Ok(value)
        }
        None => Ok((max_probe_concurrency / 2).clamp(1, 16)),
    }
}

fn decode_hex_key(raw: &str, name: &str) -> anyhow::Result<[u8; 32]> {
    let mut key_bytes = hex::decode(raw.trim())
        .map_err(|_| anyhow::anyhow!("{name} must contain valid hexadecimal bytes"))?;
    let key = <[u8; 32]>::try_from(key_bytes.as_slice())
        .map_err(|_| anyhow::anyhow!("{name} must encode exactly 32 bytes"));
    zeroize::Zeroize::zeroize(&mut key_bytes);
    key
}

fn parse_legacy_credential_keys(value: &str) -> anyhow::Result<Vec<[u8; 32]>> {
    if value.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut keys = Vec::new();
    for entry in value.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            anyhow::bail!("NMS_CREDENTIAL_LEGACY_KEYS_HEX must not contain empty entries");
        }
        if keys.len() >= 16 {
            anyhow::bail!("NMS_CREDENTIAL_LEGACY_KEYS_HEX supports at most 16 legacy keys");
        }
        let key = decode_hex_key(entry, "NMS_CREDENTIAL_LEGACY_KEYS_HEX")?;
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    Ok(keys)
}

pub fn parse_cors_allowed_origins(value: &str) -> anyhow::Result<Vec<String>> {
    if value.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut origins = Vec::new();
    for entry in value.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            anyhow::bail!("NMS_CORS_ALLOWED_ORIGINS must not contain empty entries");
        }
        if entry == "*" {
            anyhow::bail!("NMS_CORS_ALLOWED_ORIGINS must not contain wildcard '*'");
        }
        let parsed = reqwest::Url::parse(entry).map_err(|_| {
            anyhow::anyhow!("NMS_CORS_ALLOWED_ORIGINS contains invalid origin: {entry}")
        })?;
        if !matches!(parsed.scheme(), "http" | "https")
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || (parsed.path() != "/" && !parsed.path().is_empty())
            || parsed.host_str().is_none()
        {
            anyhow::bail!(
                "NMS_CORS_ALLOWED_ORIGINS entries must be bare http(s) origins without paths or credentials: {entry}"
            );
        }
        let canonical = parsed.origin().ascii_serialization();
        if canonical == "null" {
            anyhow::bail!("NMS_CORS_ALLOWED_ORIGINS contains invalid origin: {entry}");
        }
        if !origins.contains(&canonical) {
            origins.push(canonical);
        }
    }
    Ok(origins)
}

fn parse_discovery_networks(value: &str) -> anyhow::Result<Vec<IpNet>> {
    if value.trim().is_empty() {
        return Ok(Vec::new());
    }

    let mut networks = Vec::new();
    for entry in value.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            anyhow::bail!("NMS_DISCOVERY_CIDRS must not contain empty entries");
        }
        let network = entry.parse::<IpNet>().map_err(|_| {
            anyhow::anyhow!("NMS_DISCOVERY_CIDRS contains an invalid CIDR entry: {entry}")
        })?;
        if !networks.contains(&network) {
            networks.push(network);
        }
    }
    Ok(networks)
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use ipnet::IpNet;

    use super::{
        DataRetentionConfig, parse_cors_allowed_origins, parse_discovery_networks,
        parse_legacy_credential_keys, resolve_db_max_connections,
        resolve_discovery_max_concurrency,
    };

    #[test]
    fn parses_and_validates_cors_allowed_origins() -> Result<(), Box<dyn Error>> {
        assert!(parse_cors_allowed_origins("")?.is_empty());
        assert_eq!(
            parse_cors_allowed_origins(
                "https://nms.example.com, http://localhost:5173/, https://nms.example.com"
            )?,
            vec!["https://nms.example.com", "http://localhost:5173"]
        );
        assert!(parse_cors_allowed_origins("*").is_err());
        assert!(parse_cors_allowed_origins("https://nms.example.com/app").is_err());
        assert!(parse_cors_allowed_origins("https://user:pass@nms.example.com").is_err());
        assert!(parse_cors_allowed_origins("ftp://nms.example.com").is_err());
        assert!(parse_cors_allowed_origins("https://nms.example.com,").is_err());
        Ok(())
    }

    #[test]
    fn parses_legacy_credential_keys_for_rotation() -> Result<(), Box<dyn Error>> {
        assert!(parse_legacy_credential_keys("")?.is_empty());
        let k1 = "11".repeat(32);
        let k2 = "22".repeat(32);
        let parsed = parse_legacy_credential_keys(&format!("{k1}, {k2}, {k1}"))?;
        assert_eq!(parsed, vec![[0x11_u8; 32], [0x22_u8; 32]]);
        assert!(parse_legacy_credential_keys("deadbeef").is_err());
        assert!(parse_legacy_credential_keys(&format!("{k1},")).is_err());
        Ok(())
    }

    #[test]
    fn empty_discovery_allowlist_disables_discovery() -> Result<(), Box<dyn Error>> {
        assert!(parse_discovery_networks("")?.is_empty());
        Ok(())
    }

    #[test]
    fn parses_and_deduplicates_ipv4_and_ipv6_networks() -> Result<(), Box<dyn Error>> {
        let networks = parse_discovery_networks("192.168.1.0/24, fd00::/64, 192.168.1.0/24")?;
        let expected: Vec<IpNet> = vec!["192.168.1.0/24".parse()?, "fd00::/64".parse()?];
        assert_eq!(networks, expected);
        Ok(())
    }

    #[test]
    fn rejects_invalid_or_empty_cidr_entries() {
        assert!(parse_discovery_networks("192.168.1.0/24,not-a-cidr").is_err());
        assert!(parse_discovery_networks("192.168.1.0/24,").is_err());
    }

    #[test]
    fn aligns_default_db_pool_and_validates_explicit_override() {
        assert_eq!(resolve_db_max_connections(None, 4).unwrap(), 20);
        assert_eq!(resolve_db_max_connections(None, 32).unwrap(), 40);
        assert_eq!(resolve_db_max_connections(None, 256).unwrap(), 100);
        assert_eq!(resolve_db_max_connections(Some(64), 32).unwrap(), 64);
        assert!(resolve_db_max_connections(Some(0), 32).is_err());
        assert!(resolve_db_max_connections(Some(513), 32).is_err());
    }

    #[test]
    fn isolates_discovery_concurrency_and_validates_bounds() {
        assert_eq!(resolve_discovery_max_concurrency(None, 1).unwrap(), 1);
        assert_eq!(resolve_discovery_max_concurrency(None, 32).unwrap(), 16);
        assert_eq!(resolve_discovery_max_concurrency(None, 128).unwrap(), 16);
        assert_eq!(resolve_discovery_max_concurrency(Some(8), 32).unwrap(), 8);
        assert!(resolve_discovery_max_concurrency(Some(0), 32).is_err());
        assert!(resolve_discovery_max_concurrency(Some(65), 32).is_err());
    }

    #[test]
    fn validates_opt_in_data_retention_config() {
        assert!(DataRetentionConfig::default().validate().is_ok());
        assert!(
            DataRetentionConfig {
                metrics_compress_after_days: Some(7),
                metrics_retention_days: Some(90),
                outbox_retention_days: Some(30),
                alert_events_retention_days: Some(180),
            }
            .validate()
            .is_ok()
        );
        assert!(
            DataRetentionConfig {
                metrics_compress_after_days: Some(0),
                metrics_retention_days: Some(0),
                outbox_retention_days: Some(0),
                alert_events_retention_days: Some(0),
            }
            .validate()
            .is_ok()
        );
        assert!(
            DataRetentionConfig {
                metrics_compress_after_days: Some(30),
                metrics_retention_days: Some(30),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            DataRetentionConfig {
                metrics_retention_days: Some(3_651),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
    }
}
