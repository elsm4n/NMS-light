use std::{
    collections::{HashMap, VecDeque},
    hash::Hash,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::Serialize;
use serde_json::Value as JsonValue;
use sqlx::PgPool;
use thiserror::Error;
use tokio::sync::{Mutex, Semaphore, broadcast};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{
    auth::{AuthUser, UserRole},
    crypto::SecretCipher,
};

const WS_TICKET_TTL: Duration = Duration::from_secs(30);
const MAX_WS_TICKETS: usize = 4096;
const DEFAULT_MAX_WS_TICKETS_PER_USER: usize = 16;
const MAX_RATE_LIMIT_KEYS: usize = 16_384;
const MAX_DISCOVERY_JOBS: usize = 128;
const MAX_CONCURRENT_DISCOVERY_SCANS: usize = 4;

#[derive(Clone, Debug)]
pub struct AuthSecurityConfig {
    pub rate_limit_window: Duration,
    pub login_max_per_ip: usize,
    pub login_max_per_email: usize,
    pub ws_ticket_max_per_user: usize,
    pub max_ws_tickets_per_user: usize,
    pub trust_proxy: bool,
}

impl Default for AuthSecurityConfig {
    fn default() -> Self {
        Self {
            rate_limit_window: Duration::from_secs(60),
            login_max_per_ip: 20,
            login_max_per_email: 10,
            ws_ticket_max_per_user: 30,
            max_ws_tickets_per_user: DEFAULT_MAX_WS_TICKETS_PER_USER,
            trust_proxy: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpSecurityConfig {
    pub cors_allowed_origins: Vec<String>,
    pub request_timeout: Duration,
}

impl Default for HttpSecurityConfig {
    fn default() -> Self {
        Self {
            cors_allowed_origins: Vec::new(),
            request_timeout: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WsTicketError {
    #[error("secure random generation failed")]
    Random,
    #[error("websocket ticket store is at capacity")]
    CapacityExceeded,
}

struct WsTicketEntry {
    user_id: Uuid,
    role: UserRole,
    expires_at: Instant,
}

struct SlidingWindowLimiter<K> {
    window: Duration,
    max_requests: usize,
    max_keys: usize,
    buckets: Mutex<HashMap<K, VecDeque<Instant>>>,
}

impl<K: Eq + Hash + Clone> SlidingWindowLimiter<K> {
    fn new(window: Duration, max_requests: usize) -> Self {
        Self::with_capacity(window, max_requests, MAX_RATE_LIMIT_KEYS)
    }

    fn with_capacity(window: Duration, max_requests: usize, max_keys: usize) -> Self {
        Self {
            window: window.max(Duration::from_secs(1)),
            max_requests: max_requests.max(1),
            max_keys: max_keys.max(1),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    async fn check_at(&self, key: K, now: Instant) -> Result<(), u64> {
        let mut buckets = self.buckets.lock().await;
        if let Some(entries) = buckets.get_mut(&key) {
            prune_expired(entries, self.window, now);
            if entries.len() >= self.max_requests {
                return Err(retry_after_seconds(
                    entries.front().copied(),
                    self.window,
                    now,
                ));
            }
            entries.push_back(now);
            return Ok(());
        }

        if buckets.len() >= self.max_keys {
            buckets.retain(|_, entries| {
                prune_expired(entries, self.window, now);
                !entries.is_empty()
            });
            if buckets.len() >= self.max_keys
                && let Some(oldest_key) = buckets
                    .iter()
                    .min_by_key(|(_, entries)| entries.back().copied())
                    .map(|(existing_key, _)| existing_key.clone())
            {
                buckets.remove(&oldest_key);
            }
        }

        let mut entries = VecDeque::with_capacity(self.max_requests.min(16));
        entries.push_back(now);
        buckets.insert(key, entries);
        Ok(())
    }
}

fn prune_expired(entries: &mut VecDeque<Instant>, window: Duration, now: Instant) {
    while let Some(&oldest) = entries.front() {
        if now.saturating_duration_since(oldest) >= window {
            entries.pop_front();
        } else {
            break;
        }
    }
}

fn retry_after_seconds(oldest: Option<Instant>, window: Duration, now: Instant) -> u64 {
    let remaining = oldest
        .map(|ts| window.saturating_sub(now.saturating_duration_since(ts)))
        .unwrap_or(window);
    let secs = remaining.as_secs();
    if remaining.subsec_nanos() > 0 {
        secs.saturating_add(1).max(1)
    } else {
        secs.max(1)
    }
}

struct AuthLimiters {
    login_ip: SlidingWindowLimiter<IpAddr>,
    login_email: SlidingWindowLimiter<String>,
    ws_ticket_user: SlidingWindowLimiter<Uuid>,
}

impl AuthLimiters {
    fn new(config: &AuthSecurityConfig) -> Self {
        Self {
            login_ip: SlidingWindowLimiter::new(config.rate_limit_window, config.login_max_per_ip),
            login_email: SlidingWindowLimiter::new(
                config.rate_limit_window,
                config.login_max_per_email,
            ),
            ws_ticket_user: SlidingWindowLimiter::new(
                config.rate_limit_window,
                config.ws_ticket_max_per_user,
            ),
        }
    }
}

#[derive(Default)]
pub struct IcmpClients {
    v4: Mutex<Option<Arc<surge_ping::Client>>>,
    v6: Mutex<Option<Arc<surge_ping::Client>>>,
}

impl IcmpClients {
    pub async fn get_or_init(
        &self,
        address: IpAddr,
    ) -> Result<Arc<surge_ping::Client>, std::io::Error> {
        let (slot, kind) = match address {
            IpAddr::V4(_) => (&self.v4, surge_ping::ICMP::V4),
            IpAddr::V6(_) => (&self.v6, surge_ping::ICMP::V6),
        };
        let mut guard = slot.lock().await;
        if let Some(client) = guard.as_ref() {
            return Ok(Arc::clone(client));
        }
        let config = surge_ping::Config::builder().kind(kind).build();
        let client = Arc::new(surge_ping::Client::new(&config)?);
        *guard = Some(Arc::clone(&client));
        Ok(client)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct WebhookDispatcherConfig {
    pub max_attempts: i32,
    pub max_concurrency: usize,
}

impl Default for WebhookDispatcherConfig {
    fn default() -> Self {
        Self {
            max_attempts: 10,
            max_concurrency: 8,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryScanStatus {
    Running,
    Completed,
    Cancelled,
    Failed,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct DiscoveredHost {
    pub ip_address: String,
    pub added: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct DiscoveryJob {
    pub id: Uuid,
    pub cidr: String,
    pub status: DiscoveryScanStatus,
    pub scanned: usize,
    pub reachable: usize,
    pub added: usize,
    pub hosts: Vec<DiscoveredHost>,
    pub created_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub error: Option<String>,
}

#[derive(Default)]
pub struct DiscoveryJobStore {
    jobs: Mutex<HashMap<Uuid, DiscoveryJob>>,
}

impl DiscoveryJobStore {
    pub async fn start_job(&self, cidr: String, scanned: usize) -> Option<DiscoveryJob> {
        let mut jobs = self.jobs.lock().await;
        let active_count = jobs
            .values()
            .filter(|job| job.status == DiscoveryScanStatus::Running)
            .count();
        if active_count >= MAX_CONCURRENT_DISCOVERY_SCANS {
            return None;
        }
        if jobs.len() >= MAX_DISCOVERY_JOBS
            && let Some(oldest_finished) = jobs
                .iter()
                .filter(|(_, job)| job.status != DiscoveryScanStatus::Running)
                .min_by_key(|(_, job)| job.created_at)
                .map(|(id, _)| *id)
        {
            jobs.remove(&oldest_finished);
        }
        let job = DiscoveryJob {
            id: Uuid::new_v4(),
            cidr,
            status: DiscoveryScanStatus::Running,
            scanned,
            reachable: 0,
            added: 0,
            hosts: Vec::new(),
            created_at: Utc::now(),
            finished_at: None,
            error: None,
        };
        jobs.insert(job.id, job.clone());
        Some(job)
    }

    pub async fn get(&self, id: Uuid) -> Option<DiscoveryJob> {
        self.jobs.lock().await.get(&id).cloned()
    }

    pub async fn complete(
        &self,
        id: Uuid,
        reachable: usize,
        added: usize,
        hosts: Vec<DiscoveredHost>,
    ) {
        if let Some(job) = self.jobs.lock().await.get_mut(&id) {
            job.status = DiscoveryScanStatus::Completed;
            job.reachable = reachable;
            job.added = added;
            job.hosts = hosts;
            job.finished_at = Some(Utc::now());
            job.error = None;
        }
    }

    pub async fn finish_with_status(
        &self,
        id: Uuid,
        status: DiscoveryScanStatus,
        error: Option<String>,
    ) {
        if let Some(job) = self.jobs.lock().await.get_mut(&id) {
            job.status = status;
            job.finished_at = Some(Utc::now());
            job.error = error;
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub jwt_secret: Arc<[u8]>,
    pub credential_cipher: SecretCipher,
    pub discovery_networks: Arc<[IpNet]>,
    pub max_probe_concurrency: usize,
    pub probe_semaphore: Arc<Semaphore>,
    pub discovery_max_concurrency: usize,
    pub discovery_semaphore: Arc<Semaphore>,
    pub discovery_jobs: Arc<DiscoveryJobStore>,
    pub icmp_clients: Arc<IcmpClients>,
    pub events: broadcast::Sender<JsonValue>,
    pub shutdown: CancellationToken,
    auth_security: AuthSecurityConfig,
    auth_limiters: Arc<AuthLimiters>,
    http_security: HttpSecurityConfig,
    webhook_dispatcher: WebhookDispatcherConfig,
    ws_tickets: Arc<Mutex<HashMap<String, WsTicketEntry>>>,
}

impl AppState {
    pub fn new(
        db: PgPool,
        jwt_secret: Vec<u8>,
        credential_cipher: SecretCipher,
        discovery_networks: Vec<IpNet>,
        max_probe_concurrency: usize,
        shutdown: CancellationToken,
    ) -> Self {
        let max_probe_concurrency = max_probe_concurrency.max(1);
        let discovery_max_concurrency = (max_probe_concurrency / 2).clamp(1, 16);
        let (events, _) = broadcast::channel(1024);
        let auth_security = AuthSecurityConfig::default();
        let auth_limiters = Arc::new(AuthLimiters::new(&auth_security));
        Self {
            db,
            jwt_secret: Arc::from(jwt_secret),
            credential_cipher,
            discovery_networks: Arc::from(discovery_networks),
            max_probe_concurrency,
            probe_semaphore: Arc::new(Semaphore::new(max_probe_concurrency)),
            discovery_max_concurrency,
            discovery_semaphore: Arc::new(Semaphore::new(discovery_max_concurrency)),
            discovery_jobs: Arc::new(DiscoveryJobStore::default()),
            icmp_clients: Arc::new(IcmpClients::default()),
            events,
            shutdown,
            auth_security,
            auth_limiters,
            http_security: HttpSecurityConfig::default(),
            webhook_dispatcher: WebhookDispatcherConfig::default(),
            ws_tickets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_auth_security(mut self, config: AuthSecurityConfig) -> Self {
        self.auth_limiters = Arc::new(AuthLimiters::new(&config));
        self.auth_security = config;
        self
    }

    pub fn with_http_security(mut self, config: HttpSecurityConfig) -> Self {
        self.http_security = HttpSecurityConfig {
            cors_allowed_origins: config.cors_allowed_origins,
            request_timeout: config.request_timeout.max(Duration::from_secs(1)),
        };
        self
    }

    pub fn http_security(&self) -> &HttpSecurityConfig {
        &self.http_security
    }

    pub fn with_webhook_dispatcher(mut self, config: WebhookDispatcherConfig) -> Self {
        self.webhook_dispatcher = WebhookDispatcherConfig {
            max_attempts: config.max_attempts.max(1),
            max_concurrency: config.max_concurrency.max(1),
        };
        self
    }

    pub fn with_discovery_concurrency(mut self, max_concurrency: usize) -> Self {
        let max_concurrency = max_concurrency.max(1);
        self.discovery_max_concurrency = max_concurrency;
        self.discovery_semaphore = Arc::new(Semaphore::new(max_concurrency));
        self
    }

    pub fn webhook_max_attempts(&self) -> i32 {
        self.webhook_dispatcher.max_attempts
    }

    pub fn webhook_max_concurrency(&self) -> usize {
        self.webhook_dispatcher.max_concurrency
    }

    pub fn trust_proxy(&self) -> bool {
        self.auth_security.trust_proxy
    }

    pub async fn check_login_ip_rate_limit(&self, ip: IpAddr) -> Result<(), u64> {
        self.auth_limiters
            .login_ip
            .check_at(ip, Instant::now())
            .await
    }

    pub async fn check_login_email_rate_limit(&self, email: &str) -> Result<(), u64> {
        self.auth_limiters
            .login_email
            .check_at(email.to_owned(), Instant::now())
            .await
    }

    pub async fn check_ws_ticket_rate_limit(&self, user_id: Uuid) -> Result<(), u64> {
        self.auth_limiters
            .ws_ticket_user
            .check_at(user_id, Instant::now())
            .await
    }

    pub async fn issue_ws_ticket(
        &self,
        user_id: Uuid,
        role: UserRole,
    ) -> Result<String, WsTicketError> {
        self.issue_ws_ticket_with_cap(
            user_id,
            role,
            self.auth_security.max_ws_tickets_per_user.max(1),
            MAX_WS_TICKETS,
        )
        .await
    }

    async fn issue_ws_ticket_with_cap(
        &self,
        user_id: Uuid,
        role: UserRole,
        max_per_user: usize,
        max_global: usize,
    ) -> Result<String, WsTicketError> {
        let mut bytes = [0_u8; 32];
        getrandom::fill(&mut bytes).map_err(|_| WsTicketError::Random)?;
        let ticket = hex::encode(bytes);
        let now = Instant::now();
        let mut tickets = self.ws_tickets.lock().await;
        tickets.retain(|_, entry| entry.expires_at > now);

        let user_ticket_count = tickets
            .values()
            .filter(|entry| entry.user_id == user_id)
            .count();
        if user_ticket_count >= max_per_user
            && let Some(oldest_for_user) = tickets
                .iter()
                .filter(|(_, entry)| entry.user_id == user_id)
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(existing_ticket, _)| existing_ticket.clone())
        {
            tickets.remove(&oldest_for_user);
        }

        if tickets.len() >= max_global {
            return Err(WsTicketError::CapacityExceeded);
        }

        tickets.insert(
            ticket.clone(),
            WsTicketEntry {
                user_id,
                role,
                expires_at: now + WS_TICKET_TTL,
            },
        );
        Ok(ticket)
    }

    pub async fn consume_ws_ticket(&self, ticket: &str) -> Option<AuthUser> {
        let entry = self.ws_tickets.lock().await.remove(ticket)?;
        if entry.expires_at <= Instant::now() {
            return None;
        }
        Some(AuthUser {
            id: entry.user_id,
            role: entry.role,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use sqlx::postgres::PgPoolOptions;
    use tokio_util::sync::CancellationToken;
    use uuid::Uuid;

    use crate::{auth::UserRole, crypto::SecretCipher};

    use super::{AppState, SlidingWindowLimiter, WsTicketError};

    fn test_state() -> AppState {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgresql://postgres:postgres@127.0.0.1:5432/unused")
            .expect("lazy pool URL should parse");
        AppState::new(
            pool,
            vec![1_u8; 32],
            SecretCipher::new([2_u8; 32]),
            Vec::new(),
            4,
            CancellationToken::new(),
        )
    }

    #[tokio::test]
    async fn sliding_window_limiter_blocks_excess_and_recovers_after_window() {
        let limiter = SlidingWindowLimiter::with_capacity(Duration::from_secs(60), 2, 4);
        let t0 = Instant::now();
        assert!(limiter.check_at("alice", t0).await.is_ok());
        assert!(
            limiter
                .check_at("alice", t0 + Duration::from_secs(10))
                .await
                .is_ok()
        );
        let limited = limiter
            .check_at("alice", t0 + Duration::from_secs(20))
            .await;
        assert!(matches!(limited, Err(secs) if (40..=60).contains(&secs)));

        // Different key is unaffected.
        assert!(
            limiter
                .check_at("bob", t0 + Duration::from_secs(20))
                .await
                .is_ok()
        );

        // Window expires for the oldest attempt.
        assert!(
            limiter
                .check_at("alice", t0 + Duration::from_secs(61))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn sliding_window_limiter_bounds_tracked_keys() {
        let limiter = SlidingWindowLimiter::with_capacity(Duration::from_secs(60), 5, 2);
        let t0 = Instant::now();
        assert!(limiter.check_at("k1", t0).await.is_ok());
        assert!(
            limiter
                .check_at("k2", t0 + Duration::from_secs(1))
                .await
                .is_ok()
        );
        assert!(
            limiter
                .check_at("k3", t0 + Duration::from_secs(2))
                .await
                .is_ok()
        );
        assert!(limiter.buckets.lock().await.len() <= 2);
    }

    #[tokio::test]
    async fn per_user_ws_ticket_quota_never_evicts_other_users_tickets() -> anyhow::Result<()> {
        let state = test_state();
        let victim = Uuid::new_v4();
        let flooder = Uuid::new_v4();

        let victim_ticket = state
            .issue_ws_ticket_with_cap(victim, UserRole::Admin, 2, 3)
            .await?;

        // Flooder issues 5 tickets with per-user cap 2: only flooder's oldest tickets are cycled.
        let mut flooder_tickets = Vec::new();
        for _ in 0..5 {
            flooder_tickets.push(
                state
                    .issue_ws_ticket_with_cap(flooder, UserRole::Viewer, 2, 3)
                    .await?,
            );
        }

        // Third user cannot evict victim or flooder when global cap (3) is reached.
        let third_user = Uuid::new_v4();
        assert_eq!(
            state
                .issue_ws_ticket_with_cap(third_user, UserRole::Viewer, 2, 3)
                .await,
            Err(WsTicketError::CapacityExceeded)
        );

        // Victim's ticket must still be intact and consumable.
        let consumed = state.consume_ws_ticket(&victim_ticket).await;
        assert_eq!(consumed.map(|user| user.id), Some(victim));
        // Flooder's earliest tickets were evicted, latest remain valid.
        assert!(state.consume_ws_ticket(&flooder_tickets[0]).await.is_none());
        assert!(state.consume_ws_ticket(&flooder_tickets[4]).await.is_some());
        Ok(())
    }
}
