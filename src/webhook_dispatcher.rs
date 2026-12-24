use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use reqwest::{Client, StatusCode, redirect::Policy};
use serde::Deserialize;
use serde_json::Value as JsonValue;
use sqlx::FromRow;
use tokio::{net::lookup_host, task::JoinSet, time};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{
    state::AppState,
    webhook_providers::{
        GenericWebhookPayload, WebhookConfig, generic_payload, provider_payload, request_url,
        validate_provider_url,
    },
};

const IDLE_POLL_INTERVAL: Duration = Duration::from_secs(1);
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(12);
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PROVIDER_RESPONSE_BYTES: usize = 64 * 1024;
const RETRY_BASE_DELAY_SECONDS: i64 = 10;
const MAX_RETRY_DELAY_SECONDS: i64 = 3_600;
const MAX_RETRY_JITTER_SECONDS: i64 = 60;

#[derive(Debug)]
pub struct ResolvedTarget {
    url: reqwest::Url,
    host: String,
    addresses: Vec<SocketAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeliveryFailure {
    Retryable(&'static str),
    Permanent(&'static str),
}

impl DeliveryFailure {
    fn reason(self) -> &'static str {
        match self {
            Self::Retryable(reason) | Self::Permanent(reason) => reason,
        }
    }

    fn is_permanent(self) -> bool {
        matches!(self, Self::Permanent(_))
    }
}

#[derive(Debug, FromRow)]
struct DeliveryJob {
    outbox_id: Uuid,
    endpoint_id: Uuid,
    attempt_count: i32,
    provider: String,
    config_ciphertext: Vec<u8>,
    alert_event_id: Uuid,
    alert_id: Uuid,
    rule_id: Uuid,
    device_id: Uuid,
    rule_name: String,
    from_state: String,
    to_state: String,
    metric_value: Option<f64>,
    details: JsonValue,
    occurred_at: DateTime<Utc>,
}

pub async fn run(state: AppState, shutdown: CancellationToken) {
    run_with_deliverer(
        state,
        shutdown,
        DELIVERY_TIMEOUT,
        Arc::new(|state, job| Box::pin(async move { deliver(&state, &job).await })),
    )
    .await;
}

type BoxedDeliverFuture =
    std::pin::Pin<Box<dyn Future<Output = Result<(), DeliveryFailure>> + Send + 'static>>;
type DeliverFn = Arc<dyn Fn(AppState, DeliveryJob) -> BoxedDeliverFuture + Send + Sync>;

async fn run_with_deliverer(
    state: AppState,
    shutdown: CancellationToken,
    delivery_timeout: Duration,
    deliver_fn: DeliverFn,
) {
    let max_concurrency = state.webhook_max_concurrency().max(1);
    let mut tasks = JoinSet::new();

    loop {
        if shutdown.is_cancelled() {
            break;
        }

        let available = max_concurrency.saturating_sub(tasks.len());
        let mut claimed_any = false;
        if available > 0 {
            match claim_batch(&state, available as i64).await {
                Ok(jobs) if !jobs.is_empty() => {
                    claimed_any = true;
                    for job in jobs {
                        let task_state = state.clone();
                        let deliver_fn = Arc::clone(&deliver_fn);
                        tasks.spawn(async move {
                            process_claimed_job(task_state, job, delivery_timeout, deliver_fn)
                                .await;
                        });
                    }
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::error!(error = %error, "webhook outbox claim failed");
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        _ = time::sleep(IDLE_POLL_INTERVAL) => {}
                    }
                    continue;
                }
            }
        }

        if tasks.len() >= max_concurrency {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = tasks.join_next() => {}
            }
        } else if !claimed_any {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = tasks.join_next(), if !tasks.is_empty() => {}
                _ = time::sleep(IDLE_POLL_INTERVAL) => {}
            }
        }
    }

    while tasks.join_next().await.is_some() {}
    tracing::info!("webhook dispatcher stopped");
}

async fn process_claimed_job(
    state: AppState,
    job: DeliveryJob,
    delivery_timeout: Duration,
    deliver_fn: DeliverFn,
) {
    let outbox_id = job.outbox_id;
    let endpoint_id = job.endpoint_id;
    let attempt_count = job.attempt_count;
    let outcome = time::timeout(delivery_timeout, deliver_fn(state.clone(), job)).await;
    match outcome {
        Ok(Ok(())) => {
            if let Err(error) = mark_delivered(&state, outbox_id).await {
                tracing::error!(
                    outbox_id = %outbox_id,
                    error = %error,
                    "failed to mark webhook delivery complete"
                );
            }
        }
        Ok(Err(failure)) => {
            record_failure(&state, outbox_id, endpoint_id, attempt_count, failure).await;
        }
        Err(_) => {
            record_failure(
                &state,
                outbox_id,
                endpoint_id,
                attempt_count,
                DeliveryFailure::Retryable("delivery timed out"),
            )
            .await;
        }
    }
}

async fn claim_batch(state: &AppState, limit: i64) -> Result<Vec<DeliveryJob>, sqlx::Error> {
    sqlx::query_as!(
        DeliveryJob,
        r#"WITH candidate AS (
               SELECT outbox.id
               FROM notification_outbox AS outbox
               JOIN webhook_endpoints AS endpoint ON endpoint.id = outbox.endpoint_id
               WHERE endpoint.is_enabled
                 AND endpoint.deleted_at IS NULL
                 AND ((outbox.status IN ('pending', 'failed') AND outbox.next_attempt_at <= now())
                      OR (outbox.status = 'delivering' AND outbox.updated_at < now() - interval '5 minutes'))
               ORDER BY outbox.next_attempt_at, outbox.created_at
               FOR UPDATE SKIP LOCKED
               LIMIT $1
           ), claimed AS (
               UPDATE notification_outbox AS outbox
               SET status = 'delivering', attempt_count = outbox.attempt_count + 1,
                   last_error = NULL, updated_at = now()
               FROM candidate
               WHERE outbox.id = candidate.id
               RETURNING outbox.id, outbox.alert_event_id, outbox.endpoint_id, outbox.attempt_count
           )
           SELECT claimed.id AS outbox_id, claimed.endpoint_id, claimed.attempt_count,
                  endpoint.provider, endpoint.config_ciphertext,
                  event.id AS alert_event_id, event.alert_id, alert.rule_id, alert.device_id,
                  rule.name AS rule_name, event.from_state, event.to_state, event.metric_value,
                  event.details AS "details: JsonValue", event.occurred_at
           FROM claimed
           JOIN webhook_endpoints AS endpoint ON endpoint.id = claimed.endpoint_id
           JOIN alert_events AS event ON event.id = claimed.alert_event_id
           JOIN alerts AS alert ON alert.id = event.alert_id
           JOIN alert_rules AS rule ON rule.id = alert.rule_id"#,
        limit.max(1)
    )
    .fetch_all(&state.db)
    .await
}

async fn deliver(state: &AppState, job: &DeliveryJob) -> Result<(), DeliveryFailure> {
    let associated_data = format!("webhook:{}:config", job.endpoint_id);
    let plaintext = state
        .credential_cipher
        .decrypt(associated_data.as_bytes(), &job.config_ciphertext)
        .map_err(|_| DeliveryFailure::Permanent("webhook config decryption failed"))?;
    let credentials: WebhookConfig = serde_json::from_slice(&plaintext)
        .map_err(|_| DeliveryFailure::Permanent("webhook config is invalid"))?;
    let request_url = request_url(&job.provider, &credentials)
        .map_err(|_| DeliveryFailure::Permanent("webhook config is invalid"))?;
    validate_provider_url(&job.provider, &request_url)
        .map_err(|_| DeliveryFailure::Permanent("webhook target is not permitted"))?;
    let target = time::timeout(DNS_LOOKUP_TIMEOUT, resolve_public_target(&request_url))
        .await
        .map_err(|_| DeliveryFailure::Retryable("webhook hostname resolution timed out"))?
        .map_err(|_| DeliveryFailure::Retryable("webhook target could not be resolved safely"))?;

    let client = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(10))
        .resolve_to_addrs(&target.host, &target.addresses)
        .build()
        .map_err(|_| DeliveryFailure::Retryable("HTTP client initialization failed"))?;
    let payload = if job.provider == "generic" {
        generic_payload(GenericWebhookPayload {
            event_id: job.alert_event_id,
            alert_id: job.alert_id,
            rule_id: job.rule_id,
            device_id: job.device_id,
            rule_name: &job.rule_name,
            from_state: &job.from_state,
            to_state: &job.to_state,
            metric_value: job.metric_value,
            details: job.details.clone(),
            occurred_at: job.occurred_at,
        })
    } else {
        provider_payload(
            &job.provider,
            credentials.chat_id.as_deref(),
            job.alert_event_id,
            job.device_id,
            &job.rule_name,
            job.details.get("metric_name").and_then(JsonValue::as_str),
            job.details.get("series_key").and_then(JsonValue::as_str),
            &job.from_state,
            &job.to_state,
            job.metric_value,
        )
        .map_err(DeliveryFailure::Permanent)?
    };
    let mut request = client.post(target.url).json(&payload);
    if job.provider == "generic"
        && let Some(token) = credentials.bearer_token
    {
        let value = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| DeliveryFailure::Permanent("webhook bearer token is invalid"))?;
        request = request.header(reqwest::header::AUTHORIZATION, value);
    }
    let response = request
        .send()
        .await
        .map_err(|_| DeliveryFailure::Retryable("webhook request failed"))?;
    let status = response.status();
    let body = if status.is_success() && matches!(job.provider.as_str(), "telegram" | "slack") {
        Some(
            read_limited_body(response)
                .await
                .map_err(DeliveryFailure::Retryable)?,
        )
    } else {
        None
    };
    validate_provider_response(&job.provider, status, body.as_deref())
}

fn classify_http_status(status: StatusCode) -> Option<DeliveryFailure> {
    if status.is_success() {
        return None;
    }
    if status == StatusCode::REQUEST_TIMEOUT
        || status == StatusCode::TOO_MANY_REQUESTS
        || status.is_server_error()
    {
        return Some(DeliveryFailure::Retryable(
            "webhook returned a retryable non-success status",
        ));
    }
    if status.is_client_error() {
        return Some(DeliveryFailure::Permanent(
            "webhook rejected the request with a permanent client error",
        ));
    }
    Some(DeliveryFailure::Permanent(
        "webhook returned an unexpected redirect or status",
    ))
}

fn validate_provider_response(
    provider: &str,
    status: StatusCode,
    body: Option<&[u8]>,
) -> Result<(), DeliveryFailure> {
    if let Some(failure) = classify_http_status(status) {
        return Err(failure);
    }
    match provider {
        "telegram" => {
            let body = body.ok_or(DeliveryFailure::Retryable(
                "Telegram API response was missing",
            ))?;
            let result: TelegramResponse = serde_json::from_slice(body)
                .map_err(|_| DeliveryFailure::Retryable("Telegram API response was invalid"))?;
            if !result.ok {
                return Err(DeliveryFailure::Permanent(
                    "Telegram API rejected the notification",
                ));
            }
        }
        "slack" => {
            let body = body.ok_or(DeliveryFailure::Retryable(
                "Slack incoming webhook response was missing",
            ))?;
            if std::str::from_utf8(body).map(str::trim).ok() != Some("ok") {
                return Err(DeliveryFailure::Permanent(
                    "Slack incoming webhook rejected the notification",
                ));
            }
        }
        "generic" | "discord" => {}
        _ => return Err(DeliveryFailure::Permanent("unsupported webhook provider")),
    }
    Ok(())
}

#[derive(Deserialize)]
struct TelegramResponse {
    ok: bool,
}

async fn read_limited_body(response: reqwest::Response) -> Result<Vec<u8>, &'static str> {
    let mut stream = response.bytes_stream();
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| "webhook response body could not be read")?;
        if body.len().saturating_add(chunk.len()) > MAX_PROVIDER_RESPONSE_BYTES {
            return Err("webhook response body exceeded the size limit");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

pub async fn resolve_public_target(value: &str) -> anyhow::Result<ResolvedTarget> {
    let url = reqwest::Url::parse(value)?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port_or_known_default() != Some(443)
    {
        anyhow::bail!(
            "webhook URL must be HTTPS on port 443 without user information or a fragment"
        );
    }
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("webhook URL has no host"))?
        .to_ascii_lowercase();
    if crate::webhook_providers::is_forbidden_webhook_host(&host) {
        anyhow::bail!("webhook hostname is not permitted");
    }

    let mut addresses = lookup_host((host.as_str(), 443)).await?.collect::<Vec<_>>();
    addresses.sort_unstable();
    addresses.dedup();
    if addresses.is_empty()
        || addresses.len() > 32
        || addresses.iter().any(|address| !is_public_ip(address.ip()))
    {
        anyhow::bail!("webhook hostname did not resolve exclusively to public addresses");
    }
    Ok(ResolvedTarget {
        url,
        host,
        addresses,
    })
}

fn is_public_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => is_public_ipv4(ip),
        IpAddr::V6(ip) => {
            if ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
            {
                return false;
            }
            let octets = ip.octets();
            if octets[..10] == [0; 10] && octets[10..12] == [0xff, 0xff] {
                let mapped =
                    std::net::Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]);
                return is_public_ipv4(mapped);
            }
            let segments = ip.segments();
            (segments[0] & 0xe000) == 0x2000
                && segments[0] != 0x2002
                && !(segments[0] == 0x2001
                    && (segments[1] == 0x0db8
                        || segments[1] == 0x0000
                        || (segments[1] & 0xfff0) == 0x0020))
        }
    }
}

fn is_public_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let octets = ip.octets();
    let [first, second, third, _] = octets;
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_multicast()
        || first == 0
        || first >= 224
        || (first == 100 && (64..=127).contains(&second))
        || (first == 192 && second == 0 && third == 0)
        || (first == 192 && second == 0 && third == 2)
        || (first == 192 && second == 88 && third == 99)
        || (first == 198 && (second == 18 || second == 19))
        || (first == 198 && second == 51 && third == 100)
        || (first == 203 && second == 0 && third == 113))
}

fn compute_retry_delay_seconds(attempt_count: i32, outbox_id: Uuid) -> i32 {
    let shift = attempt_count.saturating_sub(1).clamp(0, 12) as u32;
    let base_delay = RETRY_BASE_DELAY_SECONDS
        .saturating_mul(1_i64 << shift)
        .min(MAX_RETRY_DELAY_SECONDS);
    let max_jitter = (base_delay / 5).min(MAX_RETRY_JITTER_SECONDS);
    let jitter = if max_jitter > 0 {
        let raw = outbox_id.as_u128();
        let mixed = ((raw as u64) ^ ((raw >> 64) as u64))
            .wrapping_add(u64::try_from(attempt_count.max(0)).unwrap_or(0))
            .wrapping_mul(0x9E37_79B9_7F4A_7C15);
        (mixed % (max_jitter as u64 + 1)) as i64
    } else {
        0
    };
    base_delay
        .saturating_add(jitter)
        .min(MAX_RETRY_DELAY_SECONDS) as i32
}

async fn mark_delivered(state: &AppState, outbox_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query!(
        r#"UPDATE notification_outbox
           SET status = 'delivered', delivered_at = now(), last_error = NULL, updated_at = now()
           WHERE id = $1 AND status = 'delivering'"#,
        outbox_id
    )
    .execute(&state.db)
    .await?;
    Ok(())
}

async fn record_failure(
    state: &AppState,
    outbox_id: Uuid,
    endpoint_id: Uuid,
    attempt_count: i32,
    failure: DeliveryFailure,
) {
    let reason = failure.reason();
    let max_attempts = state.webhook_max_attempts();
    if failure.is_permanent() || attempt_count >= max_attempts {
        if let Err(error) = sqlx::query!(
            r#"UPDATE notification_outbox
               SET status = 'dead_letter', last_error = $2, updated_at = now()
               WHERE id = $1 AND status = 'delivering'"#,
            outbox_id,
            reason
        )
        .execute(&state.db)
        .await
        {
            tracing::error!(
                outbox_id = %outbox_id,
                endpoint_id = %endpoint_id,
                error = %error,
                "failed to move webhook delivery to dead_letter"
            );
        } else {
            tracing::error!(
                outbox_id = %outbox_id,
                endpoint_id = %endpoint_id,
                attempt = attempt_count,
                max_attempts,
                permanent = failure.is_permanent(),
                reason,
                "webhook delivery moved to dead_letter"
            );
        }
        return;
    }

    let delay_seconds = compute_retry_delay_seconds(attempt_count, outbox_id);
    if let Err(error) = sqlx::query!(
        r#"UPDATE notification_outbox
           SET status = 'failed', next_attempt_at = now() + ($2::int * interval '1 second'),
               last_error = $3, updated_at = now()
           WHERE id = $1 AND status = 'delivering'"#,
        outbox_id,
        delay_seconds,
        reason
    )
    .execute(&state.db)
    .await
    {
        tracing::error!(
            outbox_id = %outbox_id,
            endpoint_id = %endpoint_id,
            error = %error,
            "failed to schedule webhook retry"
        );
    } else {
        tracing::warn!(
            outbox_id = %outbox_id,
            endpoint_id = %endpoint_id,
            attempt = attempt_count,
            delay_seconds,
            reason,
            "webhook delivery failed; retry scheduled"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::{net::IpAddr, sync::Arc, time::Duration};

    use reqwest::StatusCode;
    use tokio_util::sync::CancellationToken;
    use uuid::Uuid;

    use super::{
        DeliveryFailure, MAX_RETRY_DELAY_SECONDS, classify_http_status,
        compute_retry_delay_seconds, is_public_ip, run_with_deliverer, validate_provider_response,
    };

    #[test]
    fn rejects_private_and_special_use_addresses() -> anyhow::Result<()> {
        for address in [
            "127.0.0.1",
            "10.1.2.3",
            "169.254.1.1",
            "100.64.0.1",
            "192.0.2.10",
            "198.18.0.1",
            "224.0.0.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "2001:db8::1",
        ] {
            let ip = address.parse::<IpAddr>()?;
            assert!(
                !is_public_ip(ip),
                "{address} should not be considered public"
            );
        }
        Ok(())
    }

    #[test]
    fn accepts_representative_public_addresses() -> anyhow::Result<()> {
        for address in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            let ip = address.parse::<IpAddr>()?;
            assert!(is_public_ip(ip), "{address} should be considered public");
        }
        Ok(())
    }

    #[test]
    fn validates_provider_acknowledgements() {
        let ok = StatusCode::OK;
        assert!(validate_provider_response("telegram", ok, Some(br#"{"ok":true}"#)).is_ok());
        assert!(matches!(
            validate_provider_response("telegram", ok, Some(br#"{"ok":false}"#)),
            Err(DeliveryFailure::Permanent(_))
        ));
        assert!(validate_provider_response("slack", ok, Some(b"ok\n")).is_ok());
        assert!(matches!(
            validate_provider_response("slack", ok, Some(b"invalid_payload")),
            Err(DeliveryFailure::Permanent(_))
        ));
        assert!(validate_provider_response("discord", StatusCode::NO_CONTENT, None).is_ok());
        assert!(validate_provider_response("generic", StatusCode::ACCEPTED, None).is_ok());
        assert!(matches!(
            validate_provider_response("discord", StatusCode::TOO_MANY_REQUESTS, None),
            Err(DeliveryFailure::Retryable(_))
        ));
        assert!(matches!(
            validate_provider_response("unsupported", ok, None),
            Err(DeliveryFailure::Permanent(_))
        ));
    }

    #[test]
    fn classifies_retryable_vs_permanent_http_statuses() {
        assert_eq!(classify_http_status(StatusCode::OK), None);
        assert_eq!(classify_http_status(StatusCode::NO_CONTENT), None);

        for retryable in [
            StatusCode::REQUEST_TIMEOUT,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::GATEWAY_TIMEOUT,
        ] {
            assert!(
                matches!(
                    classify_http_status(retryable),
                    Some(DeliveryFailure::Retryable(_))
                ),
                "{retryable} should be retryable"
            );
        }

        for permanent in [
            StatusCode::BAD_REQUEST,
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::NOT_FOUND,
            StatusCode::GONE,
            StatusCode::UNPROCESSABLE_ENTITY,
            StatusCode::FOUND,
        ] {
            assert!(
                matches!(
                    classify_http_status(permanent),
                    Some(DeliveryFailure::Permanent(_))
                ),
                "{permanent} should be permanent"
            );
        }
    }

    #[test]
    fn retry_backoff_scales_exponentially_and_reaches_3600_second_cap() {
        let outbox_id = Uuid::nil();
        let d1 = compute_retry_delay_seconds(1, outbox_id);
        let d2 = compute_retry_delay_seconds(2, outbox_id);
        let d5 = compute_retry_delay_seconds(5, outbox_id);
        let d10 = compute_retry_delay_seconds(10, outbox_id);
        let d15 = compute_retry_delay_seconds(15, outbox_id);

        assert!((10..=12).contains(&d1), "attempt 1 delay was {d1}");
        assert!((20..=24).contains(&d2), "attempt 2 delay was {d2}");
        assert!((160..=192).contains(&d5), "attempt 5 delay was {d5}");
        assert_eq!(d10, MAX_RETRY_DELAY_SECONDS as i32);
        assert_eq!(d15, MAX_RETRY_DELAY_SECONDS as i32);
    }

    #[tokio::test]
    #[ignore = "memerlukan basis data PostgreSQL 17 + TimescaleDB yang sudah dimigrasikan"]
    async fn concurrent_dispatcher_isolates_slow_endpoint_and_moves_exhausted_to_dead_letter()
    -> anyhow::Result<()> {
        let database_url = std::env::var("NMS_WEBHOOK_TEST_DATABASE_URL")?;
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(8)
            .connect(&database_url)
            .await?;

        let shutdown = CancellationToken::new();
        let state = crate::state::AppState::new(
            pool.clone(),
            vec![0x12_u8; 32],
            crate::crypto::SecretCipher::new([0x34_u8; 32]),
            Vec::new(),
            8,
            shutdown.clone(),
        )
        .with_webhook_dispatcher(crate::state::WebhookDispatcherConfig {
            max_attempts: 2,
            max_concurrency: 4,
        });

        let device_id = Uuid::new_v4();
        let rule_id = Uuid::new_v4();
        let alert_id = Uuid::new_v4();
        let event_id = Uuid::new_v4();
        let slow_endpoint = Uuid::new_v4();
        let fast_endpoint = Uuid::new_v4();
        let perm_endpoint = Uuid::new_v4();
        let slow_outbox = Uuid::new_v4();
        let fast_outbox = Uuid::new_v4();
        let perm_outbox = Uuid::new_v4();

        let seed_and_test: anyhow::Result<()> = async {
            sqlx::query(
                "INSERT INTO devices (id, ip_address, hostname) VALUES ($1, '198.51.102.9'::inet, 'hook-test-dev')",
            )
            .bind(device_id)
            .execute(&pool)
            .await?;
            sqlx::query(
                "INSERT INTO alert_rules (id, name, metric_name, comparison, critical_threshold) VALUES ($1, 'Hook Concurrency Rule', 'snmp_cpu_percent', 'gte', 90)",
            )
            .bind(rule_id)
            .execute(&pool)
            .await?;
            sqlx::query(
                "INSERT INTO alerts (id, rule_id, device_id, series_key, state) VALUES ($1, $2, $3, '', 'critical')",
            )
            .bind(alert_id)
            .bind(rule_id)
            .bind(device_id)
            .execute(&pool)
            .await?;
            sqlx::query(
                "INSERT INTO alert_events (id, alert_id, from_state, to_state, metric_value) VALUES ($1, $2, 'ok', 'critical', 95.0)",
            )
            .bind(event_id)
            .bind(alert_id)
            .execute(&pool)
            .await?;

            for (ep_id, name) in [
                (slow_endpoint, "slow-timeout-ep"),
                (fast_endpoint, "fast-healthy-ep"),
                (perm_endpoint, "permanent-404-ep"),
            ] {
                sqlx::query(
                    "INSERT INTO webhook_endpoints (id, name, provider, config_ciphertext, is_enabled) VALUES ($1, $2, 'generic', $3, TRUE)",
                )
                .bind(ep_id)
                .bind(name)
                .bind(vec![1_u8])
                .execute(&pool)
                .await?;
            }

            // Seed slow endpoint with attempt_count = 1 so its timeout reaches max_attempts=2 -> dead_letter!
            sqlx::query(
                "INSERT INTO notification_outbox (id, alert_event_id, endpoint_id, status, attempt_count, next_attempt_at) VALUES ($1, $2, $3, 'failed', 1, now() - interval '10 seconds')",
            )
            .bind(slow_outbox)
            .bind(event_id)
            .bind(slow_endpoint)
            .execute(&pool)
            .await?;
            sqlx::query(
                "INSERT INTO notification_outbox (id, alert_event_id, endpoint_id, status, attempt_count, next_attempt_at) VALUES ($1, $2, $3, 'pending', 0, now() - interval '5 seconds')",
            )
            .bind(fast_outbox)
            .bind(event_id)
            .bind(fast_endpoint)
            .execute(&pool)
            .await?;
            sqlx::query(
                "INSERT INTO notification_outbox (id, alert_event_id, endpoint_id, status, attempt_count, next_attempt_at) VALUES ($1, $2, $3, 'pending', 0, now() - interval '1 second')",
            )
            .bind(perm_outbox)
            .bind(event_id)
            .bind(perm_endpoint)
            .execute(&pool)
            .await?;

            let started = std::time::Instant::now();
            let worker_shutdown = shutdown.clone();
            let worker_state = state.clone();
            let deliverer = Arc::new(move |_state: crate::state::AppState, job: super::DeliveryJob| {
                Box::pin(async move {
                    if job.endpoint_id == slow_endpoint {
                        // Exceeds the 800ms delivery_timeout configured below.
                        tokio::time::sleep(Duration::from_secs(3)).await;
                        Ok(())
                    } else if job.endpoint_id == fast_endpoint {
                        Ok(())
                    } else {
                        Err(DeliveryFailure::Permanent(
                            "webhook rejected the request with a permanent client error",
                        ))
                    }
                }) as super::BoxedDeliverFuture
            });
            let worker = tokio::spawn(run_with_deliverer(
                worker_state,
                worker_shutdown,
                Duration::from_millis(800),
                deliverer,
            ));

            // Fast healthy endpoint & permanent 404 endpoint MUST settle well before slow endpoint's 800ms timeout!
            let mut fast_done_elapsed = None;
            for _ in 0..30 {
                let fast_status: String =
                    sqlx::query_scalar("SELECT status FROM notification_outbox WHERE id = $1")
                        .bind(fast_outbox)
                        .fetch_one(&pool)
                        .await?;
                if fast_status == "delivered" {
                    fast_done_elapsed = Some(started.elapsed());
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let fast_elapsed = fast_done_elapsed
                .expect("fast healthy endpoint should be delivered without waiting for slow endpoint");
            assert!(
                fast_elapsed < Duration::from_millis(500),
                "fast endpoint was blocked by slow endpoint: {:?}",
                fast_elapsed
            );

            // Wait for slow endpoint timeout (800ms) -> dead_letter (attempt_count=2 >= max_attempts=2).
            let mut slow_status = String::new();
            for _ in 0..40 {
                slow_status =
                    sqlx::query_scalar("SELECT status FROM notification_outbox WHERE id = $1")
                        .bind(slow_outbox)
                        .fetch_one(&pool)
                        .await?;
                if slow_status == "dead_letter" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(slow_status, "dead_letter");

            let perm_status: String =
                sqlx::query_scalar("SELECT status FROM notification_outbox WHERE id = $1")
                    .bind(perm_outbox)
                    .fetch_one(&pool)
                    .await?;
            assert_eq!(perm_status, "dead_letter");

            shutdown.cancel();
            worker.await?;
            Ok(())
        }
        .await;

        let _ = sqlx::query("DELETE FROM notification_outbox WHERE id = ANY($1)")
            .bind(&[slow_outbox, fast_outbox, perm_outbox][..])
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM webhook_endpoints WHERE id = ANY($1)")
            .bind(&[slow_endpoint, fast_endpoint, perm_endpoint][..])
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM alert_events WHERE id = $1")
            .bind(event_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM alerts WHERE id = $1")
            .bind(alert_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM alert_rules WHERE id = $1")
            .bind(rule_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM devices WHERE id = $1")
            .bind(device_id)
            .execute(&pool)
            .await;

        seed_and_test
    }
}
