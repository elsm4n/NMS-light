use std::time::Duration;

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

use crate::{
    auth::AuthUser,
    error::ApiError,
    state::AppState,
    webhook_dispatcher::resolve_public_target,
    webhook_providers::{
        WebhookConfig, is_telegram_bot_token, is_telegram_chat_id, telegram_api_url,
        validate_provider_url,
    },
};

use super::pagination::{
    Page, PaginationQuery, default_page, default_per_page, validate_pagination,
};

const WEBHOOK_DNS_TIMEOUT: Duration = Duration::from_secs(5);
const SUPPORTED_DELIVERY_STATUSES: &[&str] = &[
    "pending",
    "delivering",
    "delivered",
    "failed",
    "dead_letter",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookWrite {
    name: String,
    #[serde(default = "default_provider")]
    provider: String,
    url: Option<String>,
    bearer_token: Option<String>,
    bot_token: Option<String>,
    chat_id: Option<String>,
}

fn default_provider() -> String {
    "generic".to_owned()
}

#[derive(Debug, Deserialize)]
pub struct WebhookEnabledWrite {
    is_enabled: bool,
}

#[derive(Debug, Serialize, FromRow)]
pub struct WebhookResponse {
    pub id: Uuid,
    pub name: String,
    pub provider: String,
    pub is_enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct DeliveryListQuery {
    #[serde(default = "default_page")]
    page: u32,
    #[serde(default = "default_per_page")]
    per_page: u32,
    status: Option<String>,
    endpoint_id: Option<Uuid>,
}

#[derive(Debug, Serialize, FromRow)]
pub struct WebhookDeliveryResponse {
    pub id: Uuid,
    pub alert_event_id: Uuid,
    pub endpoint_id: Uuid,
    pub endpoint_name: String,
    pub provider: String,
    pub status: String,
    pub attempt_count: i32,
    pub next_attempt_at: DateTime<Utc>,
    pub delivered_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub async fn create(
    State(state): State<AppState>,
    user: AuthUser,
    Json(request): Json<WebhookWrite>,
) -> Result<(StatusCode, Json<WebhookResponse>), ApiError> {
    user.require_inventory_write()?;
    let (target_url, config) = validate_write(&request)?;
    resolve_public_target_bounded(&target_url).await?;

    let endpoint_id = Uuid::new_v4();
    let plaintext = serde_json::to_vec(&config).map_err(|_| ApiError::Internal)?;
    let associated_data = format!("webhook:{endpoint_id}:config");
    let ciphertext = state
        .credential_cipher
        .encrypt(associated_data.as_bytes(), &plaintext)?;

    let endpoint = sqlx::query_as!(
        WebhookResponse,
        r#"INSERT INTO webhook_endpoints (id, name, provider, config_ciphertext)
           VALUES ($1, $2, $3, $4)
           RETURNING id, name, provider, is_enabled, created_at, updated_at"#,
        endpoint_id,
        request.name.trim(),
        request.provider.as_str(),
        ciphertext
    )
    .fetch_one(&state.db)
    .await?;

    Ok((StatusCode::CREATED, Json(endpoint)))
}

pub async fn update(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(request): Json<WebhookWrite>,
) -> Result<Json<WebhookResponse>, ApiError> {
    user.require_inventory_write()?;
    let (target_url, config) = validate_write(&request)?;
    resolve_public_target_bounded(&target_url).await?;

    let plaintext = serde_json::to_vec(&config).map_err(|_| ApiError::Internal)?;
    let associated_data = format!("webhook:{id}:config");
    let ciphertext = state
        .credential_cipher
        .encrypt(associated_data.as_bytes(), &plaintext)?;

    let endpoint = sqlx::query_as!(
        WebhookResponse,
        r#"UPDATE webhook_endpoints
           SET name = $2, provider = $3, config_ciphertext = $4, updated_at = now()
           WHERE id = $1 AND deleted_at IS NULL
           RETURNING id, name, provider, is_enabled, created_at, updated_at"#,
        id,
        request.name.trim(),
        request.provider.as_str(),
        ciphertext
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound)?;

    Ok(Json(endpoint))
}

pub async fn set_enabled(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(request): Json<WebhookEnabledWrite>,
) -> Result<Json<WebhookResponse>, ApiError> {
    user.require_inventory_write()?;

    let endpoint = sqlx::query_as!(
        WebhookResponse,
        r#"UPDATE webhook_endpoints
           SET is_enabled = $2, updated_at = now()
           WHERE id = $1 AND deleted_at IS NULL
           RETURNING id, name, provider, is_enabled, created_at, updated_at"#,
        id,
        request.is_enabled
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound)?;

    Ok(Json(endpoint))
}

pub async fn delete(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    user.require_inventory_write()?;
    let mut transaction = state.db.begin().await?;
    let existing = sqlx::query_scalar!(
        "SELECT id FROM webhook_endpoints WHERE id = $1 AND deleted_at IS NULL FOR UPDATE",
        id
    )
    .fetch_optional(&mut *transaction)
    .await?;
    if existing.is_none() {
        return Err(ApiError::NotFound);
    }

    let in_use = sqlx::query_scalar!(
        r#"SELECT EXISTS(
               SELECT 1
               FROM alert_rule_endpoints AS are
               JOIN alert_rules AS r ON r.id = are.rule_id
               WHERE are.endpoint_id = $1 AND r.deleted_at IS NULL
           ) AS "in_use!""#,
        id
    )
    .fetch_one(&mut *transaction)
    .await?;
    if in_use {
        return Err(ApiError::Conflict(
            "webhook endpoint is still attached to an active alert rule",
        ));
    }

    sqlx::query!(
        "DELETE FROM alert_rule_endpoints WHERE endpoint_id = $1",
        id
    )
    .execute(&mut *transaction)
    .await?;
    sqlx::query!(
        "UPDATE webhook_endpoints SET is_enabled = FALSE, deleted_at = now(), updated_at = now() WHERE id = $1",
        id
    )
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn resolve_public_target_bounded(target_url: &str) -> Result<(), ApiError> {
    match tokio::time::timeout(WEBHOOK_DNS_TIMEOUT, resolve_public_target(target_url)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(_)) => Err(ApiError::BadRequest(
            "webhook URL must use HTTPS on port 443 and resolve only to public addresses",
        )),
        Err(_) => Err(ApiError::BadRequest(
            "webhook hostname resolution timed out",
        )),
    }
}

fn is_valid_bearer_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 4096
        && token.bytes().all(|byte| byte.is_ascii_graphic())
        && reqwest::header::HeaderValue::from_str(&format!("Bearer {token}")).is_ok()
}

fn validate_write(request: &WebhookWrite) -> Result<(String, WebhookConfig), ApiError> {
    if request.name.trim().is_empty() || request.name.chars().count() > 120 {
        return Err(ApiError::BadRequest(
            "name must contain between 1 and 120 characters",
        ));
    }
    let validate_url = |url: &str| -> Result<String, ApiError> {
        if url.trim().is_empty() || url.len() > 2048 {
            return Err(ApiError::BadRequest(
                "webhook configuration exceeds the supported length",
            ));
        }
        validate_provider_url(&request.provider, url).map_err(|_| {
            ApiError::BadRequest("webhook URL does not match the selected provider")
        })?;
        Ok(url.to_owned())
    };
    let config = match request.provider.as_str() {
        "generic" => {
            if request.bot_token.is_some() || request.chat_id.is_some() {
                return Err(ApiError::BadRequest(
                    "generic webhooks accept only url and bearer_token configuration",
                ));
            }
            if request
                .bearer_token
                .as_deref()
                .is_some_and(|token| !is_valid_bearer_token(token))
            {
                return Err(ApiError::BadRequest(
                    "webhook bearer token must be a valid HTTP header value without whitespace or control characters",
                ));
            }
            let url = validate_url(
                request
                    .url
                    .as_deref()
                    .ok_or(ApiError::BadRequest("generic webhooks require url"))?,
            )?;
            (
                url.clone(),
                WebhookConfig {
                    url: Some(url),
                    bearer_token: request.bearer_token.clone(),
                    bot_token: None,
                    chat_id: None,
                },
            )
        }
        "telegram" => {
            if request.url.is_some() || request.bearer_token.is_some() {
                return Err(ApiError::BadRequest(
                    "Telegram webhooks require bot_token and chat_id only",
                ));
            }
            let bot_token = request
                .bot_token
                .as_deref()
                .filter(|token| is_telegram_bot_token(token))
                .ok_or(ApiError::BadRequest(
                    "Telegram bot_token is invalid or missing",
                ))?;
            let chat_id = request
                .chat_id
                .as_deref()
                .filter(|chat_id| is_telegram_chat_id(chat_id))
                .ok_or(ApiError::BadRequest(
                    "Telegram chat_id is invalid or missing",
                ))?;
            let target_url = telegram_api_url(bot_token);
            validate_url(&target_url)?;
            (
                target_url,
                WebhookConfig {
                    url: None,
                    bearer_token: None,
                    bot_token: Some(bot_token.to_owned()),
                    chat_id: Some(chat_id.to_owned()),
                },
            )
        }
        "slack" | "discord" => {
            if request.bearer_token.is_some()
                || request.bot_token.is_some()
                || request.chat_id.is_some()
            {
                return Err(ApiError::BadRequest(
                    "Slack and Discord webhooks require only their provider URL",
                ));
            }
            let url = validate_url(request.url.as_deref().ok_or(ApiError::BadRequest(
                "Slack and Discord webhooks require url",
            ))?)?;
            (
                url.clone(),
                WebhookConfig {
                    url: Some(url),
                    bearer_token: None,
                    bot_token: None,
                    chat_id: None,
                },
            )
        }
        _ => {
            return Err(ApiError::BadRequest(
                "provider must be generic, telegram, slack, or discord",
            ));
        }
    };
    Ok(config)
}

pub async fn list(
    State(state): State<AppState>,
    _user: AuthUser,
    Query(query): Query<PaginationQuery>,
) -> Result<Json<Page<WebhookResponse>>, ApiError> {
    let pagination = query.validate()?;
    let items = sqlx::query_as!(
        WebhookResponse,
        r#"SELECT id, name, provider, is_enabled, created_at, updated_at
           FROM webhook_endpoints
           WHERE deleted_at IS NULL
           ORDER BY created_at DESC
           LIMIT $1 OFFSET $2"#,
        pagination.limit,
        pagination.offset
    )
    .fetch_all(&state.db)
    .await?;
    let total = sqlx::query_scalar!(
        r#"SELECT COUNT(*) AS "count!" FROM webhook_endpoints WHERE deleted_at IS NULL"#
    )
    .fetch_one(&state.db)
    .await?;
    Ok(Json(Page {
        items,
        page: pagination.page,
        per_page: pagination.per_page,
        total,
    }))
}

pub async fn list_deliveries(
    State(state): State<AppState>,
    _user: AuthUser,
    Query(query): Query<DeliveryListQuery>,
) -> Result<Json<Page<WebhookDeliveryResponse>>, ApiError> {
    let pagination = validate_pagination(query.page, query.per_page)?;
    if let Some(status) = query.status.as_deref()
        && !SUPPORTED_DELIVERY_STATUSES.contains(&status)
    {
        return Err(ApiError::BadRequest(
            "status must be pending, delivering, delivered, or failed",
        ));
    }

    let items = sqlx::query_as!(
        WebhookDeliveryResponse,
        r#"SELECT
               outbox.id,
               outbox.alert_event_id,
               outbox.endpoint_id,
               endpoint.name AS endpoint_name,
               endpoint.provider,
               outbox.status,
               outbox.attempt_count,
               outbox.next_attempt_at,
               outbox.delivered_at,
               outbox.last_error,
               outbox.created_at,
               outbox.updated_at
           FROM notification_outbox AS outbox
           JOIN webhook_endpoints AS endpoint ON endpoint.id = outbox.endpoint_id
           WHERE ($3::text IS NULL OR outbox.status = $3)
             AND ($4::uuid IS NULL OR outbox.endpoint_id = $4)
           ORDER BY outbox.created_at DESC
           LIMIT $1 OFFSET $2"#,
        pagination.limit,
        pagination.offset,
        query.status.as_deref(),
        query.endpoint_id
    )
    .fetch_all(&state.db)
    .await?;

    let total = sqlx::query_scalar!(
        r#"SELECT COUNT(*) AS "count!"
           FROM notification_outbox AS outbox
           WHERE ($1::text IS NULL OR outbox.status = $1)
             AND ($2::uuid IS NULL OR outbox.endpoint_id = $2)"#,
        query.status.as_deref(),
        query.endpoint_id
    )
    .fetch_one(&state.db)
    .await?;

    Ok(Json(Page {
        items,
        page: pagination.page,
        per_page: pagination.per_page,
        total,
    }))
}

#[cfg(test)]
mod tests {
    use super::{WebhookWrite, validate_write};

    fn generic_write(bearer_token: Option<&str>) -> WebhookWrite {
        WebhookWrite {
            name: "ops-hook".to_owned(),
            provider: "generic".to_owned(),
            url: Some("https://hooks.example.com/alerts".to_owned()),
            bearer_token: bearer_token.map(str::to_owned),
            bot_token: None,
            chat_id: None,
        }
    }

    #[test]
    fn rejects_invalid_bearer_tokens_at_write_time() {
        assert!(validate_write(&generic_write(Some("valid_token-123.abc"))).is_ok());
        assert!(validate_write(&generic_write(Some(""))).is_err());
        assert!(validate_write(&generic_write(Some("bad\r\nX-Injected: 1"))).is_err());
        assert!(validate_write(&generic_write(Some("bad\ntoken"))).is_err());
        assert!(validate_write(&generic_write(Some("token with space"))).is_err());
        assert!(validate_write(&generic_write(Some("non-ascii-é"))).is_err());
    }
}
