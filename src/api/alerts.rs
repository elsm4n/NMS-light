use std::collections::{HashMap, HashSet};

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use sqlx::FromRow;
use uuid::Uuid;

use crate::{
    alerting::{
        StaleAlertContext, resolve_open_alerts_for_rule, resolve_unmatched_open_alerts_for_rule,
    },
    auth::AuthUser,
    error::ApiError,
    state::AppState,
};

use super::pagination::{Page, PaginationQuery};

pub(super) const SUPPORTED_METRICS: &[&str] = &[
    "icmp_reachable",
    "icmp_latency_ms",
    "tcp_reachable",
    "tcp_connect_latency_ms",
    "snmp_reachable",
    "sys_uptime_seconds",
    "snmp_cpu_percent",
    "snmp_memory_used_percent",
    "snmp_if_in_bps",
    "snmp_if_out_bps",
];

#[derive(Debug, Deserialize)]
pub(super) struct AlertRuleWrite {
    pub(super) name: String,
    pub(super) metric_name: String,
    pub(super) series_key: Option<String>,
    pub(super) comparison: String,
    pub(super) warning_threshold: Option<f64>,
    pub(super) critical_threshold: Option<f64>,
    #[serde(default = "default_consecutive_failures")]
    pub(super) consecutive_failures: i32,
    #[serde(default = "default_recovery_successes")]
    pub(super) recovery_successes: i32,
    #[serde(default = "default_cooldown")]
    pub(super) cooldown_seconds: i32,
    #[serde(default = "empty_selector")]
    pub(super) device_selector: JsonValue,
    #[serde(default)]
    pub(super) endpoint_ids: Vec<Uuid>,
}

fn default_consecutive_failures() -> i32 {
    1
}
fn default_recovery_successes() -> i32 {
    2
}
fn default_cooldown() -> i32 {
    300
}
fn empty_selector() -> JsonValue {
    JsonValue::Object(Default::default())
}

impl AlertRuleWrite {
    pub(super) fn validate(&self) -> Result<(), ApiError> {
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > 120 {
            return Err(ApiError::BadRequest(
                "name must contain between 1 and 120 characters",
            ));
        }
        if !SUPPORTED_METRICS.contains(&self.metric_name.as_str()) {
            return Err(ApiError::BadRequest(
                "metric_name is not supported by the polling engine",
            ));
        }
        validate_series_key(&self.metric_name, self.series_key.as_deref())?;
        if !(1..=1000).contains(&self.consecutive_failures)
            || !(1..=1000).contains(&self.recovery_successes)
            || !(0..=604_800).contains(&self.cooldown_seconds)
        {
            return Err(ApiError::BadRequest(
                "alert counters or cooldown are out of range",
            ));
        }
        match self.comparison.as_str() {
            "unreachable" => {
                if !matches!(
                    self.metric_name.as_str(),
                    "icmp_reachable" | "tcp_reachable" | "snmp_reachable"
                ) || self.warning_threshold.is_some()
                    || self.critical_threshold.is_some()
                {
                    return Err(ApiError::BadRequest(
                        "unreachable rules require a reachability metric and no thresholds",
                    ));
                }
            }
            "gt" | "gte" | "lt" | "lte" => {
                let Some(critical) = self.critical_threshold else {
                    return Err(ApiError::BadRequest(
                        "numeric rules require critical_threshold",
                    ));
                };
                if !critical.is_finite()
                    || self
                        .warning_threshold
                        .is_some_and(|value| !value.is_finite())
                {
                    return Err(ApiError::BadRequest("thresholds must be finite numbers"));
                }
                if let Some(warning) = self.warning_threshold {
                    let valid_order = if matches!(self.comparison.as_str(), "gt" | "gte") {
                        warning <= critical
                    } else {
                        warning >= critical
                    };
                    if !valid_order {
                        return Err(ApiError::BadRequest(
                            "warning_threshold must not be more severe than critical_threshold",
                        ));
                    }
                }
            }
            _ => {
                return Err(ApiError::BadRequest(
                    "comparison must be gt, gte, lt, lte, or unreachable",
                ));
            }
        }
        validate_selector(&self.device_selector)?;
        if self.endpoint_ids.len() > 100 {
            return Err(ApiError::BadRequest(
                "a rule may reference at most 100 webhook endpoints",
            ));
        }
        let mut unique = HashSet::with_capacity(self.endpoint_ids.len());
        if self.endpoint_ids.iter().any(|id| !unique.insert(*id)) {
            return Err(ApiError::BadRequest("endpoint_ids must be unique"));
        }
        Ok(())
    }
}

async fn validate_endpoint_ids(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    endpoint_ids: &[Uuid],
) -> Result<(), ApiError> {
    if endpoint_ids.is_empty() {
        return Ok(());
    }
    let existing_count = sqlx::query_scalar!(
        r#"SELECT COUNT(*)::bigint AS "count!"
           FROM webhook_endpoints
           WHERE id = ANY($1) AND deleted_at IS NULL"#,
        endpoint_ids
    )
    .fetch_one(&mut **transaction)
    .await?;
    if existing_count != endpoint_ids.len() as i64 {
        return Err(ApiError::BadRequest(
            "endpoint_ids contains an unknown endpoint",
        ));
    }
    Ok(())
}

fn validate_series_key(metric_name: &str, series_key: Option<&str>) -> Result<(), ApiError> {
    match metric_name {
        "tcp_reachable" | "tcp_connect_latency_ms" => {
            if let Some(key) = series_key {
                if key == "*" {
                    return Ok(());
                }
                let Some(port) = key
                    .strip_prefix("port=")
                    .and_then(|value| value.parse::<u16>().ok())
                else {
                    return Err(ApiError::BadRequest(
                        "TCP series_key must be * or port=<port>",
                    ));
                };
                if port == 0 || key != format!("port={port}") {
                    return Err(ApiError::BadRequest(
                        "TCP series_key must be * or port=<port>",
                    ));
                }
            }
        }
        "snmp_if_in_bps" | "snmp_if_out_bps" => {
            let Some(key) = series_key else {
                return Err(ApiError::BadRequest(
                    "interface metrics require series_key of *, ifIndex=<index>, or ifName=<name>",
                ));
            };
            if key == "*" {
                return Ok(());
            }
            if let Some(index_str) = key.strip_prefix("ifIndex=") {
                let Some(index) = index_str.parse::<u32>().ok() else {
                    return Err(ApiError::BadRequest(
                        "interface metrics require series_key of *, ifIndex=<index>, or ifName=<name>",
                    ));
                };
                if index == 0 || key != format!("ifIndex={index}") {
                    return Err(ApiError::BadRequest(
                        "interface metrics require series_key of *, ifIndex=<index>, or ifName=<name>",
                    ));
                }
            } else if let Some(if_name) = key.strip_prefix("ifName=") {
                if if_name.is_empty()
                    || if_name.trim() != if_name
                    || key.len() > 128
                    || if_name.chars().any(char::is_control)
                {
                    return Err(ApiError::BadRequest(
                        "interface ifName selector must be a non-empty name without control characters",
                    ));
                }
            } else {
                return Err(ApiError::BadRequest(
                    "interface metrics require series_key of *, ifIndex=<index>, or ifName=<name>",
                ));
            }
        }
        _ if series_key.is_some() => {
            return Err(ApiError::BadRequest(
                "scalar metrics do not accept a series_key",
            ));
        }
        _ => {}
    }
    Ok(())
}

fn validate_selector(selector: &JsonValue) -> Result<(), ApiError> {
    let object = selector.as_object().ok_or(ApiError::BadRequest(
        "device_selector must be a JSON object",
    ))?;
    if object
        .keys()
        .any(|key| !["group_name", "device_type", "device_ids"].contains(&key.as_str()))
    {
        return Err(ApiError::BadRequest(
            "device_selector contains an unsupported field",
        ));
    }
    if object.get("group_name").is_some_and(|value| {
        value
            .as_str()
            .is_none_or(|text| text.trim().is_empty() || text.chars().count() > 128)
    }) {
        return Err(ApiError::BadRequest(
            "device_selector.group_name must be a non-empty string of at most 128 characters",
        ));
    }
    if let Some(value) = object.get("device_type")
        && !value
            .as_str()
            .is_some_and(|text| ["router", "switch", "firewall", "server", "other"].contains(&text))
    {
        return Err(ApiError::BadRequest(
            "device_selector.device_type is not supported",
        ));
    }
    if let Some(value) = object.get("device_ids") {
        let ids = value.as_array().ok_or(ApiError::BadRequest(
            "device_selector.device_ids must be an array of UUIDs",
        ))?;
        if ids.len() > 500
            || ids.iter().any(|entry| {
                entry
                    .as_str()
                    .and_then(|id| Uuid::parse_str(id).ok())
                    .is_none()
            })
        {
            return Err(ApiError::BadRequest(
                "device_selector.device_ids must contain at most 500 valid UUIDs",
            ));
        }
    }
    Ok(())
}

#[derive(Debug, FromRow)]
struct AlertRuleRow {
    id: Uuid,
    name: String,
    metric_name: String,
    series_key: Option<String>,
    comparison: String,
    warning_threshold: Option<f64>,
    critical_threshold: Option<f64>,
    consecutive_failures: i32,
    recovery_successes: i32,
    cooldown_seconds: i32,
    device_selector: JsonValue,
    is_enabled: bool,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl AlertRuleRow {
    fn into_response(self, endpoint_ids: Vec<Uuid>) -> AlertRuleResponse {
        AlertRuleResponse {
            id: self.id,
            name: self.name,
            metric_name: self.metric_name,
            series_key: self.series_key,
            comparison: self.comparison,
            warning_threshold: self.warning_threshold,
            critical_threshold: self.critical_threshold,
            consecutive_failures: self.consecutive_failures,
            recovery_successes: self.recovery_successes,
            cooldown_seconds: self.cooldown_seconds,
            device_selector: self.device_selector,
            endpoint_ids,
            is_enabled: self.is_enabled,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct AlertRuleResponse {
    pub id: Uuid,
    pub name: String,
    pub metric_name: String,
    pub series_key: Option<String>,
    pub comparison: String,
    pub warning_threshold: Option<f64>,
    pub critical_threshold: Option<f64>,
    pub consecutive_failures: i32,
    pub recovery_successes: i32,
    pub cooldown_seconds: i32,
    pub device_selector: JsonValue,
    pub endpoint_ids: Vec<Uuid>,
    pub is_enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, FromRow)]
struct RuleEndpointLink {
    rule_id: Uuid,
    endpoint_id: Uuid,
}

async fn load_rule_endpoint_ids<'e, E>(
    executor: E,
    rule_ids: &[Uuid],
) -> Result<HashMap<Uuid, Vec<Uuid>>, ApiError>
where
    E: sqlx::PgExecutor<'e>,
{
    if rule_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let links = sqlx::query_as!(
        RuleEndpointLink,
        r#"SELECT rule_id, endpoint_id
           FROM alert_rule_endpoints
           WHERE rule_id = ANY($1)
           ORDER BY created_at ASC, endpoint_id ASC"#,
        rule_ids
    )
    .fetch_all(executor)
    .await?;

    let mut map: HashMap<Uuid, Vec<Uuid>> = HashMap::with_capacity(rule_ids.len());
    for link in links {
        map.entry(link.rule_id).or_default().push(link.endpoint_id);
    }
    Ok(map)
}

pub async fn create_rule(
    State(state): State<AppState>,
    user: AuthUser,
    Json(request): Json<AlertRuleWrite>,
) -> Result<(StatusCode, Json<AlertRuleResponse>), ApiError> {
    user.require_inventory_write()?;
    request.validate()?;
    let mut transaction = state.db.begin().await?;
    validate_endpoint_ids(&mut transaction, &request.endpoint_ids).await?;
    let rule = sqlx::query_as!(
        AlertRuleRow,
        r#"INSERT INTO alert_rules (
               name, metric_name, series_key, comparison, warning_threshold, critical_threshold,
               consecutive_failures, recovery_successes, cooldown_seconds, device_selector
           ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
           RETURNING id, name, metric_name, series_key, comparison, warning_threshold, critical_threshold,
                     consecutive_failures, recovery_successes, cooldown_seconds,
                     device_selector as "device_selector: JsonValue", is_enabled, created_at, updated_at"#,
        request.name.trim(),
        request.metric_name,
        request.series_key,
        request.comparison,
        request.warning_threshold,
        request.critical_threshold,
        request.consecutive_failures,
        request.recovery_successes,
        request.cooldown_seconds,
        request.device_selector
    )
    .fetch_one(&mut *transaction)
    .await?;

    for &endpoint_id in &request.endpoint_ids {
        sqlx::query!(
            "INSERT INTO alert_rule_endpoints (rule_id, endpoint_id) VALUES ($1, $2)",
            rule.id,
            endpoint_id
        )
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(rule.into_response(request.endpoint_ids)),
    ))
}

pub async fn update_rule(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(request): Json<AlertRuleWrite>,
) -> Result<Json<AlertRuleResponse>, ApiError> {
    user.require_inventory_write()?;
    request.validate()?;
    let mut transaction = state.db.begin().await?;
    let previous = sqlx::query!(
        "SELECT metric_name, series_key FROM alert_rules WHERE id = $1 AND deleted_at IS NULL FOR UPDATE",
        id
    )
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or(ApiError::NotFound)?;

    let rule = sqlx::query_as!(
        AlertRuleRow,
        r#"UPDATE alert_rules
           SET name = $2,
               metric_name = $3,
               series_key = $4,
               comparison = $5,
               warning_threshold = $6,
               critical_threshold = $7,
               consecutive_failures = $8,
               recovery_successes = $9,
               cooldown_seconds = $10,
               device_selector = $11,
               updated_at = now()
           WHERE id = $1 AND deleted_at IS NULL
           RETURNING id, name, metric_name, series_key, comparison, warning_threshold, critical_threshold,
                     consecutive_failures, recovery_successes, cooldown_seconds,
                     device_selector as "device_selector: JsonValue", is_enabled, created_at, updated_at"#,
        id,
        request.name.trim(),
        request.metric_name,
        request.series_key,
        request.comparison,
        request.warning_threshold,
        request.critical_threshold,
        request.consecutive_failures,
        request.recovery_successes,
        request.cooldown_seconds,
        request.device_selector
    )
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or(ApiError::NotFound)?;

    validate_endpoint_ids(&mut transaction, &request.endpoint_ids).await?;
    sqlx::query!("DELETE FROM alert_rule_endpoints WHERE rule_id = $1", id)
        .execute(&mut *transaction)
        .await?;
    for &endpoint_id in &request.endpoint_ids {
        sqlx::query!(
            "INSERT INTO alert_rule_endpoints (rule_id, endpoint_id) VALUES ($1, $2)",
            id,
            endpoint_id
        )
        .execute(&mut *transaction)
        .await?;
    }

    let resolved_at = Utc::now();
    let if_name_selector_changed = previous.series_key != rule.series_key
        && rule
            .series_key
            .as_deref()
            .is_some_and(|key| key.starts_with("ifName="));
    let events = if previous.metric_name != rule.metric_name || if_name_selector_changed {
        let context = StaleAlertContext {
            rule_id: rule.id,
            rule_name: &rule.name,
            metric_name: &previous.metric_name,
            reason: "rule_updated",
            resolved_at,
        };
        resolve_open_alerts_for_rule(&mut transaction, &context).await?
    } else {
        let context = StaleAlertContext {
            rule_id: rule.id,
            rule_name: &rule.name,
            metric_name: &rule.metric_name,
            reason: "rule_updated",
            resolved_at,
        };
        resolve_unmatched_open_alerts_for_rule(
            &mut transaction,
            &context,
            rule.series_key.as_deref(),
            &rule.device_selector,
        )
        .await?
    };

    transaction.commit().await?;
    for event in events {
        let _ = state.events.send(event);
    }
    Ok(Json(rule.into_response(request.endpoint_ids)))
}

#[derive(Debug, Deserialize)]
pub struct AlertRuleEnabledWrite {
    is_enabled: bool,
}

pub async fn set_rule_enabled(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(request): Json<AlertRuleEnabledWrite>,
) -> Result<Json<AlertRuleResponse>, ApiError> {
    user.require_inventory_write()?;
    let mut transaction = state.db.begin().await?;
    let rule = sqlx::query_as!(
        AlertRuleRow,
        r#"UPDATE alert_rules
           SET is_enabled = $2, updated_at = now()
           WHERE id = $1 AND deleted_at IS NULL
           RETURNING id, name, metric_name, series_key, comparison, warning_threshold, critical_threshold,
                     consecutive_failures, recovery_successes, cooldown_seconds,
                     device_selector as "device_selector: JsonValue", is_enabled, created_at, updated_at"#,
        id,
        request.is_enabled
    )
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or(ApiError::NotFound)?;

    let endpoint_ids = load_rule_endpoint_ids(&mut *transaction, &[rule.id])
        .await?
        .remove(&rule.id)
        .unwrap_or_default();

    let events = if !rule.is_enabled {
        let context = StaleAlertContext {
            rule_id: rule.id,
            rule_name: &rule.name,
            metric_name: &rule.metric_name,
            reason: "rule_disabled",
            resolved_at: Utc::now(),
        };
        resolve_open_alerts_for_rule(&mut transaction, &context).await?
    } else {
        Vec::new()
    };

    transaction.commit().await?;
    for event in events {
        let _ = state.events.send(event);
    }
    Ok(Json(rule.into_response(endpoint_ids)))
}

pub async fn delete_rule(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    user.require_inventory_write()?;
    let mut transaction = state.db.begin().await?;
    let deleted = sqlx::query!(
        r#"UPDATE alert_rules
           SET is_enabled = FALSE, deleted_at = now(), updated_at = now()
           WHERE id = $1 AND deleted_at IS NULL
           RETURNING id, name, metric_name"#,
        id
    )
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or(ApiError::NotFound)?;

    sqlx::query!("DELETE FROM alert_rule_endpoints WHERE rule_id = $1", id)
        .execute(&mut *transaction)
        .await?;

    let context = StaleAlertContext {
        rule_id: deleted.id,
        rule_name: &deleted.name,
        metric_name: &deleted.metric_name,
        reason: "rule_deleted",
        resolved_at: Utc::now(),
    };
    let events = resolve_open_alerts_for_rule(&mut transaction, &context).await?;

    transaction.commit().await?;
    for event in events {
        let _ = state.events.send(event);
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn get_rule(
    State(state): State<AppState>,
    _user: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<AlertRuleResponse>, ApiError> {
    let rule = sqlx::query_as!(
        AlertRuleRow,
        r#"SELECT id, name, metric_name, series_key, comparison, warning_threshold, critical_threshold,
                  consecutive_failures, recovery_successes, cooldown_seconds,
                  device_selector as "device_selector: JsonValue", is_enabled, created_at, updated_at
           FROM alert_rules
           WHERE id = $1 AND deleted_at IS NULL"#,
        id
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound)?;

    let endpoint_ids = load_rule_endpoint_ids(&state.db, &[rule.id])
        .await?
        .remove(&rule.id)
        .unwrap_or_default();

    Ok(Json(rule.into_response(endpoint_ids)))
}

pub async fn list_rules(
    State(state): State<AppState>,
    _user: AuthUser,
    Query(query): Query<PaginationQuery>,
) -> Result<Json<Page<AlertRuleResponse>>, ApiError> {
    let pagination = query.validate()?;
    let rules = sqlx::query_as!(
        AlertRuleRow,
        r#"SELECT id, name, metric_name, series_key, comparison, warning_threshold, critical_threshold,
                  consecutive_failures, recovery_successes, cooldown_seconds,
                  device_selector as "device_selector: JsonValue", is_enabled, created_at, updated_at
           FROM alert_rules
           WHERE deleted_at IS NULL
           ORDER BY created_at DESC
           LIMIT $1 OFFSET $2"#,
        pagination.limit,
        pagination.offset
    )
    .fetch_all(&state.db)
    .await?;

    let total = sqlx::query_scalar!(
        r#"SELECT COUNT(*) AS "count!" FROM alert_rules WHERE deleted_at IS NULL"#
    )
    .fetch_one(&state.db)
    .await?;

    let rule_ids: Vec<Uuid> = rules.iter().map(|rule| rule.id).collect();
    let mut endpoints_by_rule = load_rule_endpoint_ids(&state.db, &rule_ids).await?;
    let items = rules
        .into_iter()
        .map(|rule| {
            let endpoint_ids = endpoints_by_rule.remove(&rule.id).unwrap_or_default();
            rule.into_response(endpoint_ids)
        })
        .collect();
    Ok(Json(Page {
        items,
        page: pagination.page,
        per_page: pagination.per_page,
        total,
    }))
}

#[derive(Debug, Serialize, FromRow)]
pub struct AlertResponse {
    pub id: Uuid,
    pub rule_id: Uuid,
    pub device_id: Uuid,
    pub series_key: String,
    pub rule_name: String,
    pub state: String,
    pub current_value: Option<f64>,
    pub consecutive_failures: i32,
    pub consecutive_successes: i32,
    pub last_evaluated_at: Option<DateTime<Utc>>,
    pub state_changed_at: DateTime<Utc>,
    pub opened_at: Option<DateTime<Utc>>,
    pub resolved_at: Option<DateTime<Utc>>,
}

pub async fn list_alerts(
    State(state): State<AppState>,
    _user: AuthUser,
    Query(query): Query<PaginationQuery>,
) -> Result<Json<Page<AlertResponse>>, ApiError> {
    let pagination = query.validate()?;
    let items = sqlx::query_as!(
        AlertResponse,
        r#"SELECT a.id, a.rule_id, a.device_id, a.series_key, r.name AS rule_name, a.state,
                  a.current_value, a.consecutive_failures, a.consecutive_successes,
                  a.last_evaluated_at, a.state_changed_at, a.opened_at, a.resolved_at
           FROM alerts AS a JOIN alert_rules AS r ON r.id = a.rule_id
           ORDER BY a.updated_at DESC
           LIMIT $1 OFFSET $2"#,
        pagination.limit,
        pagination.offset
    )
    .fetch_all(&state.db)
    .await?;
    let total = sqlx::query_scalar!(r#"SELECT COUNT(*) AS "count!" FROM alerts"#)
        .fetch_one(&state.db)
        .await?;
    Ok(Json(Page {
        items,
        page: pagination.page,
        per_page: pagination.per_page,
        total,
    }))
}

#[derive(Debug, Serialize, FromRow)]
pub struct AlertEventResponse {
    pub id: Uuid,
    pub alert_id: Uuid,
    pub rule_name: String,
    pub device_id: Uuid,
    pub from_state: String,
    pub to_state: String,
    pub metric_value: Option<f64>,
    pub details: JsonValue,
    pub occurred_at: DateTime<Utc>,
}

pub async fn list_events(
    State(state): State<AppState>,
    _user: AuthUser,
    Query(query): Query<PaginationQuery>,
) -> Result<Json<Page<AlertEventResponse>>, ApiError> {
    let pagination = query.validate()?;
    let items = sqlx::query_as!(
        AlertEventResponse,
        r#"SELECT e.id, e.alert_id, r.name AS rule_name, a.device_id,
                  e.from_state, e.to_state, e.metric_value,
                  e.details as "details: JsonValue", e.occurred_at
           FROM alert_events AS e
           JOIN alerts AS a ON a.id = e.alert_id
           JOIN alert_rules AS r ON r.id = a.rule_id
           ORDER BY e.occurred_at DESC
           LIMIT $1 OFFSET $2"#,
        pagination.limit,
        pagination.offset
    )
    .fetch_all(&state.db)
    .await?;
    let total = sqlx::query_scalar!(r#"SELECT COUNT(*) AS "count!" FROM alert_events"#)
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
    use super::validate_series_key;

    #[test]
    fn validates_canonical_tcp_and_interface_series_keys() {
        assert!(validate_series_key("tcp_reachable", None).is_ok());
        assert!(validate_series_key("tcp_reachable", Some("*")).is_ok());
        assert!(validate_series_key("tcp_reachable", Some("port=443")).is_ok());
        assert!(validate_series_key("tcp_reachable", Some("port=0")).is_err());
        assert!(validate_series_key("tcp_reachable", Some("port=0443")).is_err());
        assert!(validate_series_key("snmp_if_in_bps", Some("*")).is_ok());
        assert!(validate_series_key("snmp_if_in_bps", Some("ifIndex=12")).is_ok());
        assert!(validate_series_key("snmp_if_in_bps", Some("ifName=eth0")).is_ok());
        assert!(validate_series_key("snmp_if_out_bps", Some("ifName=GigabitEthernet0/1")).is_ok());
        assert!(validate_series_key("snmp_if_out_bps", Some("ifName=")).is_err());
        assert!(validate_series_key("snmp_if_out_bps", Some("ifName= eth0")).is_err());
        assert!(validate_series_key("snmp_if_out_bps", Some("ifName=eth0\n")).is_err());
        assert!(validate_series_key("snmp_if_out_bps", Some("ifIndex=0")).is_err());
        assert!(validate_series_key("snmp_if_out_bps", None).is_err());
        assert!(validate_series_key("snmp_cpu_percent", Some("port=443")).is_err());
        assert!(validate_series_key("snmp_cpu_percent", Some("*")).is_err());
    }
}

#[cfg(test)]
mod db_tests {
    use std::time::Duration as StdDuration;

    use axum::{
        Json,
        extract::{Path, State},
    };
    use chrono::{DateTime, Duration, TimeZone, Utc};
    use ipnet::IpNet;
    use serde_json::json;
    use sqlx::{PgPool, postgres::PgPoolOptions};
    use tokio_util::sync::CancellationToken;
    use uuid::Uuid;

    use crate::{
        alerting::evaluate_metric,
        auth::{AuthUser, UserRole},
        crypto::SecretCipher,
        state::AppState,
    };

    use super::{AlertRuleEnabledWrite, AlertRuleWrite, set_rule_enabled, update_rule};

    #[tokio::test]
    #[ignore = "memerlukan basis data PostgreSQL khusus yang sudah dimigrasikan"]
    async fn alert_lifecycle_updates_timestamps_cooldown_and_resolves_stale_alerts()
    -> anyhow::Result<()> {
        let database_url = std::env::var("NMS_ALERT_TEST_DATABASE_URL")?;
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(&database_url)
            .await?;
        let state = AppState::new(
            pool.clone(),
            vec![7_u8; 32],
            SecretCipher::new([11_u8; 32]),
            Vec::<IpNet>::new(),
            1,
            CancellationToken::new(),
        );
        let mut ws_rx = state.events.subscribe();

        let device_core = Uuid::new_v4();
        let device_ungrouped = Uuid::new_v4();
        let endpoint_id = Uuid::new_v4();
        let rule_id = Uuid::new_v4();

        sqlx::query(
            "INSERT INTO devices (id, ip_address, device_type, group_name) VALUES ($1, $2::inet, 'router', 'core')",
        )
        .bind(device_core)
        .bind("198.51.100.21")
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO devices (id, ip_address, device_type, group_name) VALUES ($1, $2::inet, 'server', NULL)",
        )
        .bind(device_ungrouped)
        .bind("198.51.100.22")
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO webhook_endpoints (id, name, provider, config_ciphertext) VALUES ($1, 'alert lifecycle test', 'generic', $2)",
        )
        .bind(endpoint_id)
        .bind(vec![0_u8])
        .execute(&pool)
        .await?;
        sqlx::query(
            r#"INSERT INTO alert_rules (
                   id, name, metric_name, comparison, warning_threshold, critical_threshold,
                   consecutive_failures, recovery_successes, cooldown_seconds,
                   device_selector, is_enabled
               ) VALUES ($1, 'CPU lifecycle', 'snmp_cpu_percent', 'gte', 70, 90,
                         1, 1, 300, '{}'::jsonb, TRUE)"#,
        )
        .bind(rule_id)
        .execute(&pool)
        .await?;
        sqlx::query("INSERT INTO alert_rule_endpoints (rule_id, endpoint_id) VALUES ($1, $2)")
            .bind(rule_id)
            .bind(endpoint_id)
            .execute(&pool)
            .await?;

        let t0 = Utc
            .with_ymd_and_hms(2026, 12, 1, 10, 0, 0)
            .single()
            .unwrap();

        // 1. ok -> warning at t0
        eval_once(&pool, device_core, "snmp_cpu_percent", 75.0, t0).await?;
        let snap1 = alert_snapshot(&pool, rule_id, device_core).await?;
        assert_eq!(snap1.0, "warning");
        assert_eq!(snap1.1, Some(t0));
        assert_eq!(snap1.2, None);
        assert_eq!(snap1.3, Some(t0));
        assert_eq!(outbox_count(&pool, endpoint_id).await?, 1);

        tokio::time::sleep(StdDuration::from_millis(25)).await;

        // 2. warning -> critical at t0 + 30s preserves opened_at and advances updated_at
        let t1 = t0 + Duration::seconds(30);
        eval_once(&pool, device_core, "snmp_cpu_percent", 95.0, t1).await?;
        let snap2 = alert_snapshot(&pool, rule_id, device_core).await?;
        assert_eq!(snap2.0, "critical");
        assert_eq!(snap2.1, Some(t0));
        assert_eq!(snap2.2, None);
        assert_eq!(snap2.3, Some(t1));
        assert!(snap2.4 > snap1.4, "updated_at must advance on upsert");
        assert_eq!(outbox_count(&pool, endpoint_id).await?, 2);

        // 3. critical -> resolved at t0 + 400s queues recovery without overwriting last_notified_at
        let t2 = t0 + Duration::seconds(400);
        eval_once(&pool, device_core, "snmp_cpu_percent", 20.0, t2).await?;
        let snap3 = alert_snapshot(&pool, rule_id, device_core).await?;
        assert_eq!(snap3.0, "resolved");
        assert_eq!(snap3.1, Some(t0));
        assert_eq!(snap3.2, Some(t2));
        assert_eq!(snap3.3, Some(t1));
        assert_eq!(outbox_count(&pool, endpoint_id).await?, 3);

        // 4. resolved -> warning at t0 + 410s (10s after recovery, 380s after last problem notify)
        // resets opened_at to t3 and queues a fresh notification.
        let t3 = t0 + Duration::seconds(410);
        eval_once(&pool, device_core, "snmp_cpu_percent", 75.0, t3).await?;
        let snap4 = alert_snapshot(&pool, rule_id, device_core).await?;
        assert_eq!(snap4.0, "warning");
        assert_eq!(snap4.1, Some(t3));
        assert_eq!(snap4.2, None);
        assert_eq!(snap4.3, Some(t3));
        assert_eq!(outbox_count(&pool, endpoint_id).await?, 4);

        // 5. Rapid flap within cooldown: resolved at t3 + 10s, re-opened at t3 + 20s -> suppressed
        let t4 = t3 + Duration::seconds(10);
        eval_once(&pool, device_core, "snmp_cpu_percent", 10.0, t4).await?;
        assert_eq!(outbox_count(&pool, endpoint_id).await?, 5);
        let t5 = t3 + Duration::seconds(20);
        eval_once(&pool, device_core, "snmp_cpu_percent", 95.0, t5).await?;
        assert_eq!(outbox_count(&pool, endpoint_id).await?, 5);

        // 6. Open alert on ungrouped device too, then narrow rule selector to group_name=core
        eval_once(&pool, device_ungrouped, "snmp_cpu_percent", 95.0, t5).await?;
        let admin = AuthUser {
            id: Uuid::new_v4(),
            role: UserRole::Admin,
        };
        let _ = update_rule(
            State(state.clone()),
            admin.clone(),
            Path(rule_id),
            Json(AlertRuleWrite {
                name: "CPU lifecycle".to_owned(),
                metric_name: "snmp_cpu_percent".to_owned(),
                series_key: None,
                comparison: "gte".to_owned(),
                warning_threshold: Some(70.0),
                critical_threshold: Some(90.0),
                consecutive_failures: 1,
                recovery_successes: 1,
                cooldown_seconds: 300,
                device_selector: json!({"group_name": "core"}),
                endpoint_ids: vec![endpoint_id],
            }),
        )
        .await
        .map_err(|error| anyhow::anyhow!("update_rule failed: {error:?}"))?;

        let core_after_selector = alert_snapshot(&pool, rule_id, device_core).await?;
        let ungrouped_after_selector = alert_snapshot(&pool, rule_id, device_ungrouped).await?;
        assert_eq!(core_after_selector.0, "critical");
        assert_eq!(ungrouped_after_selector.0, "resolved");
        assert!(ungrouped_after_selector.2.is_some());
        let ws_event_1 = ws_rx.try_recv()?;
        assert_eq!(ws_event_1["type"], "alert.transition");
        assert_eq!(
            ws_event_1["data"]["device_id"],
            device_ungrouped.to_string()
        );
        assert_eq!(ws_event_1["data"]["reason"], "rule_updated");

        // 7. Disable rule -> remaining open alert on device_core resolves cleanly
        let _ = set_rule_enabled(
            State(state),
            admin,
            Path(rule_id),
            Json(AlertRuleEnabledWrite { is_enabled: false }),
        )
        .await
        .map_err(|error| anyhow::anyhow!("set_rule_enabled failed: {error:?}"))?;

        let core_after_disable = alert_snapshot(&pool, rule_id, device_core).await?;
        assert_eq!(core_after_disable.0, "resolved");
        assert!(core_after_disable.2.is_some());
        let ws_event_2 = ws_rx.try_recv()?;
        assert_eq!(ws_event_2["type"], "alert.transition");
        assert_eq!(ws_event_2["data"]["device_id"], device_core.to_string());
        assert_eq!(ws_event_2["data"]["reason"], "rule_disabled");

        // Cleanup test fixtures
        sqlx::query("DELETE FROM notification_outbox WHERE endpoint_id = $1")
            .bind(endpoint_id)
            .execute(&pool)
            .await?;
        sqlx::query(
            "DELETE FROM alert_events WHERE alert_id IN (SELECT id FROM alerts WHERE rule_id = $1)",
        )
        .bind(rule_id)
        .execute(&pool)
        .await?;
        sqlx::query("DELETE FROM alerts WHERE rule_id = $1")
            .bind(rule_id)
            .execute(&pool)
            .await?;
        sqlx::query("DELETE FROM alert_rule_endpoints WHERE rule_id = $1")
            .bind(rule_id)
            .execute(&pool)
            .await?;
        sqlx::query("DELETE FROM alert_rules WHERE id = $1")
            .bind(rule_id)
            .execute(&pool)
            .await?;
        sqlx::query("DELETE FROM webhook_endpoints WHERE id = $1")
            .bind(endpoint_id)
            .execute(&pool)
            .await?;
        sqlx::query("DELETE FROM devices WHERE id = ANY($1)")
            .bind(vec![device_core, device_ungrouped])
            .execute(&pool)
            .await?;
        pool.close().await;
        Ok(())
    }

    async fn eval_once(
        pool: &PgPool,
        device_id: Uuid,
        metric_name: &str,
        value: f64,
        observed_at: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        let mut tx = pool.begin().await?;
        evaluate_metric(&mut tx, device_id, metric_name, "", value, observed_at).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn alert_snapshot(
        pool: &PgPool,
        rule_id: Uuid,
        device_id: Uuid,
    ) -> anyhow::Result<(
        String,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        DateTime<Utc>,
    )> {
        let row = sqlx::query_as(
            "SELECT state, opened_at, resolved_at, last_notified_at, updated_at FROM alerts WHERE rule_id = $1 AND device_id = $2 AND series_key = ''",
        )
        .bind(rule_id)
        .bind(device_id)
        .fetch_one(pool)
        .await?;
        Ok(row)
    }

    async fn outbox_count(pool: &PgPool, endpoint_id: Uuid) -> anyhow::Result<i64> {
        let count =
            sqlx::query_scalar("SELECT COUNT(*) FROM notification_outbox WHERE endpoint_id = $1")
                .bind(endpoint_id)
                .fetch_one(pool)
                .await?;
        Ok(count)
    }
}
