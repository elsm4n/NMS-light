use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde_json::{Value as JsonValue, json};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

#[derive(Debug, Clone, Copy)]
pub struct MetricObservation<'a> {
    pub metric_name: &'a str,
    pub series_key: &'a str,
    pub value: f64,
    pub if_name: Option<&'a str>,
}

pub(crate) fn rule_matches_series(
    rule_series_key: &str,
    obs_series_key: &str,
    obs_if_name: Option<&str>,
) -> bool {
    if rule_series_key == "*" {
        return true;
    }
    if let Some(expected_if_name) = rule_series_key.strip_prefix("ifName=") {
        return obs_if_name == Some(expected_if_name);
    }
    rule_series_key == obs_series_key
}

#[derive(Debug)]
struct AlertRule {
    id: Uuid,
    name: String,
    metric_name: String,
    series_key: String,
    comparison: String,
    warning_threshold: Option<f64>,
    critical_threshold: Option<f64>,
    consecutive_failures: i32,
    recovery_successes: i32,
    cooldown_seconds: i32,
}

#[derive(Debug)]
struct AlertStateRow {
    rule_id: Uuid,
    series_key: String,
    state: String,
    consecutive_failures: i32,
    consecutive_successes: i32,
    last_notified_at: Option<DateTime<Utc>>,
}

pub async fn evaluate_metric(
    transaction: &mut Transaction<'_, Postgres>,
    device_id: Uuid,
    metric_name: &str,
    series_key: &str,
    metric_value: f64,
    observed_at: DateTime<Utc>,
) -> Result<Vec<JsonValue>, sqlx::Error> {
    let observation = [MetricObservation {
        metric_name,
        series_key,
        value: metric_value,
        if_name: None,
    }];
    evaluate_metrics_batch(transaction, device_id, &observation, observed_at).await
}

pub async fn evaluate_metrics_batch(
    transaction: &mut Transaction<'_, Postgres>,
    device_id: Uuid,
    observations: &[MetricObservation<'_>],
    observed_at: DateTime<Utc>,
) -> Result<Vec<JsonValue>, sqlx::Error> {
    if observations.is_empty() {
        return Ok(Vec::new());
    }

    let mut seen_names = HashSet::with_capacity(observations.len());
    let metric_names = observations
        .iter()
        .filter(|obs| seen_names.insert(obs.metric_name))
        .map(|obs| obs.metric_name.to_owned())
        .collect::<Vec<_>>();

    let rules = sqlx::query_as!(
        AlertRule,
        r#"SELECT r.id, r.name, r.metric_name, COALESCE(r.series_key, '') AS "series_key!",
                  r.comparison, r.warning_threshold, r.critical_threshold,
                  r.consecutive_failures, r.recovery_successes, r.cooldown_seconds
           FROM alert_rules AS r
           JOIN devices AS d ON d.id = $2
           WHERE r.is_enabled = TRUE
             AND r.deleted_at IS NULL
             AND r.metric_name = ANY($1::text[])
             AND (NOT (r.device_selector ? 'group_name')
                  OR d.group_name = r.device_selector->>'group_name')
             AND (NOT (r.device_selector ? 'device_type')
                  OR d.device_type = r.device_selector->>'device_type')
             AND (NOT (r.device_selector ? 'device_ids')
                  OR r.device_selector->'device_ids' ? d.id::text)
           ORDER BY r.id"#,
        &metric_names,
        device_id
    )
    .fetch_all(&mut **transaction)
    .await?;

    if rules.is_empty() {
        return Ok(Vec::new());
    }

    let mut rules_by_metric: HashMap<&str, Vec<&AlertRule>> = HashMap::new();
    for rule in &rules {
        rules_by_metric
            .entry(rule.metric_name.as_str())
            .or_default()
            .push(rule);
    }

    let mut matched = Vec::new();
    let mut matched_rule_ids = Vec::new();
    let mut seen_rule_ids = HashSet::new();
    for obs in observations {
        if let Some(metric_rules) = rules_by_metric.get(obs.metric_name) {
            for &rule in metric_rules {
                if rule_matches_series(&rule.series_key, obs.series_key, obs.if_name) {
                    matched.push((rule, *obs));
                    if seen_rule_ids.insert(rule.id) {
                        matched_rule_ids.push(rule.id);
                    }
                }
            }
        }
    }

    if matched.is_empty() {
        return Ok(Vec::new());
    }

    let existing_rows = sqlx::query_as!(
        AlertStateRow,
        r#"SELECT rule_id, series_key, state, consecutive_failures, consecutive_successes,
                  last_notified_at
           FROM alerts
           WHERE device_id = $1 AND rule_id = ANY($2::uuid[])
           ORDER BY rule_id, series_key
           FOR UPDATE"#,
        device_id,
        &matched_rule_ids
    )
    .fetch_all(&mut **transaction)
    .await?;

    let mut state_by_key: HashMap<(Uuid, String), AlertStateRow> = existing_rows
        .into_iter()
        .map(|row| ((row.rule_id, row.series_key.clone()), row))
        .collect();

    let mut events = Vec::new();
    for (rule, obs) in matched {
        let state_key = (rule.id, obs.series_key.to_owned());
        let previous = state_by_key.get(&state_key);
        let previous_state = previous.map(|row| row.state.as_str()).unwrap_or("ok");
        let failures = previous.map(|row| row.consecutive_failures).unwrap_or(0);
        let successes = previous.map(|row| row.consecutive_successes).unwrap_or(0);
        let last_notified_at = previous.and_then(|row| row.last_notified_at);

        let target_state = threshold_state(
            &rule.comparison,
            obs.value,
            rule.warning_threshold,
            rule.critical_threshold,
        );
        let progress = advance_state(
            previous_state,
            failures,
            successes,
            target_state,
            rule.consecutive_failures,
            rule.recovery_successes,
        );
        let next_state = progress.state.as_str();
        let next_failures = progress.consecutive_failures;
        let next_successes = progress.consecutive_successes;

        let alert_id = sqlx::query!(
            r#"INSERT INTO alerts (
                   rule_id, device_id, series_key, state, consecutive_failures, consecutive_successes,
                   current_value, last_evaluated_at, state_changed_at, opened_at, resolved_at
               ) VALUES (
                   $1, $2, $3, $4, $5, $6, $7, $8::timestamptz, $8::timestamptz,
                   CASE WHEN $4 IN ('warning', 'critical') THEN $8::timestamptz ELSE NULL END,
                   CASE WHEN $4 = 'resolved' THEN $8::timestamptz ELSE NULL END
               )
               ON CONFLICT (rule_id, device_id, series_key) DO UPDATE SET
                   state = EXCLUDED.state,
                   consecutive_failures = EXCLUDED.consecutive_failures,
                   consecutive_successes = EXCLUDED.consecutive_successes,
                   current_value = EXCLUDED.current_value,
                   last_evaluated_at = EXCLUDED.last_evaluated_at,
                   state_changed_at = CASE
                       WHEN alerts.state IS DISTINCT FROM EXCLUDED.state
                       THEN EXCLUDED.state_changed_at ELSE alerts.state_changed_at END,
                   opened_at = CASE
                       WHEN EXCLUDED.state IN ('warning', 'critical')
                            AND alerts.state NOT IN ('warning', 'critical')
                       THEN EXCLUDED.opened_at
                       WHEN EXCLUDED.state IN ('warning', 'critical')
                       THEN COALESCE(alerts.opened_at, EXCLUDED.opened_at)
                       ELSE alerts.opened_at END,
                   resolved_at = CASE
                       WHEN EXCLUDED.state = 'resolved' AND alerts.state <> 'resolved'
                       THEN EXCLUDED.resolved_at
                       WHEN EXCLUDED.state IN ('warning', 'critical') THEN NULL
                       ELSE alerts.resolved_at END,
                   updated_at = now()
               RETURNING id"#,
            rule.id,
            device_id,
            obs.series_key,
            next_state,
            next_failures,
            next_successes,
            obs.value,
            observed_at
        )
        .fetch_one(&mut **transaction)
        .await?
        .id;

        let mut next_last_notified_at = last_notified_at;
        if previous_state != next_state {
            let event_id = sqlx::query!(
                r#"INSERT INTO alert_events
                       (alert_id, from_state, to_state, metric_value, details, occurred_at)
                   VALUES ($1, $2, $3, $4, $5, $6)
                   RETURNING id"#,
                alert_id,
                previous_state,
                next_state,
                obs.value,
                json!({"rule_name": rule.name, "metric_name": obs.metric_name, "series_key": obs.series_key, "comparison": rule.comparison}),
                observed_at
            )
            .fetch_one(&mut **transaction)
            .await?
            .id;

            if should_queue_notification(
                previous_state,
                next_state,
                rule.cooldown_seconds,
                last_notified_at,
                observed_at,
            ) {
                let queued = sqlx::query!(
                    r#"INSERT INTO notification_outbox (alert_event_id, endpoint_id)
                       SELECT $1, relation.endpoint_id
                       FROM alert_rule_endpoints AS relation
                       JOIN webhook_endpoints AS endpoint ON endpoint.id = relation.endpoint_id
                       WHERE relation.rule_id = $2
                         AND endpoint.is_enabled = TRUE
                         AND endpoint.deleted_at IS NULL
                       ON CONFLICT (alert_event_id, endpoint_id) DO NOTHING"#,
                    event_id,
                    rule.id
                )
                .execute(&mut **transaction)
                .await?;
                if queued.rows_affected() > 0 && should_update_last_notified_at(next_state) {
                    sqlx::query!(
                        "UPDATE alerts SET last_notified_at = $2, updated_at = now() WHERE id = $1",
                        alert_id,
                        observed_at
                    )
                    .execute(&mut **transaction)
                    .await?;
                    next_last_notified_at = Some(observed_at);
                }
            }

            events.push(json!({
                "type": "alert.transition",
                "occurred_at": observed_at,
                "data": {
                    "alert_id": alert_id,
                    "rule_id": rule.id,
                    "device_id": device_id,
                    "rule_name": rule.name,
                    "metric_name": obs.metric_name,
                    "series_key": obs.series_key,
                    "metric_value": obs.value,
                    "from_state": previous_state,
                    "to_state": next_state
                }
            }));
        }

        state_by_key.insert(
            state_key,
            AlertStateRow {
                rule_id: rule.id,
                series_key: obs.series_key.to_owned(),
                state: next_state.to_owned(),
                consecutive_failures: next_failures,
                consecutive_successes: next_successes,
                last_notified_at: next_last_notified_at,
            },
        );
    }

    Ok(events)
}

#[derive(Debug)]
struct StaleOpenAlert {
    id: Uuid,
    device_id: Uuid,
    series_key: String,
    state: String,
    current_value: Option<f64>,
}

pub(crate) struct StaleAlertContext<'a> {
    pub(crate) rule_id: Uuid,
    pub(crate) rule_name: &'a str,
    pub(crate) metric_name: &'a str,
    pub(crate) reason: &'a str,
    pub(crate) resolved_at: DateTime<Utc>,
}

pub(crate) async fn resolve_open_alerts_for_rule(
    transaction: &mut Transaction<'_, Postgres>,
    context: &StaleAlertContext<'_>,
) -> Result<Vec<JsonValue>, sqlx::Error> {
    let open_alerts = sqlx::query_as!(
        StaleOpenAlert,
        r#"SELECT id, device_id, series_key, state, current_value
           FROM alerts
           WHERE rule_id = $1 AND state IN ('warning', 'critical')
           ORDER BY id
           FOR UPDATE"#,
        context.rule_id
    )
    .fetch_all(&mut **transaction)
    .await?;

    resolve_stale_alerts(transaction, context, open_alerts).await
}

pub(crate) async fn resolve_unmatched_open_alerts_for_rule(
    transaction: &mut Transaction<'_, Postgres>,
    context: &StaleAlertContext<'_>,
    series_key: Option<&str>,
    device_selector: &JsonValue,
) -> Result<Vec<JsonValue>, sqlx::Error> {
    let expected_series_key = series_key.unwrap_or("");
    let match_any_series = expected_series_key == "*" || expected_series_key.starts_with("ifName=");
    let open_alerts = sqlx::query_as!(
        StaleOpenAlert,
        r#"SELECT a.id, a.device_id, a.series_key, a.state, a.current_value
           FROM alerts AS a
           JOIN devices AS d ON d.id = a.device_id
           WHERE a.rule_id = $1
             AND a.state IN ('warning', 'critical')
             AND (
                 (NOT $4 AND a.series_key <> $2)
                 OR NOT (
                     d.is_enabled = TRUE
                     AND d.deleted_at IS NULL
                     AND (NOT ($3::jsonb ? 'group_name')
                          OR d.group_name IS NOT DISTINCT FROM ($3::jsonb->>'group_name'))
                     AND (NOT ($3::jsonb ? 'device_type')
                          OR d.device_type IS NOT DISTINCT FROM ($3::jsonb->>'device_type'))
                     AND (NOT ($3::jsonb ? 'device_ids')
                          OR COALESCE(($3::jsonb->'device_ids') ? d.id::text, FALSE))
                 )
             )
           ORDER BY a.id
           FOR UPDATE OF a"#,
        context.rule_id,
        expected_series_key,
        device_selector,
        match_any_series
    )
    .fetch_all(&mut **transaction)
    .await?;

    resolve_stale_alerts(transaction, context, open_alerts).await
}

async fn resolve_stale_alerts(
    transaction: &mut Transaction<'_, Postgres>,
    context: &StaleAlertContext<'_>,
    open_alerts: Vec<StaleOpenAlert>,
) -> Result<Vec<JsonValue>, sqlx::Error> {
    let mut events = Vec::with_capacity(open_alerts.len());
    for alert in open_alerts {
        sqlx::query!(
            r#"UPDATE alerts
               SET state = 'resolved',
                   consecutive_failures = 0,
                   consecutive_successes = 0,
                   state_changed_at = $2,
                   resolved_at = $2,
                   updated_at = now()
               WHERE id = $1"#,
            alert.id,
            context.resolved_at
        )
        .execute(&mut **transaction)
        .await?;

        sqlx::query!(
            r#"INSERT INTO alert_events
                   (alert_id, from_state, to_state, metric_value, details, occurred_at)
               VALUES ($1, $2, 'resolved', $3, $4, $5)"#,
            alert.id,
            alert.state,
            alert.current_value,
            json!({
                "rule_name": context.rule_name,
                "metric_name": context.metric_name,
                "series_key": alert.series_key,
                "reason": context.reason
            }),
            context.resolved_at
        )
        .execute(&mut **transaction)
        .await?;

        events.push(json!({
            "type": "alert.transition",
            "occurred_at": context.resolved_at,
            "data": {
                "alert_id": alert.id,
                "rule_id": context.rule_id,
                "device_id": alert.device_id,
                "rule_name": context.rule_name,
                "metric_name": context.metric_name,
                "series_key": alert.series_key,
                "metric_value": alert.current_value,
                "from_state": alert.state,
                "to_state": "resolved",
                "reason": context.reason
            }
        }));
    }
    Ok(events)
}

pub(crate) fn threshold_state(
    comparison: &str,
    value: f64,
    warning: Option<f64>,
    critical: Option<f64>,
) -> Option<&'static str> {
    if comparison == "unreachable" {
        return (value <= 0.0).then_some("critical");
    }

    let critical = critical?;
    let critical_breached = match comparison {
        "gt" => value > critical,
        "gte" => value >= critical,
        "lt" => value < critical,
        "lte" => value <= critical,
        _ => false,
    };
    if critical_breached {
        return Some("critical");
    }

    let warning = warning?;
    let warning_breached = match comparison {
        "gt" => value > warning,
        "gte" => value >= warning,
        "lt" => value < warning,
        "lte" => value <= warning,
        _ => false,
    };
    warning_breached.then_some("warning")
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct AlertProgress {
    pub(crate) state: String,
    pub(crate) consecutive_failures: i32,
    pub(crate) consecutive_successes: i32,
}

/// Advances alert state with hysteresis:
/// - Closed states (`ok`, `resolved`) require `consecutive_failures` consecutive breaching samples
///   to open into `warning` or `critical`.
/// - Open states (`warning`, `critical`) escalate monotonically (`warning` -> `critical`) without
///   oscillating back down on `warning` samples, and require `recovery_successes` consecutive
///   healthy (`None`) samples to transition to `resolved`.
pub(crate) fn advance_state(
    previous_state: &str,
    failures: i32,
    successes: i32,
    target_state: Option<&str>,
    consecutive_failures: i32,
    recovery_successes: i32,
) -> AlertProgress {
    let is_open = matches!(previous_state, "warning" | "critical");
    let (state, next_failures, next_successes) = match target_state {
        Some(target) => {
            if is_open {
                let state = if previous_state == "critical" || target == "critical" {
                    "critical"
                } else {
                    "warning"
                };
                (state, consecutive_failures, 0)
            } else {
                let next_failures = failures.saturating_add(1).min(consecutive_failures);
                let state = if next_failures >= consecutive_failures {
                    target
                } else {
                    previous_state
                };
                (state, next_failures, 0)
            }
        }
        None => {
            let next_successes = successes.saturating_add(1).min(recovery_successes);
            if is_open {
                if next_successes >= recovery_successes {
                    ("resolved", 0, next_successes)
                } else {
                    (previous_state, consecutive_failures, next_successes)
                }
            } else {
                (previous_state, 0, next_successes)
            }
        }
    };
    AlertProgress {
        state: state.to_owned(),
        consecutive_failures: next_failures,
        consecutive_successes: next_successes,
    }
}

pub(crate) fn should_queue_notification(
    from_state: &str,
    to_state: &str,
    cooldown_seconds: i32,
    last_notified_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> bool {
    if to_state == "resolved" || (from_state == "warning" && to_state == "critical") {
        return true;
    }
    last_notified_at.is_none_or(|last| {
        now.signed_duration_since(last).num_seconds() >= i64::from(cooldown_seconds)
    })
}

pub(crate) fn should_update_last_notified_at(to_state: &str) -> bool {
    to_state != "resolved"
}

#[cfg(test)]
mod tests {
    use chrono::{Duration, TimeZone, Utc};

    use super::{
        advance_state, rule_matches_series, should_queue_notification,
        should_update_last_notified_at, threshold_state,
    };

    #[test]
    fn matches_exact_wildcard_and_if_name_series_rules() {
        assert!(rule_matches_series("", "", None));
        assert!(rule_matches_series("port=443", "port=443", None));
        assert!(!rule_matches_series("port=443", "port=80", None));
        assert!(rule_matches_series("*", "port=443", None));
        assert!(rule_matches_series("*", "ifIndex=7", Some("eth0")));
        assert!(rule_matches_series(
            "ifName=eth0",
            "ifIndex=7",
            Some("eth0")
        ));
        assert!(rule_matches_series(
            "ifName=eth0",
            "ifIndex=19",
            Some("eth0")
        ));
        assert!(!rule_matches_series(
            "ifName=eth0",
            "ifIndex=7",
            Some("eth1")
        ));
        assert!(!rule_matches_series("ifName=eth0", "ifIndex=7", None));
    }

    #[test]
    fn classifies_numeric_warning_and_critical_breaches() {
        assert_eq!(threshold_state("gt", 5.0, Some(5.0), Some(10.0)), None);
        assert_eq!(
            threshold_state("gt", 6.0, Some(5.0), Some(10.0)),
            Some("warning")
        );
        assert_eq!(
            threshold_state("gte", 10.0, Some(5.0), Some(10.0)),
            Some("critical")
        );
        assert_eq!(
            threshold_state("lt", 4.0, Some(5.0), Some(1.0)),
            Some("warning")
        );
        assert_eq!(
            threshold_state("lte", 1.0, Some(5.0), Some(1.0)),
            Some("critical")
        );
    }

    #[test]
    fn unreachable_rules_are_critical_only_when_the_probe_is_down() {
        assert_eq!(
            threshold_state("unreachable", 0.0, None, None),
            Some("critical")
        );
        assert_eq!(threshold_state("unreachable", 1.0, None, None), None);
    }

    #[test]
    fn advances_failures_escalation_and_recovery_with_live_counters() {
        let first_failure = advance_state("ok", 0, 0, Some("warning"), 2, 2);
        assert_eq!(first_failure.state, "ok");
        assert_eq!(first_failure.consecutive_failures, 1);

        let warning = advance_state(
            &first_failure.state,
            first_failure.consecutive_failures,
            first_failure.consecutive_successes,
            Some("warning"),
            2,
            2,
        );
        assert_eq!(warning.state, "warning");
        assert_eq!(warning.consecutive_failures, 2);

        let critical = advance_state(&warning.state, 2, 0, Some("critical"), 2, 2);
        assert_eq!(critical.state, "critical");

        let partial_recovery = advance_state(&critical.state, 2, 0, None, 2, 2);
        assert_eq!(partial_recovery.state, "critical");
        assert_eq!(partial_recovery.consecutive_successes, 1);
        assert_eq!(partial_recovery.consecutive_failures, 2);

        let recovery = advance_state(
            &partial_recovery.state,
            partial_recovery.consecutive_failures,
            partial_recovery.consecutive_successes,
            None,
            2,
            2,
        );
        assert_eq!(recovery.state, "resolved");
        assert_eq!(recovery.consecutive_failures, 0);
        assert_eq!(recovery.consecutive_successes, 2);
    }

    #[test]
    fn prevents_critical_to_warning_flapping_and_keeps_escalation_consistent() {
        // Warning sample while critical does not de-escalate or advance recovery.
        let still_critical = advance_state("critical", 2, 1, Some("warning"), 2, 2);
        assert_eq!(still_critical.state, "critical");
        assert_eq!(still_critical.consecutive_failures, 2);
        assert_eq!(still_critical.consecutive_successes, 0);

        // Partial recovery while warning does not block immediate escalation to critical.
        let partial = advance_state("warning", 2, 0, None, 2, 2);
        assert_eq!(partial.state, "warning");
        assert_eq!(partial.consecutive_failures, 2);
        assert_eq!(partial.consecutive_successes, 1);

        let escalated = advance_state(
            &partial.state,
            partial.consecutive_failures,
            partial.consecutive_successes,
            Some("critical"),
            2,
            2,
        );
        assert_eq!(escalated.state, "critical");
        assert_eq!(escalated.consecutive_failures, 2);
        assert_eq!(escalated.consecutive_successes, 0);

        // Re-opening after resolved requires consecutive_failures again.
        let first_reopen = advance_state("resolved", 0, 2, Some("warning"), 2, 2);
        assert_eq!(first_reopen.state, "resolved");
        assert_eq!(first_reopen.consecutive_failures, 1);
        let reopened = advance_state("resolved", 1, 0, Some("warning"), 2, 2);
        assert_eq!(reopened.state, "warning");
        assert_eq!(reopened.consecutive_failures, 2);
    }

    #[test]
    fn cooldown_suppresses_repeat_open_notifications_but_not_escalation_or_recovery() {
        let now = Utc
            .timestamp_opt(1_000, 0)
            .single()
            .unwrap_or_else(Utc::now);
        let last = now - Duration::seconds(10);
        assert!(!should_queue_notification(
            "resolved",
            "warning",
            300,
            Some(last),
            now
        ));
        assert!(should_queue_notification(
            "warning",
            "critical",
            300,
            Some(last),
            now
        ));
        assert!(should_queue_notification(
            "critical",
            "resolved",
            300,
            Some(last),
            now
        ));
        assert!(should_queue_notification(
            "resolved",
            "warning",
            300,
            Some(last),
            last + Duration::seconds(300)
        ));
        assert!(should_update_last_notified_at("warning"));
        assert!(should_update_last_notified_at("critical"));
        assert!(!should_update_last_notified_at("resolved"));
    }
}
