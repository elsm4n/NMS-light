use std::env;

use chrono::{Duration, Utc};
use rust_nms::{
    config::DataRetentionConfig,
    db::{PruningStats, apply_data_retention_policies, run_data_retention_pruning},
};
use sqlx::{PgPool, postgres::PgPoolOptions};
use uuid::Uuid;

async fn policy_job_id_and_interval(
    pool: &PgPool,
    proc_name: &str,
    config_key: &str,
) -> anyhow::Result<Option<(i32, Option<String>)>> {
    let row: Option<(i32, Option<String>)> = sqlx::query_as(
        "SELECT job_id, config->>$2
         FROM timescaledb_information.jobs
         WHERE hypertable_schema = 'public'
           AND hypertable_name = 'metrics'
           AND proc_name = $1
         LIMIT 1",
    )
    .bind(proc_name)
    .bind(config_key)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

#[tokio::test]
#[ignore = "memerlukan database PostgreSQL 17 + TimescaleDB khusus (bersih) yang akan dimigrasikan"]
async fn retention_and_compression_policies_are_opt_in_idempotent_and_safe() -> anyhow::Result<()> {
    let database_url = env::var("NMS_RETENTION_TEST_DATABASE_URL")?;
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url)
        .await?;
    sqlx::migrate!("./migrations").run(&pool).await?;

    let now = Utc::now();
    let old_ts = now - Duration::days(45);
    let recent_ts = now - Duration::days(5);

    // Seed baseline inventory, metric, alert, webhook endpoint, alert events, and outbox rows.
    let device_id: Uuid = sqlx::query_scalar(
        "INSERT INTO devices (ip_address, hostname, device_type)
         VALUES ('192.0.2.50'::inet, 'retention-test-switch', 'switch')
         RETURNING id",
    )
    .fetch_one(&pool)
    .await?;

    sqlx::query(
        "INSERT INTO metrics (observed_at, device_id, metric_name, series_key, value, unit)
         VALUES ($1, $2, 'icmp_latency_ms', '', 4.2, 'ms')",
    )
    .bind(old_ts)
    .bind(device_id)
    .execute(&pool)
    .await?;

    let rule_id: Uuid = sqlx::query_scalar(
        "INSERT INTO alert_rules (name, metric_name, comparison, critical_threshold)
         VALUES ('High latency', 'icmp_latency_ms', 'gt', 100.0)
         RETURNING id",
    )
    .fetch_one(&pool)
    .await?;

    let alert_id: Uuid = sqlx::query_scalar(
        "INSERT INTO alerts (rule_id, device_id, state)
         VALUES ($1, $2, 'critical')
         RETURNING id",
    )
    .bind(rule_id)
    .bind(device_id)
    .fetch_one(&pool)
    .await?;

    let endpoint_id: Uuid = sqlx::query_scalar(
        "INSERT INTO webhook_endpoints (name, provider, config_ciphertext)
         VALUES ('Ops Webhook', 'generic', $1)
         RETURNING id",
    )
    .bind(vec![1_u8, 2, 3, 4])
    .fetch_one(&pool)
    .await?;

    let insert_event = |ts: chrono::DateTime<Utc>| {
        let pool = pool.clone();
        async move {
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO alert_events (alert_id, from_state, to_state, metric_value, occurred_at)
                 VALUES ($1, 'ok', 'critical', 150.0, $2)
                 RETURNING id",
            )
            .bind(alert_id)
            .bind(ts)
            .fetch_one(&pool)
            .await?;
            Ok::<Uuid, sqlx::Error>(id)
        }
    };

    let old_delivered_event = insert_event(old_ts).await?;
    let old_dead_letter_event = insert_event(old_ts).await?;
    let recent_delivered_event = insert_event(recent_ts).await?;
    let old_pending_event = insert_event(old_ts).await?;
    let old_delivering_event = insert_event(old_ts).await?;
    let old_failed_event = insert_event(old_ts).await?;
    let old_unreferenced_event = insert_event(old_ts).await?;

    let insert_outbox = |event_id: Uuid,
                         status: &'static str,
                         delivered_at: Option<chrono::DateTime<Utc>>,
                         updated_at: chrono::DateTime<Utc>| {
        let pool = pool.clone();
        async move {
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO notification_outbox (
                     alert_event_id, endpoint_id, status, delivered_at, created_at, updated_at
                 )
                 VALUES ($1, $2, $3, $4, $5, $5)
                 RETURNING id",
            )
            .bind(event_id)
            .bind(endpoint_id)
            .bind(status)
            .bind(delivered_at)
            .bind(updated_at)
            .fetch_one(&pool)
            .await?;
            Ok::<Uuid, sqlx::Error>(id)
        }
    };

    let old_delivered_outbox =
        insert_outbox(old_delivered_event, "delivered", Some(old_ts), old_ts).await?;
    let old_dead_letter_outbox =
        insert_outbox(old_dead_letter_event, "dead_letter", None, old_ts).await?;
    let recent_delivered_outbox = insert_outbox(
        recent_delivered_event,
        "delivered",
        Some(recent_ts),
        recent_ts,
    )
    .await?;
    let old_pending_outbox = insert_outbox(old_pending_event, "pending", None, old_ts).await?;
    let old_delivering_outbox =
        insert_outbox(old_delivering_event, "delivering", None, old_ts).await?;
    let old_failed_outbox = insert_outbox(old_failed_event, "failed", None, old_ts).await?;

    // 1. Default opt-out behavior: no policies created, zero rows deleted.
    let default_cfg = DataRetentionConfig::default();
    apply_data_retention_policies(&pool, &default_cfg).await?;

    let compression_enabled: bool = sqlx::query_scalar(
        "SELECT compression_enabled
         FROM timescaledb_information.hypertables
         WHERE hypertable_schema = 'public' AND hypertable_name = 'metrics'",
    )
    .fetch_one(&pool)
    .await?;
    assert!(!compression_enabled);
    assert!(
        policy_job_id_and_interval(&pool, "policy_compression", "compress_after")
            .await?
            .is_none()
    );
    assert!(
        policy_job_id_and_interval(&pool, "policy_retention", "drop_after")
            .await?
            .is_none()
    );

    let default_stats = run_data_retention_pruning(&pool, &default_cfg, now).await?;
    assert_eq!(default_stats, PruningStats::default());

    let metrics_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM metrics")
        .fetch_one(&pool)
        .await?;
    let events_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alert_events")
        .fetch_one(&pool)
        .await?;
    let outbox_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM notification_outbox")
        .fetch_one(&pool)
        .await?;
    assert_eq!(metrics_count, 1);
    assert_eq!(events_count, 7);
    assert_eq!(outbox_count, 6);

    // 2. Opt-in compression (7d) + retention (90d) is applied and idempotent across restarts.
    let active_cfg = DataRetentionConfig {
        metrics_compress_after_days: Some(7),
        metrics_retention_days: Some(90),
        outbox_retention_days: Some(30),
        alert_events_retention_days: Some(30),
    };
    apply_data_retention_policies(&pool, &active_cfg).await?;

    let compression_enabled: bool = sqlx::query_scalar(
        "SELECT compression_enabled
         FROM timescaledb_information.hypertables
         WHERE hypertable_schema = 'public' AND hypertable_name = 'metrics'",
    )
    .fetch_one(&pool)
    .await?;
    assert!(compression_enabled);

    let segmentby_cols: Vec<String> = sqlx::query_scalar(
        "SELECT attname::text
         FROM timescaledb_information.compression_settings
         WHERE hypertable_schema = 'public'
           AND hypertable_name = 'metrics'
           AND segmentby_column_index IS NOT NULL
         ORDER BY segmentby_column_index",
    )
    .fetch_all(&pool)
    .await?;
    assert_eq!(
        segmentby_cols,
        vec!["device_id", "metric_name", "series_key"]
    );

    let (compress_job_id, compress_after) =
        policy_job_id_and_interval(&pool, "policy_compression", "compress_after")
            .await?
            .expect("compression policy job must exist");
    let (retention_job_id, drop_after) =
        policy_job_id_and_interval(&pool, "policy_retention", "drop_after")
            .await?
            .expect("retention policy job must exist");
    assert_eq!(compress_after.as_deref(), Some("7 days"));
    assert_eq!(drop_after.as_deref(), Some("90 days"));

    // Repeated startup with the same config must be a clean idempotent no-op.
    apply_data_retention_policies(&pool, &active_cfg).await?;
    assert_eq!(
        policy_job_id_and_interval(&pool, "policy_compression", "compress_after").await?,
        Some((compress_job_id, Some("7 days".to_owned())))
    );
    assert_eq!(
        policy_job_id_and_interval(&pool, "policy_retention", "drop_after").await?,
        Some((retention_job_id, Some("90 days".to_owned())))
    );

    // Updating intervals replaces policies cleanly.
    let updated_cfg = DataRetentionConfig {
        metrics_compress_after_days: Some(14),
        metrics_retention_days: Some(60),
        ..Default::default()
    };
    apply_data_retention_policies(&pool, &updated_cfg).await?;
    assert_eq!(
        policy_job_id_and_interval(&pool, "policy_compression", "compress_after")
            .await?
            .and_then(|(_, interval)| interval),
        Some("14 days".to_owned())
    );
    assert_eq!(
        policy_job_id_and_interval(&pool, "policy_retention", "drop_after")
            .await?
            .and_then(|(_, interval)| interval),
        Some("60 days".to_owned())
    );

    // Unset config leaves previously applied TimescaleDB policies untouched.
    apply_data_retention_policies(&pool, &DataRetentionConfig::default()).await?;
    assert!(
        policy_job_id_and_interval(&pool, "policy_compression", "compress_after")
            .await?
            .is_some()
    );
    assert!(
        policy_job_id_and_interval(&pool, "policy_retention", "drop_after")
            .await?
            .is_some()
    );

    // Explicit 0 removes both policies idempotently.
    let disabled_cfg = DataRetentionConfig {
        metrics_compress_after_days: Some(0),
        metrics_retention_days: Some(0),
        outbox_retention_days: Some(0),
        alert_events_retention_days: Some(0),
    };
    apply_data_retention_policies(&pool, &disabled_cfg).await?;
    apply_data_retention_policies(&pool, &disabled_cfg).await?;
    assert!(
        policy_job_id_and_interval(&pool, "policy_compression", "compress_after")
            .await?
            .is_none()
    );
    assert!(
        policy_job_id_and_interval(&pool, "policy_retention", "drop_after")
            .await?
            .is_none()
    );

    // 3. Safe outbox + alert_events pruning: only expired terminal outbox rows and
    // expired unreferenced alert_events are deleted.
    let stats = run_data_retention_pruning(&pool, &active_cfg, now).await?;
    assert_eq!(
        stats,
        PruningStats {
            outbox_deleted: 2,
            alert_events_deleted: 3,
        }
    );

    let remaining_outbox: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM notification_outbox ORDER BY id")
            .fetch_all(&pool)
            .await?;
    assert!(!remaining_outbox.contains(&old_delivered_outbox));
    assert!(!remaining_outbox.contains(&old_dead_letter_outbox));
    assert!(remaining_outbox.contains(&recent_delivered_outbox));
    assert!(remaining_outbox.contains(&old_pending_outbox));
    assert!(remaining_outbox.contains(&old_delivering_outbox));
    assert!(remaining_outbox.contains(&old_failed_outbox));
    assert_eq!(remaining_outbox.len(), 4);

    let remaining_events: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM alert_events ORDER BY id")
        .fetch_all(&pool)
        .await?;
    assert!(!remaining_events.contains(&old_delivered_event));
    assert!(!remaining_events.contains(&old_dead_letter_event));
    assert!(!remaining_events.contains(&old_unreferenced_event));
    assert!(remaining_events.contains(&recent_delivered_event));
    assert!(remaining_events.contains(&old_pending_event));
    assert!(remaining_events.contains(&old_delivering_event));
    assert!(remaining_events.contains(&old_failed_event));
    assert_eq!(remaining_events.len(), 4);

    // Second pruning pass immediately afterwards deletes nothing.
    let second_stats = run_data_retention_pruning(&pool, &active_cfg, now).await?;
    assert_eq!(second_stats, PruningStats::default());

    Ok(())
}
