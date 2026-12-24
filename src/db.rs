use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tokio_util::sync::CancellationToken;

use crate::{auth::hash_password_async, config::DataRetentionConfig};

const METRICS_CHUNK_MAINTENANCE_INTERVAL: Duration = Duration::from_secs(60 * 60);
const PRUNE_BATCH_SIZE: i64 = 10_000;
const PRUNE_MAX_BATCHES_PER_RUN: usize = 10;

const ENSURE_METRICS_CHUNKS_SQL: &str = r#"
-- TimescaleDB's documented manual chunk API (_timescaledb_functions.create_chunk) is used to
-- pre-create the active chunk and the immediate next chunk in a separate transaction, avoiding
-- concurrent chunk-creation deadlocks with polling transactions that lock devices before metrics.
-- Chunks are aligned to the Unix epoch (matching TimescaleDB's default timestamptz chunk origin)
-- and clamped against adjacent existing chunks so repeated calls are strictly idempotent.
WITH dimension AS (
    SELECT time_interval
    FROM timescaledb_information.dimensions
    WHERE hypertable_schema = 'public'
      AND hypertable_name = 'metrics'
      AND column_name = 'observed_at'
      AND dimension_type = 'Time'
), current_chunk AS (
    SELECT chunk.range_start, chunk.range_end
    FROM timescaledb_information.chunks AS chunk
    WHERE chunk.hypertable_schema = 'public'
      AND chunk.hypertable_name = 'metrics'
      AND chunk.range_start <= $1
      AND $1 < chunk.range_end
    ORDER BY chunk.range_start DESC
    LIMIT 1
), current_bounds AS (
    SELECT
        dimension.time_interval,
        current_chunk.range_start IS NOT NULL AS current_exists,
        COALESCE(
            current_chunk.range_start,
            GREATEST(
                time_bucket(
                    dimension.time_interval,
                    $1,
                    '1970-01-01 00:00:00+00'::timestamptz
                ),
                COALESCE(
                    (
                        SELECT MAX(prior_chunk.range_end)
                        FROM timescaledb_information.chunks AS prior_chunk
                        WHERE prior_chunk.hypertable_schema = 'public'
                          AND prior_chunk.hypertable_name = 'metrics'
                          AND prior_chunk.range_end > time_bucket(
                              dimension.time_interval,
                              $1,
                              '1970-01-01 00:00:00+00'::timestamptz
                          )
                          AND prior_chunk.range_end <= $1
                    ),
                    '-infinity'::timestamptz
                )
            )
        ) AS current_start,
        current_chunk.range_end AS existing_current_end
    FROM dimension
    LEFT JOIN current_chunk ON TRUE
), resolved_current AS (
    SELECT
        time_interval,
        current_exists,
        current_start,
        COALESCE(
            existing_current_end,
            LEAST(
                current_start + time_interval,
                COALESCE(
                    (
                        SELECT MIN(later_chunk.range_start)
                        FROM timescaledb_information.chunks AS later_chunk
                        WHERE later_chunk.hypertable_schema = 'public'
                          AND later_chunk.hypertable_name = 'metrics'
                          AND later_chunk.range_start > $1
                          AND later_chunk.range_start < current_start + time_interval
                    ),
                    'infinity'::timestamptz
                )
            )
        ) AS current_end
    FROM current_bounds
), desired_windows AS (
    SELECT
        current_start AS chunk_start,
        current_end AS chunk_end,
        current_exists AS already_exists
    FROM resolved_current
    UNION ALL
    SELECT
        resolved_current.current_end AS chunk_start,
        LEAST(
            resolved_current.current_end + resolved_current.time_interval,
            COALESCE(
                (
                    SELECT MIN(later_chunk.range_start)
                    FROM timescaledb_information.chunks AS later_chunk
                    WHERE later_chunk.hypertable_schema = 'public'
                      AND later_chunk.hypertable_name = 'metrics'
                      AND later_chunk.range_start > resolved_current.current_end
                      AND later_chunk.range_start
                          < resolved_current.current_end + resolved_current.time_interval
                ),
                'infinity'::timestamptz
            )
        ) AS chunk_end,
        EXISTS (
            SELECT 1
            FROM timescaledb_information.chunks AS next_chunk
            WHERE next_chunk.hypertable_schema = 'public'
              AND next_chunk.hypertable_name = 'metrics'
              AND next_chunk.range_start <= resolved_current.current_end
              AND resolved_current.current_end < next_chunk.range_end
        ) AS already_exists
    FROM resolved_current
), missing_windows AS (
    SELECT chunk_start, chunk_end
    FROM desired_windows
    WHERE NOT already_exists
), created_chunks AS (
    SELECT created_chunk.created
    FROM missing_windows
    CROSS JOIN LATERAL _timescaledb_functions.create_chunk(
        'public.metrics'::regclass,
        jsonb_build_object(
            'observed_at',
            jsonb_build_array(
                (extract(epoch FROM missing_windows.chunk_start) * 1000000)::bigint,
                (extract(epoch FROM missing_windows.chunk_end) * 1000000)::bigint
            )
        )
    ) AS created_chunk
)
SELECT
    (SELECT count(*)::bigint FROM dimension) AS dimension_count,
    (SELECT count(*) FILTER (WHERE created)::bigint FROM created_chunks) AS created_count;
"#;

pub async fn connect_and_migrate(database_url: &str) -> anyhow::Result<PgPool> {
    connect_and_migrate_with_max_connections(database_url, 40).await
}

pub async fn connect_and_migrate_with_max_connections(
    database_url: &str,
    max_connections: u32,
) -> anyhow::Result<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(max_connections.max(1))
        .acquire_timeout(Duration::from_secs(10))
        .connect(database_url)
        .await?;

    sqlx::migrate!("./migrations").run(&pool).await?;
    ensure_metrics_chunks_at(&pool, Utc::now()).await?;
    Ok(pool)
}

pub async fn ensure_metrics_chunks_at(
    pool: &PgPool,
    reference_time: DateTime<Utc>,
) -> anyhow::Result<()> {
    let (dimension_count, created_count): (i64, i64) = sqlx::query_as(ENSURE_METRICS_CHUNKS_SQL)
        .bind(reference_time)
        .fetch_one(pool)
        .await?;
    anyhow::ensure!(
        dimension_count == 1,
        "metrics hypertable must have one time dimension"
    );
    if created_count > 0 {
        tracing::info!(
            created_chunks = created_count,
            "pre-created metrics hypertable chunks"
        );
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PruningStats {
    pub outbox_deleted: u64,
    pub alert_events_deleted: u64,
}

pub async fn apply_data_retention_policies(
    pool: &PgPool,
    config: &DataRetentionConfig,
) -> anyhow::Result<()> {
    config.validate()?;

    match config.metrics_compress_after_days {
        None => {}
        Some(0) => {
            sqlx::query("SELECT remove_compression_policy('public.metrics', if_exists => TRUE)")
                .execute(pool)
                .await?;
            tracing::info!("metrics compression policy removed (disabled)");
        }
        Some(days) => {
            ensure_metrics_compression_policy(pool, days).await?;
            tracing::info!(
                compress_after_days = days,
                "metrics compression policy active"
            );
        }
    }

    match config.metrics_retention_days {
        None => {}
        Some(0) => {
            sqlx::query("SELECT remove_retention_policy('public.metrics', if_exists => TRUE)")
                .execute(pool)
                .await?;
            tracing::info!("metrics retention policy removed (disabled)");
        }
        Some(days) => {
            ensure_metrics_retention_policy(pool, days).await?;
            tracing::info!(retention_days = days, "metrics retention policy active");
        }
    }

    tracing::info!(
        metrics_compress_after_days = ?config.metrics_compress_after_days,
        metrics_retention_days = ?config.metrics_retention_days,
        outbox_retention_days = ?config.outbox_retention_days,
        alert_events_retention_days = ?config.alert_events_retention_days,
        "data retention configuration applied"
    );

    Ok(())
}

async fn ensure_metrics_compression_policy(pool: &PgPool, days: u32) -> anyhow::Result<()> {
    let compression_enabled: Option<bool> = sqlx::query_scalar(
        "SELECT compression_enabled
         FROM timescaledb_information.hypertables
         WHERE hypertable_schema = 'public'
           AND hypertable_name = 'metrics'
         LIMIT 1",
    )
    .fetch_optional(pool)
    .await?;

    let compression_enabled = compression_enabled
        .ok_or_else(|| anyhow::anyhow!("public.metrics hypertable not found"))?;
    if !compression_enabled {
        sqlx::query(
            "ALTER TABLE public.metrics SET (
                timescaledb.compress,
                timescaledb.compress_segmentby = 'device_id, metric_name, series_key',
                timescaledb.compress_orderby = 'observed_at DESC'
            )",
        )
        .execute(pool)
        .await?;
    }

    let days_i32 = i32::try_from(days)?;
    let existing_match: Option<Option<bool>> = sqlx::query_scalar(
        "SELECT (config->>'compress_after')::interval = make_interval(days => $1)
         FROM timescaledb_information.jobs
         WHERE hypertable_schema = 'public'
           AND hypertable_name = 'metrics'
           AND proc_name = 'policy_compression'
         LIMIT 1",
    )
    .bind(days_i32)
    .fetch_optional(pool)
    .await?;

    if matches!(existing_match, Some(Some(true))) {
        return Ok(());
    }

    if existing_match.is_some() {
        sqlx::query("SELECT remove_compression_policy('public.metrics', if_exists => TRUE)")
            .execute(pool)
            .await?;
    }

    sqlx::query(
        "SELECT add_compression_policy(
            'public.metrics',
            make_interval(days => $1),
            if_not_exists => TRUE
        )",
    )
    .bind(days_i32)
    .execute(pool)
    .await?;

    Ok(())
}

async fn ensure_metrics_retention_policy(pool: &PgPool, days: u32) -> anyhow::Result<()> {
    let days_i32 = i32::try_from(days)?;
    let existing_match: Option<Option<bool>> = sqlx::query_scalar(
        "SELECT (config->>'drop_after')::interval = make_interval(days => $1)
         FROM timescaledb_information.jobs
         WHERE hypertable_schema = 'public'
           AND hypertable_name = 'metrics'
           AND proc_name = 'policy_retention'
         LIMIT 1",
    )
    .bind(days_i32)
    .fetch_optional(pool)
    .await?;

    if matches!(existing_match, Some(Some(true))) {
        return Ok(());
    }

    if existing_match.is_some() {
        sqlx::query("SELECT remove_retention_policy('public.metrics', if_exists => TRUE)")
            .execute(pool)
            .await?;
    }

    sqlx::query(
        "SELECT add_retention_policy(
            'public.metrics',
            make_interval(days => $1),
            if_not_exists => TRUE
        )",
    )
    .bind(days_i32)
    .execute(pool)
    .await?;

    Ok(())
}

pub async fn prune_notification_outbox(
    pool: &PgPool,
    retention_days: u32,
    now: DateTime<Utc>,
) -> Result<u64, sqlx::Error> {
    if retention_days == 0 {
        return Ok(0);
    }

    let cutoff = now - ChronoDuration::days(i64::from(retention_days));
    let mut total_deleted = 0_u64;

    for _ in 0..PRUNE_MAX_BATCHES_PER_RUN {
        let deleted = sqlx::query!(
            r#"
            WITH doomed AS (
                SELECT id
                FROM notification_outbox
                WHERE status IN ('delivered', 'dead_letter')
                  AND COALESCE(delivered_at, updated_at) < $1
                ORDER BY COALESCE(delivered_at, updated_at) ASC
                LIMIT $2
            )
            DELETE FROM notification_outbox AS o
            USING doomed
            WHERE o.id = doomed.id
            "#,
            cutoff,
            PRUNE_BATCH_SIZE
        )
        .execute(pool)
        .await?
        .rows_affected();

        total_deleted = total_deleted.saturating_add(deleted);
        if deleted < PRUNE_BATCH_SIZE as u64 {
            break;
        }
    }

    Ok(total_deleted)
}

pub async fn prune_alert_events(
    pool: &PgPool,
    retention_days: u32,
    now: DateTime<Utc>,
) -> Result<u64, sqlx::Error> {
    if retention_days == 0 {
        return Ok(0);
    }

    let cutoff = now - ChronoDuration::days(i64::from(retention_days));
    let mut total_deleted = 0_u64;

    for _ in 0..PRUNE_MAX_BATCHES_PER_RUN {
        let deleted = sqlx::query!(
            r#"
            WITH doomed AS (
                SELECT e.id
                FROM alert_events AS e
                WHERE e.occurred_at < $1
                  AND NOT EXISTS (
                      SELECT 1
                      FROM notification_outbox AS o
                      WHERE o.alert_event_id = e.id
                  )
                ORDER BY e.occurred_at ASC
                LIMIT $2
            )
            DELETE FROM alert_events AS e
            USING doomed
            WHERE e.id = doomed.id
            "#,
            cutoff,
            PRUNE_BATCH_SIZE
        )
        .execute(pool)
        .await?
        .rows_affected();

        total_deleted = total_deleted.saturating_add(deleted);
        if deleted < PRUNE_BATCH_SIZE as u64 {
            break;
        }
    }

    Ok(total_deleted)
}

pub async fn run_data_retention_pruning(
    pool: &PgPool,
    config: &DataRetentionConfig,
    now: DateTime<Utc>,
) -> anyhow::Result<PruningStats> {
    let mut stats = PruningStats::default();

    if let Some(days) = config.outbox_retention_days.filter(|&d| d > 0) {
        stats.outbox_deleted = prune_notification_outbox(pool, days, now).await?;
    }

    if let Some(days) = config.alert_events_retention_days.filter(|&d| d > 0) {
        stats.alert_events_deleted = prune_alert_events(pool, days, now).await?;
    }

    if stats.outbox_deleted > 0 || stats.alert_events_deleted > 0 {
        tracing::info!(
            outbox_deleted = stats.outbox_deleted,
            alert_events_deleted = stats.alert_events_deleted,
            "pruned expired retention rows"
        );
    }

    Ok(stats)
}

pub async fn run_metrics_chunk_maintenance(pool: PgPool, shutdown: CancellationToken) {
    run_database_maintenance(pool, DataRetentionConfig::default(), shutdown).await;
}

pub async fn run_database_maintenance(
    pool: PgPool,
    retention: DataRetentionConfig,
    shutdown: CancellationToken,
) {
    if (retention.outbox_retention_days.is_some_and(|d| d > 0)
        || retention.alert_events_retention_days.is_some_and(|d| d > 0))
        && let Err(error) = run_data_retention_pruning(&pool, &retention, Utc::now()).await
    {
        tracing::error!(error = %error, "initial data retention pruning failed");
    }

    let mut interval = tokio::time::interval(METRICS_CHUNK_MAINTENANCE_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await;

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = interval.tick() => {
                let now = Utc::now();
                if let Err(error) = ensure_metrics_chunks_at(&pool, now).await {
                    tracing::error!(error = %error, "metrics chunk pre-creation failed");
                }
                if let Err(error) = run_data_retention_pruning(&pool, &retention, now).await {
                    tracing::error!(error = %error, "data retention pruning failed");
                }
            }
        }
    }

    tracing::info!("database maintenance stopped");
}

pub async fn bootstrap_admin(
    pool: &PgPool,
    email: Option<&str>,
    password: Option<&str>,
) -> anyhow::Result<()> {
    let row = sqlx::query!("SELECT COUNT(*) AS \"count!\" FROM users")
        .fetch_one(pool)
        .await?;

    if row.count > 0 {
        return Ok(());
    }

    let (email, password) = match (email, password) {
        (Some(email), Some(password)) => (email.trim().to_lowercase(), password),
        _ => anyhow::bail!(
            "no users exist: set NMS_BOOTSTRAP_ADMIN_EMAIL and NMS_BOOTSTRAP_ADMIN_PASSWORD for first startup"
        ),
    };

    if email.is_empty() || password.chars().count() < 16 {
        anyhow::bail!(
            "bootstrap admin requires a non-empty email and a password of at least 16 characters"
        );
    }

    let password_hash = hash_password_async(password.to_owned()).await?;
    sqlx::query!(
        "INSERT INTO users (email, password_hash, role) VALUES ($1, $2, 'admin')",
        email,
        password_hash
    )
    .execute(pool)
    .await?;

    tracing::info!("created the initial administrator account");
    Ok(())
}
