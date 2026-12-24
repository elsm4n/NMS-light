use axum::{
    Json,
    extract::{Path, Query, State},
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use sqlx::FromRow;
use uuid::Uuid;

use crate::{auth::AuthUser, error::ApiError, state::AppState};

use super::alerts::SUPPORTED_METRICS;

const DEFAULT_LOOKBACK_HOURS: i64 = 1;
const MAX_METRICS_RANGE_DAYS: i64 = 31;
const DEFAULT_METRICS_LIMIT: i64 = 1000;
const MAX_METRICS_LIMIT: i64 = 5000;
const MIN_BUCKET_SECONDS: i64 = 1;
const MAX_BUCKET_SECONDS: i64 = 86_400;
const MAX_SERIES_RESULTS: i64 = 500;

#[derive(Debug, Deserialize)]
pub struct MetricsQuery {
    pub metric_name: String,
    pub series_key: Option<String>,
    pub start_at: Option<DateTime<Utc>>,
    pub end_at: Option<DateTime<Utc>>,
    pub bucket_seconds: Option<i64>,
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct SeriesQuery {
    pub metric_name: Option<String>,
    pub since: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ValidatedMetricsQuery {
    metric_name: String,
    series_key: Option<String>,
    start_at: DateTime<Utc>,
    end_at: DateTime<Utc>,
    bucket_seconds: Option<i64>,
    limit: i64,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum MetricPoint {
    Raw(RawMetricPoint),
    Bucket(BucketMetricPoint),
}

#[derive(Debug, Serialize, FromRow)]
pub struct RawMetricPoint {
    pub observed_at: DateTime<Utc>,
    pub series_key: String,
    pub value: f64,
    pub unit: Option<String>,
    pub labels: JsonValue,
}

#[derive(Debug, Serialize, FromRow)]
pub struct BucketMetricPoint {
    pub observed_at: DateTime<Utc>,
    pub series_key: String,
    pub avg: f64,
    pub min: f64,
    pub max: f64,
    pub sample_count: i64,
}

#[derive(Debug, Serialize)]
pub struct DeviceMetricsResponse {
    pub device_id: Uuid,
    pub metric_name: String,
    pub series_key: Option<String>,
    pub start_at: DateTime<Utc>,
    pub end_at: DateTime<Utc>,
    pub bucket_seconds: Option<i64>,
    pub limit: i64,
    pub truncated: bool,
    pub points: Vec<MetricPoint>,
}

#[derive(Debug, Serialize, FromRow)]
pub struct MetricSeriesItem {
    pub metric_name: String,
    pub series_key: String,
    pub unit: Option<String>,
    pub labels: JsonValue,
    pub last_value: f64,
    pub last_observed_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct DeviceSeriesResponse {
    pub device_id: Uuid,
    pub items: Vec<MetricSeriesItem>,
}

fn validate_metric_name(metric_name: &str) -> Result<(), ApiError> {
    if !SUPPORTED_METRICS.contains(&metric_name) {
        return Err(ApiError::BadRequest(
            "metric_name is not supported by the polling engine",
        ));
    }
    Ok(())
}

fn validate_metrics_query(
    query: MetricsQuery,
    now: DateTime<Utc>,
) -> Result<ValidatedMetricsQuery, ApiError> {
    validate_metric_name(&query.metric_name)?;

    if let Some(ref series_key) = query.series_key
        && (series_key.len() > 128 || series_key.bytes().any(|byte| byte.is_ascii_control()))
    {
        return Err(ApiError::BadRequest("series_key is invalid"));
    }

    let end_at = query.end_at.unwrap_or(now);
    let start_at = query
        .start_at
        .unwrap_or_else(|| end_at - Duration::hours(DEFAULT_LOOKBACK_HOURS));
    if start_at >= end_at {
        return Err(ApiError::BadRequest("start_at must be earlier than end_at"));
    }
    if end_at - start_at > Duration::days(MAX_METRICS_RANGE_DAYS) {
        return Err(ApiError::BadRequest(
            "metrics query window cannot exceed 31 days",
        ));
    }

    if let Some(bucket_seconds) = query.bucket_seconds
        && !(MIN_BUCKET_SECONDS..=MAX_BUCKET_SECONDS).contains(&bucket_seconds)
    {
        return Err(ApiError::BadRequest(
            "bucket_seconds must be between 1 and 86400",
        ));
    }

    let limit = query.limit.unwrap_or(DEFAULT_METRICS_LIMIT);
    if !(1..=MAX_METRICS_LIMIT).contains(&limit) {
        return Err(ApiError::BadRequest("limit must be between 1 and 5000"));
    }

    Ok(ValidatedMetricsQuery {
        metric_name: query.metric_name,
        series_key: query.series_key,
        start_at,
        end_at,
        bucket_seconds: query.bucket_seconds,
        limit,
    })
}

async fn ensure_active_device(state: &AppState, device_id: Uuid) -> Result<(), ApiError> {
    let exists = sqlx::query_scalar!(
        "SELECT EXISTS(SELECT 1 FROM devices WHERE id = $1 AND deleted_at IS NULL) AS \"exists!\"",
        device_id
    )
    .fetch_one(&state.db)
    .await?;
    if !exists {
        return Err(ApiError::NotFound);
    }
    Ok(())
}

pub async fn device_metrics(
    State(state): State<AppState>,
    _user: AuthUser,
    Path(device_id): Path<Uuid>,
    Query(query): Query<MetricsQuery>,
) -> Result<Json<DeviceMetricsResponse>, ApiError> {
    let params = validate_metrics_query(query, Utc::now())?;
    ensure_active_device(&state, device_id).await?;

    let fetch_limit = params.limit + 1;
    let (points, truncated) = if let Some(bucket_seconds) = params.bucket_seconds {
        let mut rows = sqlx::query_as!(
            BucketMetricPoint,
            r#"SELECT
                   time_bucket(make_interval(secs => $6::double precision), observed_at) AS "observed_at!",
                   series_key,
                   AVG(value)::double precision AS "avg!",
                   MIN(value)::double precision AS "min!",
                   MAX(value)::double precision AS "max!",
                   COUNT(*)::bigint AS "sample_count!"
               FROM metrics
               WHERE device_id = $1
                 AND metric_name = $2
                 AND ($3::text IS NULL OR series_key = $3)
                 AND observed_at >= $4
                 AND observed_at <= $5
               GROUP BY 1, series_key
               ORDER BY 1 ASC, series_key ASC
               LIMIT $7"#,
            device_id,
            params.metric_name,
            params.series_key.as_deref(),
            params.start_at,
            params.end_at,
            bucket_seconds as f64,
            fetch_limit
        )
        .fetch_all(&state.db)
        .await?;
        let truncated = rows.len() as i64 > params.limit;
        if truncated {
            rows.truncate(params.limit as usize);
        }
        (
            rows.into_iter().map(MetricPoint::Bucket).collect(),
            truncated,
        )
    } else {
        let mut rows = sqlx::query_as!(
            RawMetricPoint,
            r#"SELECT
                   observed_at,
                   series_key,
                   value,
                   unit,
                   labels AS "labels: JsonValue"
               FROM metrics
               WHERE device_id = $1
                 AND metric_name = $2
                 AND ($3::text IS NULL OR series_key = $3)
                 AND observed_at >= $4
                 AND observed_at <= $5
               ORDER BY observed_at ASC, series_key ASC
               LIMIT $6"#,
            device_id,
            params.metric_name,
            params.series_key.as_deref(),
            params.start_at,
            params.end_at,
            fetch_limit
        )
        .fetch_all(&state.db)
        .await?;
        let truncated = rows.len() as i64 > params.limit;
        if truncated {
            rows.truncate(params.limit as usize);
        }
        (rows.into_iter().map(MetricPoint::Raw).collect(), truncated)
    };

    Ok(Json(DeviceMetricsResponse {
        device_id,
        metric_name: params.metric_name,
        series_key: params.series_key,
        start_at: params.start_at,
        end_at: params.end_at,
        bucket_seconds: params.bucket_seconds,
        limit: params.limit,
        truncated,
        points,
    }))
}

pub async fn device_series(
    State(state): State<AppState>,
    _user: AuthUser,
    Path(device_id): Path<Uuid>,
    Query(query): Query<SeriesQuery>,
) -> Result<Json<DeviceSeriesResponse>, ApiError> {
    if let Some(ref metric_name) = query.metric_name {
        validate_metric_name(metric_name)?;
    }
    ensure_active_device(&state, device_id).await?;

    let items = sqlx::query_as!(
        MetricSeriesItem,
        r#"SELECT DISTINCT ON (metric_name, series_key)
               metric_name,
               series_key,
               unit,
               labels AS "labels: JsonValue",
               value AS last_value,
               observed_at AS last_observed_at
           FROM metrics
           WHERE device_id = $1
             AND ($2::text IS NULL OR metric_name = $2)
             AND ($3::timestamptz IS NULL OR observed_at >= $3)
           ORDER BY metric_name ASC, series_key ASC, observed_at DESC
           LIMIT $4"#,
        device_id,
        query.metric_name.as_deref(),
        query.since,
        MAX_SERIES_RESULTS
    )
    .fetch_all(&state.db)
    .await?;

    Ok(Json(DeviceSeriesResponse { device_id, items }))
}

#[cfg(test)]
mod tests {
    use chrono::{Duration, TimeZone, Utc};

    use super::{MetricsQuery, validate_metrics_query};

    fn sample_now() -> chrono::DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 24, 12, 0, 0)
            .single()
            .unwrap()
    }

    fn base_query() -> MetricsQuery {
        let now = sample_now();
        MetricsQuery {
            metric_name: "icmp_latency_ms".to_owned(),
            series_key: None,
            start_at: Some(now - Duration::hours(2)),
            end_at: Some(now),
            bucket_seconds: None,
            limit: None,
        }
    }

    #[test]
    fn defaults_window_and_limit_for_valid_metrics_query() {
        let now = sample_now();
        let query = MetricsQuery {
            metric_name: "snmp_cpu_percent".to_owned(),
            series_key: None,
            start_at: None,
            end_at: None,
            bucket_seconds: Some(60),
            limit: None,
        };
        let validated = validate_metrics_query(query, now).expect("valid query should succeed");
        assert_eq!(validated.start_at, now - Duration::hours(1));
        assert_eq!(validated.end_at, now);
        assert_eq!(validated.bucket_seconds, Some(60));
        assert_eq!(validated.limit, 1000);
    }

    #[test]
    fn rejects_invalid_metric_name_window_bucket_limit_and_series_key() {
        let now = sample_now();

        let mut bad_metric = base_query();
        bad_metric.metric_name = "unknown_metric".to_owned();
        assert!(validate_metrics_query(bad_metric, now).is_err());

        let mut inverted_window = base_query();
        inverted_window.start_at = Some(now);
        inverted_window.end_at = Some(now);
        assert!(validate_metrics_query(inverted_window, now).is_err());

        let mut oversized_window = base_query();
        oversized_window.start_at = Some(now - Duration::days(32));
        oversized_window.end_at = Some(now);
        assert!(validate_metrics_query(oversized_window, now).is_err());

        let mut zero_bucket = base_query();
        zero_bucket.bucket_seconds = Some(0);
        assert!(validate_metrics_query(zero_bucket, now).is_err());

        let mut oversized_bucket = base_query();
        oversized_bucket.bucket_seconds = Some(86_401);
        assert!(validate_metrics_query(oversized_bucket, now).is_err());

        let mut zero_limit = base_query();
        zero_limit.limit = Some(0);
        assert!(validate_metrics_query(zero_limit, now).is_err());

        let mut oversized_limit = base_query();
        oversized_limit.limit = Some(5001);
        assert!(validate_metrics_query(oversized_limit, now).is_err());

        let mut control_series = base_query();
        control_series.series_key = Some("port=443\n".to_owned());
        assert!(validate_metrics_query(control_series, now).is_err());
    }
}
