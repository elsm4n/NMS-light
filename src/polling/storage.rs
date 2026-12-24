use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde_json::{Value as JsonValue, json};
use sqlx::FromRow;
use uuid::Uuid;

use crate::{
    alerting::{self, MetricObservation},
    state::AppState,
};

use super::{CounterSample, DeviceStatus, PollMetric, metric_with_series};

#[derive(Debug, FromRow)]
struct CounterBaseline {
    counter_value: String,
    counter_bits: i16,
    observed_at: DateTime<Utc>,
    sys_uptime_ticks: Option<i64>,
    discontinuity_ticks: Option<i64>,
}

#[derive(Debug, FromRow)]
struct BulkCounterBaselineRow {
    if_index: i32,
    direction: String,
    counter_value: String,
    counter_bits: i16,
    observed_at: DateTime<Utc>,
    sys_uptime_ticks: Option<i64>,
    discontinuity_ticks: Option<i64>,
}

pub(super) struct PollPersistence<'a> {
    pub(super) device_id: Uuid,
    pub(super) status: DeviceStatus,
    pub(super) observed_at: DateTime<Utc>,
    pub(super) sys_name: Option<String>,
    pub(super) sys_descr: Option<String>,
    pub(super) uptime_ticks: Option<u32>,
    pub(super) metrics: &'a [PollMetric],
    pub(super) counter_samples: &'a [CounterSample],
}

fn counter_rate(
    previous: Option<&CounterBaseline>,
    sample: &CounterSample,
    observed_at: DateTime<Utc>,
    current_uptime: Option<u32>,
) -> Option<f64> {
    let previous = previous?;
    let old_value = previous.counter_value.parse::<u64>().ok()?;
    if previous.counter_bits != sample.bits {
        return None;
    }
    if let (Some(old), Some(new)) = (previous.sys_uptime_ticks, current_uptime.map(i64::from))
        && new < old
    {
        return None;
    }
    if let (Some(old), Some(new)) = (
        previous.discontinuity_ticks,
        sample.discontinuity_ticks.map(i64::from),
    ) && new != old
    {
        return None;
    }
    let delta = if sample.value >= old_value {
        sample.value - old_value
    } else if sample.bits == 32
        && matches!((previous.sys_uptime_ticks, current_uptime), (Some(old), Some(new)) if i64::from(new) >= old)
    {
        (1_u64 << 32)
            .checked_sub(old_value)?
            .checked_add(sample.value)?
    } else {
        return None;
    };
    let elapsed = observed_at
        .signed_duration_since(previous.observed_at)
        .to_std()
        .ok()?
        .as_secs_f64();
    if elapsed <= 0.0 {
        return None;
    }
    let rate = delta as f64 * 8.0 / elapsed;
    rate.is_finite().then_some(rate)
}

pub(super) async fn persist_poll(
    state: &AppState,
    payload: PollPersistence<'_>,
) -> Result<Vec<JsonValue>, sqlx::Error> {
    let PollPersistence {
        device_id,
        status,
        observed_at,
        sys_name,
        sys_descr,
        uptime_ticks,
        metrics,
        counter_samples,
    } = payload;

    let mut transaction = state.db.begin().await?;
    let previous_status = sqlx::query!(
        "SELECT last_status FROM devices WHERE id = $1 AND is_enabled = TRUE AND deleted_at IS NULL FOR UPDATE",
        device_id
    )
    .fetch_optional(&mut *transaction)
    .await?
    .map(|row| row.last_status);
    let updated = sqlx::query!(
        r#"UPDATE devices
           SET last_status = $2,
               last_checked_at = $3,
               last_seen_at = CASE WHEN $2 <> 'down' THEN $3 ELSE last_seen_at END,
               consecutive_failures = CASE
                   WHEN $2 = 'down' THEN consecutive_failures + 1
                   ELSE 0
               END,
               sys_name = COALESCE($4, sys_name),
               sys_descr = COALESCE($5, sys_descr)
           WHERE id = $1 AND is_enabled = TRUE AND deleted_at IS NULL
           RETURNING id"#,
        device_id,
        status.as_str(),
        observed_at,
        sys_name,
        sys_descr
    )
    .fetch_optional(&mut *transaction)
    .await?;

    let mut events = Vec::new();
    let mut all_metrics = metrics.to_vec();
    if updated.is_some() && !counter_samples.is_empty() {
        let existing_rows = sqlx::query_as!(
            BulkCounterBaselineRow,
            r#"SELECT if_index, direction, counter_value AS "counter_value!", counter_bits,
                      observed_at, sys_uptime_ticks, discontinuity_ticks
               FROM snmp_interface_counters
               WHERE device_id = $1
               ORDER BY if_index, direction
               FOR UPDATE"#,
            device_id
        )
        .fetch_all(&mut *transaction)
        .await?;

        let baselines: HashMap<(i32, String), CounterBaseline> = existing_rows
            .into_iter()
            .map(|row| {
                (
                    (row.if_index, row.direction),
                    CounterBaseline {
                        counter_value: row.counter_value,
                        counter_bits: row.counter_bits,
                        observed_at: row.observed_at,
                        sys_uptime_ticks: row.sys_uptime_ticks,
                        discontinuity_ticks: row.discontinuity_ticks,
                    },
                )
            })
            .collect();

        let count = counter_samples.len();
        let device_ids = vec![device_id; count];
        let mut if_indexes = Vec::with_capacity(count);
        let mut directions = Vec::with_capacity(count);
        let mut counter_values = Vec::with_capacity(count);
        let mut counter_bits = Vec::with_capacity(count);
        let observed_at_values = vec![observed_at; count];
        let sys_uptime_values = vec![uptime_ticks.map(i64::from); count];
        let mut discontinuity_values = Vec::with_capacity(count);

        for sample in counter_samples {
            let previous = baselines.get(&(sample.if_index, sample.direction.to_owned()));
            if let Some(rate) = counter_rate(previous, sample, observed_at, uptime_ticks) {
                let metric_name = if sample.direction == "in" {
                    "snmp_if_in_bps"
                } else {
                    "snmp_if_out_bps"
                };
                all_metrics.push(metric_with_series(
                    metric_name,
                    rate,
                    Some("bps"),
                    "snmp",
                    format!("ifIndex={}", sample.if_index),
                    json!({
                        "probe": "snmp",
                        "ifIndex": sample.if_index,
                        "ifName": sample.if_name,
                        "ifDescr": sample.if_descr,
                        "direction": sample.direction
                    }),
                ));
            }

            if_indexes.push(sample.if_index);
            directions.push(sample.direction.to_owned());
            counter_values.push(sample.value.to_string());
            counter_bits.push(sample.bits);
            discontinuity_values.push(sample.discontinuity_ticks.map(i64::from));
        }

        sqlx::query!(
            r#"INSERT INTO snmp_interface_counters (
                   device_id, if_index, direction, counter_value, counter_bits, observed_at,
                   sys_uptime_ticks, discontinuity_ticks
               )
               SELECT device_id, if_index, direction, counter_value, counter_bits, observed_at,
                      sys_uptime_ticks, discontinuity_ticks
               FROM UNNEST(
                   $1::uuid[], $2::int4[], $3::text[], $4::text[], $5::int2[],
                   $6::timestamptz[], $7::int8[], $8::int8[]
               ) AS batch(
                   device_id, if_index, direction, counter_value, counter_bits, observed_at,
                   sys_uptime_ticks, discontinuity_ticks
               )
               ON CONFLICT (device_id, if_index, direction) DO UPDATE SET
                   counter_value = EXCLUDED.counter_value,
                   counter_bits = EXCLUDED.counter_bits,
                   observed_at = EXCLUDED.observed_at,
                   sys_uptime_ticks = EXCLUDED.sys_uptime_ticks,
                   discontinuity_ticks = EXCLUDED.discontinuity_ticks"#,
            &device_ids,
            &if_indexes,
            &directions,
            &counter_values,
            &counter_bits,
            &observed_at_values,
            &sys_uptime_values as &[Option<i64>],
            &discontinuity_values as &[Option<i64>]
        )
        .execute(&mut *transaction)
        .await?;
    }
    if updated.is_some() && !all_metrics.is_empty() {
        let observed_at_values = vec![observed_at; all_metrics.len()];
        let device_ids = vec![device_id; all_metrics.len()];
        let metric_names = all_metrics
            .iter()
            .map(|metric| metric.name.clone())
            .collect::<Vec<_>>();
        let series_keys = all_metrics
            .iter()
            .map(|metric| metric.series_key.clone())
            .collect::<Vec<_>>();
        let values = all_metrics
            .iter()
            .map(|metric| metric.value)
            .collect::<Vec<_>>();
        let units = all_metrics
            .iter()
            .map(|metric| metric.unit.clone())
            .collect::<Vec<_>>();
        let labels = all_metrics
            .iter()
            .map(|metric| metric.labels.clone())
            .collect::<Vec<_>>();
        sqlx::query!(
            r#"INSERT INTO metrics (
                   observed_at, device_id, metric_name, series_key, value, unit, labels
               )
               SELECT observed_at, device_id, metric_name, series_key, value, unit, labels
               FROM UNNEST(
                   $1::timestamptz[], $2::uuid[], $3::text[], $4::text[],
                   $5::float8[], $6::text[], $7::jsonb[]
               ) AS batch(observed_at, device_id, metric_name, series_key, value, unit, labels)
               ON CONFLICT (observed_at, device_id, metric_name, series_key)
               DO UPDATE SET value = EXCLUDED.value, unit = EXCLUDED.unit, labels = EXCLUDED.labels"#,
            &observed_at_values,
            &device_ids,
            &metric_names,
            &series_keys,
            &values,
            &units,
            &labels
        )
        .execute(&mut *transaction)
        .await?;

        let observations = all_metrics
            .iter()
            .map(|metric| MetricObservation {
                metric_name: metric.name.as_str(),
                series_key: metric.series_key.as_str(),
                value: metric.value,
                if_name: metric.labels.get("ifName").and_then(JsonValue::as_str),
            })
            .collect::<Vec<_>>();
        events.extend(
            alerting::evaluate_metrics_batch(
                &mut transaction,
                device_id,
                &observations,
                observed_at,
            )
            .await?,
        );
    }
    if updated.is_some() && previous_status.as_deref() != Some(status.as_str()) {
        events.push(json!({
            "type": "device.status",
            "occurred_at": observed_at,
            "data": {"device_id": device_id, "status": status.as_str()}
        }));
    }
    transaction.commit().await.map(|()| events)
}

#[cfg(test)]
mod tests {
    use chrono::{Duration, TimeZone, Utc};
    use uuid::Uuid;

    use crate::{
        crypto::SecretCipher,
        polling::{CounterSample, DeviceStatus, probe_metric},
    };

    use super::{CounterBaseline, PollPersistence, counter_rate, persist_poll};

    fn baseline(
        value: &str,
        bits: i16,
        uptime: Option<i64>,
        discontinuity: Option<i64>,
    ) -> CounterBaseline {
        CounterBaseline {
            counter_value: value.to_owned(),
            counter_bits: bits,
            observed_at: Utc
                .timestamp_opt(1_000, 0)
                .single()
                .unwrap_or_else(Utc::now),
            sys_uptime_ticks: uptime,
            discontinuity_ticks: discontinuity,
        }
    }

    #[test]
    fn calculates_counter_rates_and_rejects_resets_or_ambiguous_changes() {
        let old_at = Utc
            .timestamp_opt(1_000, 0)
            .single()
            .unwrap_or_else(Utc::now);
        let sample = CounterSample {
            if_index: 1,
            direction: "in",
            value: 1_600,
            bits: 64,
            if_name: None,
            if_descr: None,
            discontinuity_ticks: Some(50),
        };
        assert_eq!(
            counter_rate(
                Some(&baseline("1000", 64, Some(10_000), Some(50))),
                &sample,
                old_at + Duration::seconds(2),
                Some(10_200),
            ),
            Some(2_400.0)
        );

        let precise = CounterSample {
            value: 9_007_199_254_742_993,
            ..sample.clone()
        };
        assert_eq!(
            counter_rate(
                Some(&baseline("9007199254741993", 64, Some(10_000), Some(50))),
                &precise,
                old_at + Duration::seconds(1),
                Some(10_100),
            ),
            Some(8_000.0)
        );

        let wrapped = CounterSample {
            value: 10,
            bits: 32,
            ..sample.clone()
        };
        assert_eq!(
            counter_rate(
                Some(&baseline("4294967290", 32, Some(10_000), Some(50))),
                &wrapped,
                old_at + Duration::seconds(1),
                Some(10_100),
            ),
            Some(128.0)
        );
        assert_eq!(
            counter_rate(
                Some(&baseline("4294967290", 32, Some(10_000), Some(50))),
                &wrapped,
                old_at + Duration::seconds(1),
                Some(10),
            ),
            None
        );
        let changed = CounterSample {
            discontinuity_ticks: Some(60),
            ..sample.clone()
        };
        assert_eq!(
            counter_rate(
                Some(&baseline("1000", 64, Some(10_000), Some(50))),
                &changed,
                old_at + Duration::seconds(1),
                Some(10_100),
            ),
            None
        );
        let width_changed = CounterSample {
            bits: 32,
            ..sample.clone()
        };
        assert_eq!(
            counter_rate(
                Some(&baseline("1000", 64, Some(10_000), Some(50))),
                &width_changed,
                old_at + Duration::seconds(1),
                Some(10_100),
            ),
            None
        );
        let reset = CounterSample {
            value: 5,
            ..sample.clone()
        };
        assert_eq!(
            counter_rate(
                Some(&baseline("1000", 64, Some(10_000), Some(50))),
                &reset,
                old_at + Duration::seconds(1),
                Some(10_100),
            ),
            None
        );
        assert_eq!(
            counter_rate(None, &sample, old_at + Duration::seconds(1), Some(10_100)),
            None
        );
    }

    #[tokio::test]
    #[ignore = "memerlukan basis data PostgreSQL 17 + TimescaleDB yang sudah dimigrasikan"]
    async fn persist_poll_100_devices_48_interfaces_stays_fast_without_n_plus_1()
    -> anyhow::Result<()> {
        let database_url = std::env::var("NMS_POLL_BENCH_DATABASE_URL")?;
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(40)
            .connect(&database_url)
            .await?;
        let state = crate::state::AppState::new(
            pool.clone(),
            vec![0x77_u8; 32],
            SecretCipher::new([0x88_u8; 32]),
            Vec::new(),
            32,
            tokio_util::sync::CancellationToken::new(),
        );

        let device_count = 100_usize;
        let interface_count = 48_i32;
        let mut device_ids = Vec::with_capacity(device_count);
        for i in 0..device_count {
            let id = Uuid::new_v4();
            device_ids.push(id);
            let ip = format!("198.51.101.{}", i + 1);
            sqlx::query(
                "INSERT INTO devices (id, ip_address, hostname, device_type, group_name) VALUES ($1, $2::inet, $3, 'switch', 'bench-ticket08')",
            )
            .bind(id)
            .bind(ip)
            .bind(format!("bench-sw-{i:03}"))
            .execute(&pool)
            .await?;
        }

        let rule_id = Uuid::new_v4();
        sqlx::query(
            r#"INSERT INTO alert_rules (
                   id, name, metric_name, comparison, warning_threshold, critical_threshold,
                   consecutive_failures, recovery_successes, cooldown_seconds, device_selector
               ) VALUES ($1, 'Bench Ticket08 CPU', 'snmp_cpu_percent', 'gte', 70, 90, 1, 1, 300, '{"group_name":"bench-ticket08"}'::jsonb)"#,
        )
        .bind(rule_id)
        .execute(&pool)
        .await?;

        let t0 = Utc
            .with_ymd_and_hms(2026, 12, 24, 10, 0, 0)
            .single()
            .unwrap();
        let t1 = t0 + Duration::seconds(30);

        let run_result: anyhow::Result<()> = async {
            let started = std::time::Instant::now();
            for (round, observed_at) in [(0_u64, t0), (1_u64, t1)] {
                for &device_id in &device_ids {
                    let scalar_metrics = vec![
                        probe_metric("icmp_reachable", 1.0, None, "icmp"),
                        probe_metric("snmp_reachable", 1.0, None, "snmp"),
                        probe_metric(
                            "snmp_cpu_percent",
                            if round == 0 { 45.0 } else { 92.0 },
                            Some("percent"),
                            "snmp",
                        ),
                    ];
                    let mut counters = Vec::with_capacity((interface_count * 2) as usize);
                    for if_index in 1..=interface_count {
                        let base = (if_index as u64) * 1_000_000;
                        let delta = round * 3_750_000;
                        counters.push(CounterSample {
                            if_index,
                            direction: "in",
                            value: base + delta,
                            bits: 64,
                            if_name: Some(format!("ge-0/0/{if_index}")),
                            if_descr: Some(format!("Port {if_index}")),
                            discontinuity_ticks: Some(0),
                        });
                        counters.push(CounterSample {
                            if_index,
                            direction: "out",
                            value: base + delta * 2,
                            bits: 64,
                            if_name: Some(format!("ge-0/0/{if_index}")),
                            if_descr: Some(format!("Port {if_index}")),
                            discontinuity_ticks: Some(0),
                        });
                    }
                    let events = persist_poll(
                        &state,
                        PollPersistence {
                            device_id,
                            status: DeviceStatus::Up,
                            observed_at,
                            sys_name: Some("bench-sw".to_owned()),
                            sys_descr: Some("Bench NOS".to_owned()),
                            uptime_ticks: Some((100_000 + round * 3_000) as u32),
                            metrics: &scalar_metrics,
                            counter_samples: &counters,
                        },
                    )
                    .await?;
                    if round == 1 {
                        assert!(
                            events.iter().any(|ev| ev["type"] == "alert.transition"),
                            "round 2 high CPU must fire alert transition"
                        );
                    }
                }
            }
            let elapsed = started.elapsed();

            let rate_rows: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM metrics WHERE device_id = ANY($1) AND metric_name IN ('snmp_if_in_bps', 'snmp_if_out_bps')",
            )
            .bind(&device_ids)
            .fetch_one(&pool)
            .await?;
            assert_eq!(rate_rows, (device_count as i64) * (interface_count as i64) * 2);

            let counter_rows: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM snmp_interface_counters WHERE device_id = ANY($1)",
            )
            .bind(&device_ids)
            .fetch_one(&pool)
            .await?;
            assert_eq!(
                counter_rows,
                (device_count as i64) * (interface_count as i64) * 2
            );

            eprintln!(
                "persist_poll benchmark: {device_count} devices x {interface_count} interfaces x 2 rounds completed in {:?} ({:.2} ms/poll)",
                elapsed,
                elapsed.as_secs_f64() * 1000.0 / (device_count as f64 * 2.0)
            );
            Ok(())
        }
        .await;

        let _ = sqlx::query(
            "DELETE FROM alert_events WHERE alert_id IN (SELECT id FROM alerts WHERE rule_id = $1)",
        )
        .bind(rule_id)
        .execute(&pool)
        .await;
        let _ = sqlx::query("DELETE FROM alerts WHERE rule_id = $1")
            .bind(rule_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM alert_rules WHERE id = $1")
            .bind(rule_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM metrics WHERE device_id = ANY($1)")
            .bind(&device_ids)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM devices WHERE id = ANY($1)")
            .bind(&device_ids)
            .execute(&pool)
            .await;

        run_result
    }
}
