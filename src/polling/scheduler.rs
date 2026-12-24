use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    panic::AssertUnwindSafe,
    sync::Arc,
    time::{Duration, Instant},
};

use chrono::Utc;
use futures_util::FutureExt;
use serde_json::json;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    task::{JoinError, JoinSet},
    time::{self, MissedTickBehavior},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{crypto::SecretCipher, state::AppState};

use super::{
    CounterSample, PollDevice, PollMetric, SnmpData, derive_status,
    icmp::{IcmpProbeError, probe_icmp},
    metric_with_series, probe_metric, run_cancellable,
    snmp::{AsyncSnmpPoller, SnmpPollOutcome, SnmpPoller, SnmpProbeError},
    storage::{PollPersistence, persist_poll},
    tcp::{deduplicate_tcp_ports, probe_tcp_ports_bounded},
};

const SCHEDULER_INTERVAL: Duration = Duration::from_secs(1);
const PERSIST_BACKOFF_BASE: Duration = Duration::from_secs(5);
const PERSIST_BACKOFF_MAX: Duration = Duration::from_secs(60);
const MAX_BACKOFF_ENTRIES: usize = 4096;
const MAX_POLL_JITTER_MS: u64 = 2_000;

type PollTaskOutcome = (Uuid, Result<(), sqlx::Error>);
type JoinedPollResult = Option<Result<PollTaskOutcome, JoinError>>;

#[derive(Debug, Clone, Copy)]
struct PersistBackoff {
    failures: u32,
    retry_at: Instant,
}

#[derive(Debug, Default)]
struct DeviceScheduleTracker {
    in_flight: HashSet<Uuid>,
    backoff: HashMap<Uuid, PersistBackoff>,
}

impl DeviceScheduleTracker {
    fn mark_started(&mut self, device_id: Uuid) {
        self.in_flight.insert(device_id);
    }

    fn record_success(&mut self, device_id: Uuid) {
        self.in_flight.remove(&device_id);
        self.backoff.remove(&device_id);
    }

    fn record_failure(&mut self, device_id: Uuid, now: Instant) -> Duration {
        self.in_flight.remove(&device_id);
        let failures = self
            .backoff
            .get(&device_id)
            .map(|entry| entry.failures.saturating_add(1))
            .unwrap_or(1);
        let multiplier = 1_u32
            .checked_shl(failures.saturating_sub(1).min(5))
            .unwrap_or(32);
        let delay = PERSIST_BACKOFF_BASE
            .saturating_mul(multiplier)
            .min(PERSIST_BACKOFF_MAX);
        if self.backoff.len() >= MAX_BACKOFF_ENTRIES && !self.backoff.contains_key(&device_id) {
            self.backoff.retain(|_, entry| entry.retry_at > now);
            if self.backoff.len() >= MAX_BACKOFF_ENTRIES
                && let Some(earliest) = self
                    .backoff
                    .iter()
                    .min_by_key(|(_, entry)| entry.retry_at)
                    .map(|(id, _)| *id)
            {
                self.backoff.remove(&earliest);
            }
        }
        self.backoff.insert(
            device_id,
            PersistBackoff {
                failures,
                retry_at: now + delay,
            },
        );
        delay
    }

    fn excluded_ids(&mut self, now: Instant) -> Vec<Uuid> {
        self.backoff.retain(|_, entry| entry.retry_at > now);
        let mut excluded = Vec::with_capacity(self.in_flight.len() + self.backoff.len());
        excluded.extend(self.in_flight.iter().copied());
        for &device_id in self.backoff.keys() {
            if !self.in_flight.contains(&device_id) {
                excluded.push(device_id);
            }
        }
        excluded
    }
}

fn compute_poll_jitter(device_id: Uuid, poll_interval_seconds: i32, cycle_salt: u64) -> Duration {
    let max_jitter_ms = u64::try_from(poll_interval_seconds.max(1))
        .unwrap_or(1)
        .saturating_mul(100)
        .min(MAX_POLL_JITTER_MS);
    if max_jitter_ms == 0 {
        return Duration::ZERO;
    }
    let raw = device_id.as_u128();
    let mixed = ((raw as u64) ^ ((raw >> 64) as u64)).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ cycle_salt.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    Duration::from_millis(mixed % (max_jitter_ms + 1))
}

pub async fn run(state: AppState, shutdown: CancellationToken) {
    let mut interval = time::interval(SCHEDULER_INTERVAL);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut tasks = JoinSet::new();
    let mut tracker = DeviceScheduleTracker::default();
    let snmp_poller: Arc<dyn SnmpPoller> = Arc::new(AsyncSnmpPoller::default());
    let mut cycle_salt = 0_u64;

    // Schedule initial due devices once at startup, then strictly on scheduler ticks
    // rather than re-querying PostgreSQL after every individual task completion.
    interval.tick().await;
    if !shutdown.is_cancelled() {
        schedule_due_devices(
            &state,
            &mut tasks,
            &mut tracker,
            &snmp_poller,
            &shutdown,
            cycle_salt,
        )
        .await;
    }

    loop {
        if shutdown.is_cancelled() {
            break;
        }

        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = interval.tick() => {
                cycle_salt = cycle_salt.wrapping_add(1);
                schedule_due_devices(
                    &state,
                    &mut tasks,
                    &mut tracker,
                    &snmp_poller,
                    &shutdown,
                    cycle_salt,
                )
                .await;
            }
            joined = tasks.join_next(), if !tasks.is_empty() => {
                handle_joined(joined, &mut tracker);
            }
        }
    }

    while let Some(joined) = tasks.join_next().await {
        handle_joined(Some(joined), &mut tracker);
    }
    tracing::info!("polling worker stopped after draining active probes");
}

fn handle_joined(joined: JoinedPollResult, tracker: &mut DeviceScheduleTracker) {
    match joined {
        Some(Ok((device_id, Ok(())))) => {
            tracker.record_success(device_id);
        }
        Some(Ok((device_id, Err(error)))) => {
            let backoff = tracker.record_failure(device_id, Instant::now());
            tracing::error!(
                device_id = %device_id,
                backoff_seconds = backoff.as_secs(),
                error = %error,
                "failed to persist device poll; backing off device"
            );
        }
        Some(Err(error)) => {
            tracing::error!(error = %error, "device polling task failed unexpectedly");
        }
        None => {}
    }
}

async fn schedule_due_devices(
    state: &AppState,
    tasks: &mut JoinSet<PollTaskOutcome>,
    tracker: &mut DeviceScheduleTracker,
    snmp_poller: &Arc<dyn SnmpPoller>,
    shutdown: &CancellationToken,
    cycle_salt: u64,
) {
    let room = state.max_probe_concurrency.saturating_sub(tasks.len());
    if room == 0 {
        return;
    }

    let permits = reserve_available_permits(&state.probe_semaphore, room);
    if permits.is_empty() {
        return;
    }

    let excluded_ids = tracker.excluded_ids(Instant::now());
    let limit = permits.len() as i64;
    let devices = match sqlx::query_as!(
        PollDevice,
        r#"SELECT
            id,
            host(ip_address) AS "ip_address!",
            poll_interval_seconds,
            probe_timeout_ms,
            tcp_probe_ports AS "tcp_probe_ports!",
            snmp_version,
            snmp_port,
            snmp_v2c_community_ciphertext,
            snmp_v3_username,
            snmp_v3_auth_protocol,
            snmp_v3_auth_secret_ciphertext,
            snmp_v3_priv_protocol,
            snmp_v3_priv_secret_ciphertext,
            ssh_port,
            ssh_username,
            ssh_private_key_ciphertext
         FROM devices
         WHERE is_enabled = TRUE
           AND deleted_at IS NULL
           AND (last_checked_at IS NULL OR
                last_checked_at <= now() - poll_interval_seconds * interval '1 second')
           AND id <> ALL($1::uuid[])
         ORDER BY last_checked_at NULLS FIRST, ip_address
         LIMIT $2"#,
        &excluded_ids,
        limit
    )
    .fetch_all(&state.db)
    .await
    {
        Ok(devices) => devices,
        Err(error) => {
            tracing::error!(error = %error, "poll scheduler query failed");
            return;
        }
    };

    for (device, permit) in devices.into_iter().zip(permits) {
        let device_id = device.id;
        let jitter = compute_poll_jitter(device_id, device.poll_interval_seconds, cycle_salt);
        tracker.mark_started(device_id);
        let state = state.clone();
        let snmp_poller = Arc::clone(snmp_poller);
        let shutdown = shutdown.clone();
        tasks.spawn(async move {
            let poll = AssertUnwindSafe(poll_device(
                &state,
                device,
                permit,
                snmp_poller.as_ref(),
                shutdown,
                jitter,
            ))
            .catch_unwind()
            .await;
            let result = match poll {
                Ok(result) => result,
                Err(_) => {
                    tracing::error!(device_id = %device_id, "device polling task panicked");
                    Ok(())
                }
            };
            (device_id, result)
        });
    }
}

fn reserve_available_permits(
    semaphore: &Arc<Semaphore>,
    limit: usize,
) -> Vec<OwnedSemaphorePermit> {
    let mut permits = Vec::with_capacity(limit.min(semaphore.available_permits()));
    for _ in 0..limit {
        match Arc::clone(semaphore).try_acquire_owned() {
            Ok(permit) => permits.push(permit),
            Err(_) => break,
        }
    }
    permits
}

struct SnmpPhaseResult {
    snmp_data: Option<SnmpData>,
    counter_samples: Vec<CounterSample>,
    uptime_ticks: Option<u32>,
}

async fn run_snmp_phase(
    cipher: &SecretCipher,
    device: &PollDevice,
    probe_timeout: Duration,
    snmp_poller: &dyn SnmpPoller,
    shutdown: &CancellationToken,
    probe_results: &mut Vec<bool>,
    metrics: &mut Vec<PollMetric>,
) -> Option<SnmpPhaseResult> {
    if device.snmp_version.is_none() {
        return Some(SnmpPhaseResult {
            snmp_data: None,
            counter_samples: Vec::new(),
            uptime_ticks: None,
        });
    }

    match snmp_poller
        .poll_device_snmp(cipher, device, probe_timeout, shutdown)
        .await
    {
        SnmpPollOutcome::Success(output) => {
            probe_results.push(true);
            metrics.push(probe_metric("snmp_reachable", 1.0, None, "snmp"));
            let uptime_ticks = output.data.uptime_ticks;
            if let Some(uptime) = output.data.uptime_seconds {
                metrics.push(probe_metric(
                    "sys_uptime_seconds",
                    uptime,
                    Some("seconds"),
                    "snmp",
                ));
            }
            metrics.extend(output.extra_metrics);
            Some(SnmpPhaseResult {
                snmp_data: Some(output.data),
                counter_samples: output.counter_samples,
                uptime_ticks,
            })
        }
        SnmpPollOutcome::Cancelled => None,
        SnmpPollOutcome::Failed(SnmpProbeError::Credentials(reason)) => {
            tracing::warn!(
                device_id = %device.id,
                snmp_version = device.snmp_version.as_deref().unwrap_or("unknown"),
                reason,
                "SNMP probe credential or configuration error"
            );
            probe_results.push(false);
            metrics.push(probe_metric("snmp_reachable", 0.0, None, "snmp"));
            Some(SnmpPhaseResult {
                snmp_data: None,
                counter_samples: Vec::new(),
                uptime_ticks: None,
            })
        }
        SnmpPollOutcome::Failed(SnmpProbeError::Transport { stage, category }) => {
            tracing::debug!(
                device_id = %device.id,
                snmp_version = device.snmp_version.as_deref().unwrap_or("unknown"),
                stage,
                category,
                "SNMP base probe failed"
            );
            probe_results.push(false);
            metrics.push(probe_metric("snmp_reachable", 0.0, None, "snmp"));
            Some(SnmpPhaseResult {
                snmp_data: None,
                counter_samples: Vec::new(),
                uptime_ticks: None,
            })
        }
        SnmpPollOutcome::TimedOut => {
            tracing::debug!(
                device_id = %device.id,
                snmp_version = device.snmp_version.as_deref().unwrap_or("unknown"),
                timeout_ms = device.probe_timeout_ms,
                "SNMP base probe timed out"
            );
            probe_results.push(false);
            metrics.push(probe_metric("snmp_reachable", 0.0, None, "snmp"));
            Some(SnmpPhaseResult {
                snmp_data: None,
                counter_samples: Vec::new(),
                uptime_ticks: None,
            })
        }
    }
}

async fn poll_device(
    state: &AppState,
    device: PollDevice,
    _permit: OwnedSemaphorePermit,
    snmp_poller: &dyn SnmpPoller,
    shutdown: CancellationToken,
    jitter: Duration,
) -> Result<(), sqlx::Error> {
    if !jitter.is_zero()
        && run_cancellable(&shutdown, time::sleep(jitter))
            .await
            .is_none()
    {
        return Ok(());
    }

    let probe_timeout = Duration::from_millis(device.probe_timeout_ms as u64);
    let address = match device.ip_address.parse::<IpAddr>() {
        Ok(address) => address,
        Err(error) => {
            tracing::error!(device_id = %device.id, error = %error, "database returned an invalid device address");
            return Ok(());
        }
    };

    let mut probe_results = Vec::with_capacity(4 + device.tcp_probe_ports.len());
    let mut metrics = Vec::with_capacity(16 + device.tcp_probe_ports.len() * 2);

    let Some(icmp_result) = run_cancellable(
        &shutdown,
        time::timeout(
            probe_timeout,
            probe_icmp(&state.icmp_clients, address, probe_timeout),
        ),
    )
    .await
    else {
        return Ok(());
    };
    let icmp_ok = match &icmp_result {
        Ok(Ok(_)) => true,
        Ok(Err(IcmpProbeError::Socket(error))) => {
            tracing::warn!(
                device_id = %device.id,
                error_kind = ?error.kind(),
                error = %error,
                "ICMP socket initialization failed"
            );
            false
        }
        Ok(Err(IcmpProbeError::Ping(error))) => {
            tracing::debug!(device_id = %device.id, error = %error, "ICMP probe failed");
            false
        }
        Err(_) => {
            tracing::debug!(
                device_id = %device.id,
                timeout_ms = device.probe_timeout_ms,
                "ICMP probe timed out"
            );
            false
        }
    };
    probe_results.push(icmp_ok);
    metrics.push(probe_metric(
        "icmp_reachable",
        if icmp_ok { 1.0 } else { 0.0 },
        None,
        "icmp",
    ));
    if let Ok(Ok(round_trip)) = icmp_result {
        metrics.push(probe_metric(
            "icmp_latency_ms",
            round_trip.as_secs_f64() * 1000.0,
            Some("ms"),
            "icmp",
        ));
    }

    let legacy_ssh_port = (device.ssh_username.is_some()
        && device.ssh_private_key_ciphertext.is_some())
    .then_some(device.ssh_port as u16);
    let unique_tcp_ports = deduplicate_tcp_ports(legacy_ssh_port, &device.tcp_probe_ports);
    let Some(tcp_results) = probe_tcp_ports_bounded(
        device.id,
        address,
        &unique_tcp_ports,
        probe_timeout,
        &shutdown,
    )
    .await
    else {
        return Ok(());
    };

    for &port in &unique_tcp_ports {
        let (tcp_ok, _) = tcp_results.get(&port).copied().unwrap_or((false, None));
        probe_results.push(tcp_ok);
    }

    if let Some(ssh_port) = legacy_ssh_port {
        let (tcp_ok, latency_ms) = tcp_results.get(&ssh_port).copied().unwrap_or((false, None));
        metrics.push(probe_metric(
            "tcp_reachable",
            if tcp_ok { 1.0 } else { 0.0 },
            None,
            "tcp",
        ));
        if let Some(latency_ms) = latency_ms {
            metrics.push(probe_metric(
                "tcp_connect_latency_ms",
                latency_ms,
                Some("ms"),
                "tcp",
            ));
        }
    }

    for configured_port in &device.tcp_probe_ports {
        let port = *configured_port as u16;
        let (tcp_ok, latency_ms) = tcp_results.get(&port).copied().unwrap_or((false, None));
        let series_key = format!("port={port}");
        let labels = json!({"probe": "tcp", "port": port, "kind": "configured"});
        metrics.push(metric_with_series(
            "tcp_reachable",
            if tcp_ok { 1.0 } else { 0.0 },
            None,
            "tcp",
            series_key.clone(),
            labels.clone(),
        ));
        if let Some(latency_ms) = latency_ms {
            metrics.push(metric_with_series(
                "tcp_connect_latency_ms",
                latency_ms,
                Some("ms"),
                "tcp",
                series_key,
                labels,
            ));
        }
    }

    let Some(snmp_phase) = run_snmp_phase(
        &state.credential_cipher,
        &device,
        probe_timeout,
        snmp_poller,
        &shutdown,
        &mut probe_results,
        &mut metrics,
    )
    .await
    else {
        return Ok(());
    };

    if shutdown.is_cancelled() {
        return Ok(());
    }

    let status = derive_status(&probe_results);
    let (sys_name, sys_descr) = snmp_phase
        .snmp_data
        .map(|data| (data.sys_name, data.sys_descr))
        .unwrap_or((None, None));
    let events = persist_poll(
        state,
        PollPersistence {
            device_id: device.id,
            status,
            observed_at: Utc::now(),
            sys_name,
            sys_descr,
            uptime_ticks: snmp_phase.uptime_ticks,
            metrics: &metrics,
            counter_samples: &snmp_phase.counter_samples,
        },
    )
    .await?;
    for event in events {
        let _ = state.events.send(event);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

    use tokio::sync::Semaphore;
    use tokio_util::sync::CancellationToken;
    use uuid::Uuid;

    use crate::{
        crypto::SecretCipher,
        polling::{
            PollDevice, SnmpData, probe_metric,
            snmp::{SnmpPollOutcome, SnmpPollOutput, SnmpPoller, SnmpProbeError},
        },
    };

    use super::{
        DeviceScheduleTracker, compute_poll_jitter, reserve_available_permits, run_snmp_phase,
    };

    struct MockSnmpPoller {
        mode: &'static str,
    }

    impl SnmpPoller for MockSnmpPoller {
        fn poll_device_snmp<'a>(
            &'a self,
            _cipher: &'a SecretCipher,
            _device: &'a PollDevice,
            _timeout: Duration,
            _shutdown: &'a CancellationToken,
        ) -> Pin<Box<dyn Future<Output = SnmpPollOutcome> + Send + 'a>> {
            let mode = self.mode;
            Box::pin(async move {
                match mode {
                    "ok" => SnmpPollOutcome::Success(SnmpPollOutput {
                        data: SnmpData {
                            sys_name: Some("mock-sw-01".to_owned()),
                            sys_descr: Some("Mock NOS".to_owned()),
                            uptime_seconds: Some(420.0),
                            uptime_ticks: Some(42_000),
                        },
                        extra_metrics: vec![probe_metric(
                            "snmp_cpu_percent",
                            33.0,
                            Some("percent"),
                            "snmp",
                        )],
                        counter_samples: Vec::new(),
                    }),
                    "timeout" => SnmpPollOutcome::TimedOut,
                    "cancelled" => SnmpPollOutcome::Cancelled,
                    _ => SnmpPollOutcome::Failed(SnmpProbeError::Credentials("bad key")),
                }
            })
        }
    }

    fn sample_snmp_device() -> PollDevice {
        PollDevice {
            id: Uuid::new_v4(),
            ip_address: "198.51.100.10".to_owned(),
            poll_interval_seconds: 30,
            probe_timeout_ms: 1000,
            tcp_probe_ports: Vec::new(),
            snmp_version: Some("v2c".to_owned()),
            snmp_port: 161,
            snmp_v2c_community_ciphertext: None,
            snmp_v3_username: None,
            snmp_v3_auth_protocol: None,
            snmp_v3_auth_secret_ciphertext: None,
            snmp_v3_priv_protocol: None,
            snmp_v3_priv_secret_ciphertext: None,
            ssh_port: 22,
            ssh_username: None,
            ssh_private_key_ciphertext: None,
        }
    }

    #[tokio::test]
    async fn snmp_phase_decouples_polling_orchestration_via_trait() {
        let cipher = SecretCipher::new([0x33_u8; 32]);
        let device = sample_snmp_device();
        let shutdown = CancellationToken::new();

        let mut probes = Vec::new();
        let mut metrics = Vec::new();
        let ok_phase = run_snmp_phase(
            &cipher,
            &device,
            Duration::from_secs(1),
            &MockSnmpPoller { mode: "ok" },
            &shutdown,
            &mut probes,
            &mut metrics,
        )
        .await
        .expect("ok phase must complete");
        assert_eq!(probes, vec![true]);
        assert_eq!(
            ok_phase
                .snmp_data
                .as_ref()
                .and_then(|d| d.sys_name.as_deref()),
            Some("mock-sw-01")
        );
        assert!(
            metrics
                .iter()
                .any(|m| m.name == "snmp_reachable" && m.value == 1.0)
        );
        assert!(
            metrics
                .iter()
                .any(|m| m.name == "sys_uptime_seconds" && m.value == 420.0)
        );
        assert!(
            metrics
                .iter()
                .any(|m| m.name == "snmp_cpu_percent" && m.value == 33.0)
        );

        let mut fail_probes = Vec::new();
        let mut fail_metrics = Vec::new();
        let timeout_phase = run_snmp_phase(
            &cipher,
            &device,
            Duration::from_secs(1),
            &MockSnmpPoller { mode: "timeout" },
            &shutdown,
            &mut fail_probes,
            &mut fail_metrics,
        )
        .await
        .expect("timeout phase must still return failure metric");
        assert_eq!(fail_probes, vec![false]);
        assert!(timeout_phase.snmp_data.is_none());
        assert!(
            fail_metrics
                .iter()
                .any(|m| m.name == "snmp_reachable" && m.value == 0.0)
        );

        let mut cancel_probes = Vec::new();
        let mut cancel_metrics = Vec::new();
        let cancelled = run_snmp_phase(
            &cipher,
            &device,
            Duration::from_secs(1),
            &MockSnmpPoller { mode: "cancelled" },
            &shutdown,
            &mut cancel_probes,
            &mut cancel_metrics,
        )
        .await;
        assert!(cancelled.is_none());
    }

    #[test]
    fn reserves_only_available_global_probe_permits() {
        let semaphore = Arc::new(Semaphore::new(2));
        let first = reserve_available_permits(&semaphore, 8);
        assert_eq!(first.len(), 2);
        assert_eq!(semaphore.available_permits(), 0);
        drop(first);
        assert_eq!(semaphore.available_permits(), 2);
    }

    #[test]
    fn schedule_tracker_backs_off_failed_devices_and_clears_on_success() {
        let mut tracker = DeviceScheduleTracker::default();
        let device_id = Uuid::new_v4();
        let start = std::time::Instant::now();

        tracker.mark_started(device_id);
        assert!(tracker.excluded_ids(start).contains(&device_id));

        assert_eq!(
            tracker.record_failure(device_id, start),
            Duration::from_secs(5)
        );
        assert!(
            tracker
                .excluded_ids(start + Duration::from_secs(4))
                .contains(&device_id)
        );
        assert!(
            !tracker
                .excluded_ids(start + Duration::from_secs(5))
                .contains(&device_id)
        );

        assert_eq!(
            tracker.record_failure(device_id, start),
            Duration::from_secs(5)
        );
        assert_eq!(
            tracker.record_failure(device_id, start),
            Duration::from_secs(10)
        );
        assert_eq!(
            tracker.record_failure(device_id, start),
            Duration::from_secs(20)
        );
        assert_eq!(
            tracker.record_failure(device_id, start),
            Duration::from_secs(40)
        );
        assert_eq!(
            tracker.record_failure(device_id, start),
            Duration::from_secs(60)
        );
        assert_eq!(
            tracker.record_failure(device_id, start),
            Duration::from_secs(60)
        );

        tracker.record_success(device_id);
        assert!(!tracker.excluded_ids(start).contains(&device_id));
    }

    #[test]
    fn poll_jitter_is_bounded_and_spreads_devices() {
        let mut unique_delays = std::collections::HashSet::new();
        for _ in 0..32 {
            let short = compute_poll_jitter(Uuid::new_v4(), 5, 1);
            assert!(short <= Duration::from_millis(500));

            let standard = compute_poll_jitter(Uuid::new_v4(), 30, 1);
            assert!(standard <= Duration::from_millis(2000));
            unique_delays.insert(standard);
        }
        assert!(
            unique_delays.len() > 1,
            "jitter should spread devices across multiple offsets"
        );
    }
}
