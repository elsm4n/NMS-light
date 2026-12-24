mod icmp;
mod scheduler;
mod snmp;
mod storage;
mod tcp;

use std::future::Future;

use serde_json::{Value as JsonValue, json};
use sqlx::FromRow;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub use scheduler::run;

#[derive(Debug, FromRow)]
pub(crate) struct PollDevice {
    pub(crate) id: Uuid,
    pub(crate) ip_address: String,
    pub(crate) poll_interval_seconds: i32,
    pub(crate) probe_timeout_ms: i32,
    pub(crate) tcp_probe_ports: Vec<i32>,
    pub(crate) snmp_version: Option<String>,
    pub(crate) snmp_port: i32,
    pub(crate) snmp_v2c_community_ciphertext: Option<Vec<u8>>,
    pub(crate) snmp_v3_username: Option<String>,
    pub(crate) snmp_v3_auth_protocol: Option<String>,
    pub(crate) snmp_v3_auth_secret_ciphertext: Option<Vec<u8>>,
    pub(crate) snmp_v3_priv_protocol: Option<String>,
    pub(crate) snmp_v3_priv_secret_ciphertext: Option<Vec<u8>>,
    pub(crate) ssh_port: i32,
    pub(crate) ssh_username: Option<String>,
    pub(crate) ssh_private_key_ciphertext: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub(crate) struct PollMetric {
    pub(crate) name: String,
    pub(crate) series_key: String,
    pub(crate) value: f64,
    pub(crate) unit: String,
    pub(crate) labels: JsonValue,
}

#[derive(Debug, Clone)]
pub(crate) struct CounterSample {
    pub(crate) if_index: i32,
    pub(crate) direction: &'static str,
    pub(crate) value: u64,
    pub(crate) bits: i16,
    pub(crate) if_name: Option<String>,
    pub(crate) if_descr: Option<String>,
    pub(crate) discontinuity_ticks: Option<u32>,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct SnmpData {
    pub(crate) sys_name: Option<String>,
    pub(crate) sys_descr: Option<String>,
    pub(crate) uptime_seconds: Option<f64>,
    pub(crate) uptime_ticks: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeviceStatus {
    Up,
    Degraded,
    Down,
}

impl DeviceStatus {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Degraded => "degraded",
            Self::Down => "down",
        }
    }
}

pub(crate) async fn run_cancellable<T, F>(shutdown: &CancellationToken, future: F) -> Option<T>
where
    F: Future<Output = T>,
{
    tokio::select! {
        biased;
        _ = shutdown.cancelled() => None,
        output = future => Some(output),
    }
}

pub(crate) fn probe_metric(name: &str, value: f64, unit: Option<&str>, probe: &str) -> PollMetric {
    metric_with_series(
        name,
        value,
        unit,
        probe,
        String::new(),
        json!({"probe": probe}),
    )
}

pub(crate) fn metric_with_series(
    name: &str,
    value: f64,
    unit: Option<&str>,
    probe: &str,
    series_key: String,
    labels: JsonValue,
) -> PollMetric {
    PollMetric {
        name: name.to_owned(),
        series_key,
        value,
        unit: unit.unwrap_or("1").to_owned(),
        labels: if labels.is_null() {
            json!({"probe": probe})
        } else {
            labels
        },
    }
}

pub(crate) fn derive_status(probes: &[bool]) -> DeviceStatus {
    let successful = probes.iter().filter(|result| **result).count();
    if successful == 0 {
        DeviceStatus::Down
    } else if successful == probes.len() {
        DeviceStatus::Up
    } else {
        DeviceStatus::Degraded
    }
}

#[cfg(test)]
mod tests {
    use super::{DeviceStatus, derive_status};

    #[test]
    fn maps_probe_successes_to_up_degraded_or_down() {
        assert_eq!(derive_status(&[true, true]), DeviceStatus::Up);
        assert_eq!(derive_status(&[true, false]), DeviceStatus::Degraded);
        assert_eq!(derive_status(&[false, false]), DeviceStatus::Down);
    }
}
