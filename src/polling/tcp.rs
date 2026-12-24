use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use futures_util::{StreamExt, stream};
use tokio::{net::TcpStream, sync::Mutex, time};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::run_cancellable;

const MAX_CONCURRENT_TCP_PROBES_PER_DEVICE: usize = 8;
const MAX_TCP_PHASE_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) fn deduplicate_tcp_ports(ssh_port: Option<u16>, configured_ports: &[i32]) -> Vec<u16> {
    let mut ports = Vec::with_capacity(configured_ports.len() + usize::from(ssh_port.is_some()));
    let mut seen = HashSet::with_capacity(ports.capacity());
    if let Some(port) = ssh_port
        && seen.insert(port)
    {
        ports.push(port);
    }
    for &port in configured_ports {
        if let Ok(port) = u16::try_from(port)
            && seen.insert(port)
        {
            ports.push(port);
        }
    }
    ports
}

pub(super) async fn probe_tcp_ports_bounded(
    device_id: Uuid,
    address: IpAddr,
    ports: &[u16],
    per_port_timeout: Duration,
    shutdown: &CancellationToken,
) -> Option<HashMap<u16, (bool, Option<f64>)>> {
    if ports.is_empty() {
        return Some(HashMap::new());
    }
    let total_timeout = per_port_timeout
        .saturating_mul(2)
        .min(MAX_TCP_PHASE_TIMEOUT)
        .max(per_port_timeout);
    let results = Arc::new(Mutex::new(HashMap::with_capacity(ports.len())));
    let results_ref = Arc::clone(&results);
    let probe_future = stream::iter(ports.iter().copied())
        .map(|port| {
            let results = Arc::clone(&results_ref);
            async move {
                let outcome = probe_tcp_port(device_id, address, port, per_port_timeout).await;
                results.lock().await.insert(port, outcome);
            }
        })
        .buffer_unordered(MAX_CONCURRENT_TCP_PROBES_PER_DEVICE)
        .collect::<Vec<()>>();

    let completed = run_cancellable(shutdown, time::timeout(total_timeout, probe_future)).await?;
    if completed.is_err() {
        tracing::debug!(
            device_id = %device_id,
            total_timeout_ms = total_timeout.as_millis() as u64,
            port_count = ports.len(),
            "TCP probe phase hit bounded total timeout"
        );
    }
    let mut map = results.lock().await;
    for &port in ports {
        map.entry(port).or_insert((false, None));
    }
    Some(std::mem::take(&mut *map))
}

async fn probe_tcp_port(
    device_id: Uuid,
    address: IpAddr,
    port: u16,
    timeout: Duration,
) -> (bool, Option<f64>) {
    let started = Instant::now();
    match time::timeout(timeout, TcpStream::connect(SocketAddr::new(address, port))).await {
        Ok(Ok(_stream)) => (true, Some(started.elapsed().as_secs_f64() * 1000.0)),
        Ok(Err(error)) => {
            tracing::debug!(
                device_id = %device_id,
                port,
                error_kind = ?error.kind(),
                "TCP probe failed"
            );
            (false, None)
        }
        Err(_) => {
            tracing::debug!(device_id = %device_id, port, "TCP probe timed out");
            (false, None)
        }
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::{deduplicate_tcp_ports, probe_tcp_ports_bounded};

    #[test]
    fn deduplicates_legacy_ssh_port_and_configured_tcp_ports() {
        assert_eq!(
            deduplicate_tcp_ports(Some(22), &[22, 80, 443]),
            vec![22, 80, 443]
        );
        assert_eq!(
            deduplicate_tcp_ports(Some(2222), &[80, 443]),
            vec![2222, 80, 443]
        );
        assert_eq!(deduplicate_tcp_ports(None, &[80, 80, 443]), vec![80, 443]);
    }

    #[tokio::test]
    async fn tcp_probe_phase_aborts_immediately_on_shutdown() {
        let shutdown = tokio_util::sync::CancellationToken::new();
        let trigger = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            trigger.cancel();
        });

        let ports: Vec<u16> = (10001..10033).collect();
        let started = std::time::Instant::now();
        // TEST-NET-3 address (RFC 5737) drops/stalls connections so shutdown cancellation is exercised.
        let result = probe_tcp_ports_bounded(
            Uuid::new_v4(),
            "203.0.113.1".parse().unwrap(),
            &ports,
            std::time::Duration::from_secs(10),
            &shutdown,
        )
        .await;
        assert!(
            result.is_none(),
            "TCP probes must abort on shutdown cancellation"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_millis(500),
            "shutdown abort took too long: {:?}",
            started.elapsed()
        );
    }
}
