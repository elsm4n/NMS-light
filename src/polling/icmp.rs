use std::{
    net::IpAddr,
    sync::atomic::{AtomicU16, Ordering},
    time::Duration,
};

use crate::state::IcmpClients;

static NEXT_PING_IDENTIFIER: AtomicU16 = AtomicU16::new(1);

#[derive(Debug)]
pub(super) enum IcmpProbeError {
    Socket(std::io::Error),
    Ping(surge_ping::SurgeError),
}

pub(super) async fn probe_icmp(
    icmp_clients: &IcmpClients,
    address: IpAddr,
    timeout: Duration,
) -> Result<Duration, IcmpProbeError> {
    use surge_ping::{PingIdentifier, PingSequence};

    let client = icmp_clients
        .get_or_init(address)
        .await
        .map_err(IcmpProbeError::Socket)?;
    let identifier = PingIdentifier(NEXT_PING_IDENTIFIER.fetch_add(1, Ordering::Relaxed));
    let mut pinger = client.pinger(address, identifier).await;
    pinger.timeout(timeout);
    let (_, round_trip) = pinger
        .ping(PingSequence(0), b"rust-nms-poll")
        .await
        .map_err(IcmpProbeError::Ping)?;
    Ok(round_trip)
}
