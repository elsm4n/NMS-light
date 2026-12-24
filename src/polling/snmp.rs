use std::{
    collections::{BTreeMap, HashMap, HashSet},
    future::Future,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};

use async_snmp::{
    Auth, AuthProtocol, Client, PrivProtocol, Retry, UsmConfig, Value, VarBind, WalkOptions, oid,
};
use serde_json::{Value as JsonValue, json};
use tokio::{sync::Mutex, time};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::crypto::SecretCipher;

use super::{CounterSample, PollDevice, PollMetric, SnmpData, metric_with_series, run_cancellable};

const MAX_WALK_RESULTS: usize = 4096;
const INTERFACE_METADATA_CACHE_TTL: Duration = Duration::from_secs(900);
const MAX_INTERFACE_METADATA_CACHE_ENTRIES: usize = 1024;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum SnmpProbeError {
    Credentials(&'static str),
    Transport {
        stage: &'static str,
        category: &'static str,
    },
}

#[derive(Debug)]
pub(super) struct SnmpPollOutput {
    pub(super) data: SnmpData,
    pub(super) extra_metrics: Vec<PollMetric>,
    pub(super) counter_samples: Vec<CounterSample>,
}

#[derive(Debug)]
pub(super) enum SnmpPollOutcome {
    Success(SnmpPollOutput),
    Cancelled,
    Failed(SnmpProbeError),
    TimedOut,
}

/// Boundary isolating `async-snmp` (pre-1.0) from polling orchestration so the scheduler
/// and poll pipeline can be unit-tested with mock implementations.
pub(super) trait SnmpPoller: Send + Sync {
    fn poll_device_snmp<'a>(
        &'a self,
        cipher: &'a SecretCipher,
        device: &'a PollDevice,
        timeout: Duration,
        shutdown: &'a CancellationToken,
    ) -> Pin<Box<dyn Future<Output = SnmpPollOutcome> + Send + 'a>>;
}

#[derive(Default)]
pub(super) struct AsyncSnmpPoller {
    interface_cache: Arc<InterfaceMetadataCache>,
}

impl SnmpPoller for AsyncSnmpPoller {
    fn poll_device_snmp<'a>(
        &'a self,
        cipher: &'a SecretCipher,
        device: &'a PollDevice,
        timeout: Duration,
        shutdown: &'a CancellationToken,
    ) -> Pin<Box<dyn Future<Output = SnmpPollOutcome> + Send + 'a>> {
        Box::pin(async move {
            let Some(base_result) = run_cancellable(
                shutdown,
                time::timeout(timeout, probe_snmp_base(cipher, device)),
            )
            .await
            else {
                return SnmpPollOutcome::Cancelled;
            };

            match base_result {
                Ok(Ok((client, data))) => {
                    match collect_optional_snmp(
                        device.id,
                        &client,
                        timeout,
                        &self.interface_cache,
                        shutdown,
                    )
                    .await
                    {
                        Some((extra_metrics, counter_samples)) => {
                            SnmpPollOutcome::Success(SnmpPollOutput {
                                data,
                                extra_metrics,
                                counter_samples,
                            })
                        }
                        None => SnmpPollOutcome::Cancelled,
                    }
                }
                Ok(Err(error)) => SnmpPollOutcome::Failed(error),
                Err(_) => SnmpPollOutcome::TimedOut,
            }
        })
    }
}

#[derive(Debug, Clone)]
struct CachedInterfaceMetadata {
    fetched_at: Instant,
    names: BTreeMap<u32, String>,
    descriptions: BTreeMap<u32, String>,
}

#[derive(Default)]
struct InterfaceMetadataCache {
    entries: Mutex<HashMap<Uuid, CachedInterfaceMetadata>>,
}

impl InterfaceMetadataCache {
    async fn get_if_fresh(
        &self,
        device_id: Uuid,
        now: Instant,
    ) -> Option<(BTreeMap<u32, String>, BTreeMap<u32, String>)> {
        let entries = self.entries.lock().await;
        let entry = entries.get(&device_id)?;
        if now.saturating_duration_since(entry.fetched_at) < INTERFACE_METADATA_CACHE_TTL {
            Some((entry.names.clone(), entry.descriptions.clone()))
        } else {
            None
        }
    }

    async fn insert(
        &self,
        device_id: Uuid,
        now: Instant,
        names: BTreeMap<u32, String>,
        descriptions: BTreeMap<u32, String>,
    ) {
        let mut entries = self.entries.lock().await;
        if entries.len() >= MAX_INTERFACE_METADATA_CACHE_ENTRIES
            && !entries.contains_key(&device_id)
        {
            entries.retain(|_, entry| {
                now.saturating_duration_since(entry.fetched_at) < INTERFACE_METADATA_CACHE_TTL
            });
            if entries.len() >= MAX_INTERFACE_METADATA_CACHE_ENTRIES
                && let Some(oldest) = entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.fetched_at)
                    .map(|(id, _)| *id)
            {
                entries.remove(&oldest);
            }
        }
        entries.insert(
            device_id,
            CachedInterfaceMetadata {
                fetched_at: now,
                names,
                descriptions,
            },
        );
    }
}

fn classify_snmp_error(error: &async_snmp::Error) -> &'static str {
    match error {
        async_snmp::Error::Timeout { .. } => "timeout",
        async_snmp::Error::Auth { .. } => "authentication_failed",
        async_snmp::Error::Snmp { .. } => "snmp_protocol_error",
        async_snmp::Error::Network { .. } => "network_error",
        async_snmp::Error::MalformedResponse { .. } => "malformed_response",
        async_snmp::Error::Config(_) => "client_config_error",
        _ => "snmp_transport_error",
    }
}

async fn probe_snmp_base(
    cipher: &SecretCipher,
    device: &PollDevice,
) -> Result<(Client, SnmpData), SnmpProbeError> {
    let auth = build_snmp_auth(cipher, device)?;
    let timeout = Duration::from_millis(device.probe_timeout_ms as u64);
    let target = (device.ip_address.as_str(), device.snmp_port as u16);
    let client = Client::builder(target, auth)
        .request_timeout(timeout)
        .retry(Retry::none())
        .connect()
        .await
        .map_err(|error| SnmpProbeError::Transport {
            stage: "connect",
            category: classify_snmp_error(&error),
        })?;
    let response =
        client
            .get_many(&system_oids())
            .await
            .map_err(|error| SnmpProbeError::Transport {
                stage: "get_system_oids",
                category: classify_snmp_error(&error),
            })?;
    Ok((client, parse_snmp_bindings(&response.varbinds)))
}

fn build_snmp_auth(cipher: &SecretCipher, device: &PollDevice) -> Result<Auth, SnmpProbeError> {
    match device.snmp_version.as_deref() {
        Some("v2c") => {
            let ciphertext = device.snmp_v2c_community_ciphertext.as_deref().ok_or(
                SnmpProbeError::Credentials("SNMP v2c community ciphertext is missing"),
            )?;
            let aad = format!("device:{}:snmp_v2c_community", device.id);
            let community = cipher
                .decrypt_string(aad.as_bytes(), ciphertext)
                .map_err(|_| SnmpProbeError::Credentials("SNMP v2c community decryption failed"))?;
            Ok(Auth::v2c(community))
        }
        Some("v3") => {
            let username = device
                .snmp_v3_username
                .as_deref()
                .ok_or(SnmpProbeError::Credentials("SNMP v3 username is missing"))?;
            let auth_protocol = device
                .snmp_v3_auth_protocol
                .as_deref()
                .and_then(parse_auth_protocol)
                .ok_or(SnmpProbeError::Credentials(
                    "SNMP v3 auth protocol is unsupported",
                ))?;
            let auth_ciphertext = device.snmp_v3_auth_secret_ciphertext.as_deref().ok_or(
                SnmpProbeError::Credentials("SNMP v3 auth ciphertext is missing"),
            )?;
            let auth_aad = format!("device:{}:snmp_v3_auth_secret", device.id);
            let auth_secret = cipher
                .decrypt_string(auth_aad.as_bytes(), auth_ciphertext)
                .map_err(|_| {
                    SnmpProbeError::Credentials("SNMP v3 auth secret decryption failed")
                })?;
            let config = match device.snmp_v3_priv_protocol.as_deref() {
                Some(protocol_name) => {
                    let protocol = parse_priv_protocol(protocol_name).ok_or(
                        SnmpProbeError::Credentials("SNMP v3 privacy protocol is unsupported"),
                    )?;
                    let priv_ciphertext = device.snmp_v3_priv_secret_ciphertext.as_deref().ok_or(
                        SnmpProbeError::Credentials("SNMP v3 privacy ciphertext is missing"),
                    )?;
                    let priv_aad = format!("device:{}:snmp_v3_priv_secret", device.id);
                    let priv_secret = cipher
                        .decrypt_string(priv_aad.as_bytes(), priv_ciphertext)
                        .map_err(|_| {
                            SnmpProbeError::Credentials("SNMP v3 privacy secret decryption failed")
                        })?;
                    UsmConfig::new(username.to_owned())
                        .auth_priv(auth_protocol, auth_secret, protocol, priv_secret)
                        .map_err(|_| {
                            SnmpProbeError::Credentials(
                                "SNMP v3 credential configuration is invalid",
                            )
                        })?
                }
                None => UsmConfig::new(username.to_owned())
                    .auth(auth_protocol, auth_secret)
                    .map_err(|_| {
                        SnmpProbeError::Credentials("SNMP v3 credential configuration is invalid")
                    })?,
            };
            Ok(Auth::from(config))
        }
        Some(_) => Err(SnmpProbeError::Credentials(
            "stored SNMP version is unsupported",
        )),
        None => Err(SnmpProbeError::Credentials(
            "SNMP is not configured for this device",
        )),
    }
}

fn parse_auth_protocol(value: &str) -> Option<AuthProtocol> {
    match value {
        "md5" => Some(AuthProtocol::Md5),
        "sha1" => Some(AuthProtocol::Sha1),
        "sha224" => Some(AuthProtocol::Sha224),
        "sha256" => Some(AuthProtocol::Sha256),
        "sha384" => Some(AuthProtocol::Sha384),
        "sha512" => Some(AuthProtocol::Sha512),
        _ => None,
    }
}

fn parse_priv_protocol(value: &str) -> Option<PrivProtocol> {
    match value {
        "des" => Some(PrivProtocol::Des),
        "3des" => Some(PrivProtocol::Des3),
        "aes128" => Some(PrivProtocol::Aes128),
        "aes192" => Some(PrivProtocol::Aes192Blumenthal),
        "aes192c" => Some(PrivProtocol::Aes192Reeder),
        "aes256" => Some(PrivProtocol::Aes256Blumenthal),
        "aes256c" => Some(PrivProtocol::Aes256Reeder),
        _ => None,
    }
}

fn parse_snmp_bindings(bindings: &[VarBind]) -> SnmpData {
    let mut data = SnmpData::default();
    let [sys_descr_oid, sys_uptime_oid, sys_name_oid] = system_oids();
    for binding in bindings {
        if binding.oid == sys_descr_oid {
            data.sys_descr = bounded_octet_string(&binding.value, 4096);
        } else if binding.oid == sys_name_oid {
            data.sys_name = bounded_octet_string(&binding.value, 253);
        } else if binding.oid == sys_uptime_oid {
            data.uptime_ticks = binding.value.as_u32();
            data.uptime_seconds = data
                .uptime_ticks
                .map(|centiseconds| f64::from(centiseconds) / 100.0);
        }
    }
    data
}

fn system_oids() -> [async_snmp::Oid; 3] {
    [
        oid!(1, 3, 6, 1, 2, 1, 1, 1, 0),
        oid!(1, 3, 6, 1, 2, 1, 1, 3, 0),
        oid!(1, 3, 6, 1, 2, 1, 1, 5, 0),
    ]
}

#[derive(Debug, Clone, PartialEq)]
struct RamUsageSample {
    used_percent: f64,
    labels: JsonValue,
}

async fn collect_optional_snmp_groups<FCpu, FRam, FIf>(
    device_id: Uuid,
    group_timeout: Duration,
    shutdown: &CancellationToken,
    cpu_future: FCpu,
    ram_future: FRam,
    interfaces_future: FIf,
) -> Option<(Vec<PollMetric>, Vec<CounterSample>)>
where
    FCpu: Future<Output = Vec<VarBind>>,
    FRam: Future<Output = Option<RamUsageSample>>,
    FIf: Future<Output = Vec<CounterSample>>,
{
    let (cpu_res, ram_res, if_res) = tokio::join!(
        run_cancellable(shutdown, time::timeout(group_timeout, cpu_future)),
        run_cancellable(shutdown, time::timeout(group_timeout, ram_future)),
        run_cancellable(shutdown, time::timeout(group_timeout, interfaces_future)),
    );
    if shutdown.is_cancelled() {
        return None;
    }

    let mut metrics = Vec::with_capacity(2);
    match cpu_res {
        Some(Ok(cpu)) => {
            if let Some(cpu_percent) = average_cpu_percent(&cpu) {
                metrics.push(metric_with_series(
                    "snmp_cpu_percent",
                    cpu_percent,
                    Some("percent"),
                    "snmp",
                    String::new(),
                    json!({"probe": "snmp", "source": "hrProcessorLoad"}),
                ));
            }
        }
        Some(Err(_)) => {
            tracing::debug!(device_id = %device_id, group = "cpu", "optional SNMP walk group timed out");
        }
        None => return None,
    }

    match ram_res {
        Some(Ok(Some(ram))) => {
            metrics.push(metric_with_series(
                "snmp_memory_used_percent",
                ram.used_percent,
                Some("percent"),
                "snmp",
                String::new(),
                ram.labels,
            ));
        }
        Some(Ok(None)) => {}
        Some(Err(_)) => {
            tracing::debug!(device_id = %device_id, group = "ram", "optional SNMP walk group timed out");
        }
        None => return None,
    }

    let counters = match if_res {
        Some(Ok(counters)) => counters,
        Some(Err(_)) => {
            tracing::debug!(device_id = %device_id, group = "interfaces", "optional SNMP walk group timed out");
            Vec::new()
        }
        None => return None,
    };

    Some((metrics, counters))
}

async fn collect_ram_usage(client: &Client) -> Option<RamUsageSample> {
    let ucd_oids = ucd_memory_oids();
    match client.get_many(&ucd_oids).await {
        Ok(response) => {
            if let Some(sample) = ucd_ram_used_percent(&response.varbinds) {
                return Some(sample);
            }
        }
        Err(error) => {
            tracing::debug!(table = "ucdSnmpMemory", error = %error, "optional UCD-SNMP memory GET unavailable");
        }
    }

    let (storage_types, storage_sizes, storage_used) = tokio::join!(
        walk_optional(client, hr_storage_type_oid(), "hrStorageType"),
        walk_optional(client, hr_storage_size_oid(), "hrStorageSize"),
        walk_optional(client, hr_storage_used_oid(), "hrStorageUsed"),
    );
    ram_used_percent(&storage_types, &storage_sizes, &storage_used).map(
        |(used_percent, storage_index)| RamUsageSample {
            used_percent,
            labels: json!({
                "probe": "snmp",
                "source": "hrStorageTable",
                "hrStorageIndex": storage_index,
                "excludes_buffers_cache": false
            }),
        },
    )
}

async fn collect_optional_snmp(
    device_id: Uuid,
    client: &Client,
    group_timeout: Duration,
    interface_cache: &InterfaceMetadataCache,
    shutdown: &CancellationToken,
) -> Option<(Vec<PollMetric>, Vec<CounterSample>)> {
    let cpu_future = walk_optional(client, hr_processor_load_oid(), "hrProcessorLoad");
    let ram_future = collect_ram_usage(client);
    let interfaces_future = collect_interface_counters(device_id, client, interface_cache);

    collect_optional_snmp_groups(
        device_id,
        group_timeout,
        shutdown,
        cpu_future,
        ram_future,
        interfaces_future,
    )
    .await
}

async fn collect_interface_counters(
    device_id: Uuid,
    client: &Client,
    interface_cache: &InterfaceMetadataCache,
) -> Vec<CounterSample> {
    let (hc_in, hc_out, discontinuities) = tokio::join!(
        walk_optional(client, if_hc_in_octets_oid(), "ifHCInOctets"),
        walk_optional(client, if_hc_out_octets_oid(), "ifHCOutOctets"),
        walk_optional(
            client,
            if_counter_discontinuity_oid(),
            "ifCounterDiscontinuityTime"
        ),
    );

    let hc_in_root = if_hc_in_octets_oid();
    let hc_out_root = if_hc_out_octets_oid();
    let high_in = counter64_column(&hc_in_root, &hc_in);
    let high_out = counter64_column(&hc_out_root, &hc_out);

    // Skip legacy 32-bit octet table walks when 64-bit HC counters are already present.
    let (in_octets, out_octets) = tokio::join!(
        async {
            if high_in.is_empty() {
                walk_optional(client, if_in_octets_oid(), "ifInOctets").await
            } else {
                Vec::new()
            }
        },
        async {
            if high_out.is_empty() {
                walk_optional(client, if_out_octets_oid(), "ifOutOctets").await
            } else {
                Vec::new()
            }
        }
    );

    let in_root = if_in_octets_oid();
    let out_root = if_out_octets_oid();
    let low_in = counter32_column(&in_root, &in_octets);
    let low_out = counter32_column(&out_root, &out_octets);
    let discontinuity_root = if_counter_discontinuity_oid();
    let discontinuity_by_index = numeric_column(&discontinuity_root, &discontinuities);

    let observed_indexes = high_in
        .keys()
        .chain(high_out.keys())
        .chain(low_in.keys())
        .chain(low_out.keys())
        .copied()
        .collect::<HashSet<_>>();
    if observed_indexes.is_empty() {
        return Vec::new();
    }

    let now = Instant::now();
    let cached = interface_cache.get_if_fresh(device_id, now).await;
    let (name_by_index, descr_by_index) = match cached {
        Some((names, descriptions))
            if observed_indexes
                .iter()
                .all(|index| names.contains_key(index) || descriptions.contains_key(index)) =>
        {
            (names, descriptions)
        }
        _ => {
            let (names, descriptions) = tokio::join!(
                walk_optional(client, if_name_oid(), "ifName"),
                walk_optional(client, if_descr_oid(), "ifDescr"),
            );
            let name_map = text_column(&if_name_oid(), &names, 255);
            let descr_map = text_column(&if_descr_oid(), &descriptions, 255);
            if !name_map.is_empty() || !descr_map.is_empty() {
                interface_cache
                    .insert(device_id, now, name_map.clone(), descr_map.clone())
                    .await;
            }
            (name_map, descr_map)
        }
    };

    build_interface_counter_samples(
        &high_in,
        &high_out,
        &low_in,
        &low_out,
        &name_by_index,
        &descr_by_index,
        &discontinuity_by_index,
    )
}

async fn walk_optional(
    client: &Client,
    root: async_snmp::Oid,
    table: &'static str,
) -> Vec<VarBind> {
    let options = WalkOptions {
        result_limit: Some(MAX_WALK_RESULTS),
        max_repetitions: 25,
        ..WalkOptions::default()
    };
    match client.walk_with(root, options) {
        Ok(stream) => match stream.collect().await {
            Ok(bindings) => bindings,
            Err(error) => {
                tracing::debug!(table, error = %error, "optional SNMP table walk failed");
                Vec::new()
            }
        },
        Err(error) => {
            tracing::debug!(table, error = %error, "optional SNMP table walk unavailable");
            Vec::new()
        }
    }
}

fn average_cpu_percent(bindings: &[VarBind]) -> Option<f64> {
    let root = hr_processor_load_oid();
    let values = bindings
        .iter()
        .filter(|binding| table_index(binding, &root).is_some())
        .filter_map(|binding| binding.value.as_u32())
        .filter(|value| *value <= 100)
        .map(f64::from)
        .collect::<Vec<_>>();
    (!values.is_empty()).then(|| values.iter().sum::<f64>() / values.len() as f64)
}

fn ucd_ram_used_percent(bindings: &[VarBind]) -> Option<RamUsageSample> {
    let [total_oid, avail_oid, buffer_oid, cached_oid] = ucd_memory_oids();
    let mut total_kb: Option<u64> = None;
    let mut avail_kb: Option<u64> = None;
    let mut buffer_kb: Option<u64> = None;
    let mut cached_kb: Option<u64> = None;

    for binding in bindings {
        let Some(value) = binding
            .value
            .as_i32()
            .and_then(|v| u64::try_from(v).ok())
            .or_else(|| binding.value.as_u64())
        else {
            continue;
        };
        if binding.oid == total_oid {
            total_kb = Some(value);
        } else if binding.oid == avail_oid {
            avail_kb = Some(value);
        } else if binding.oid == buffer_oid {
            buffer_kb = Some(value);
        } else if binding.oid == cached_oid {
            cached_kb = Some(value);
        }
    }

    let total = total_kb.filter(|&v| v > 0)?;
    let avail = avail_kb.filter(|&v| v <= total)?;
    let reclaimable_free = avail
        .saturating_add(buffer_kb.unwrap_or(0))
        .saturating_add(cached_kb.unwrap_or(0))
        .min(total);
    let effective_used = total.saturating_sub(reclaimable_free);
    let used_percent = (effective_used as f64) * 100.0 / (total as f64);
    let excludes_buffers_cache = buffer_kb.is_some() || cached_kb.is_some();

    Some(RamUsageSample {
        used_percent,
        labels: json!({
            "probe": "snmp",
            "source": "ucdSnmpMemory",
            "excludes_buffers_cache": excludes_buffers_cache
        }),
    })
}

fn ram_used_percent(types: &[VarBind], sizes: &[VarBind], used: &[VarBind]) -> Option<(f64, u32)> {
    let type_root = hr_storage_type_oid();
    let size_root = hr_storage_size_oid();
    let used_root = hr_storage_used_oid();
    let ram_type = hr_storage_ram_type_oid();
    let ram_indexes = types
        .iter()
        .filter_map(|binding| {
            let index = table_index(binding, &type_root)?;
            (binding.value.as_oid() == Some(&ram_type)).then_some(index)
        })
        .collect::<HashSet<_>>();
    let size_by_index = numeric_column(&size_root, sizes);
    let used_by_index = numeric_column(&used_root, used);
    ram_indexes
        .into_iter()
        .filter_map(|index| {
            let size = size_by_index.get(&index).copied()?;
            let used = used_by_index.get(&index).copied()?;
            (size > 0 && used <= size).then_some((f64::from(used) * 100.0 / f64::from(size), index))
        })
        .min_by_key(|(_, index)| *index)
}

fn numeric_column(root: &async_snmp::Oid, bindings: &[VarBind]) -> BTreeMap<u32, u32> {
    bindings
        .iter()
        .filter_map(|binding| Some((table_index(binding, root)?, binding.value.as_u32()?)))
        .collect()
}

#[cfg(test)]
fn interface_counter_samples(
    hc_in: &[VarBind],
    hc_out: &[VarBind],
    in_octets: &[VarBind],
    out_octets: &[VarBind],
    names: &[VarBind],
    descriptions: &[VarBind],
    discontinuities: &[VarBind],
) -> Vec<CounterSample> {
    let hc_in_root = if_hc_in_octets_oid();
    let hc_out_root = if_hc_out_octets_oid();
    let in_root = if_in_octets_oid();
    let out_root = if_out_octets_oid();
    let name_root = if_name_oid();
    let descr_root = if_descr_oid();
    let discontinuity_root = if_counter_discontinuity_oid();
    let high_in = counter64_column(&hc_in_root, hc_in);
    let high_out = counter64_column(&hc_out_root, hc_out);
    let low_in = counter32_column(&in_root, in_octets);
    let low_out = counter32_column(&out_root, out_octets);
    let name_by_index = text_column(&name_root, names, 255);
    let descr_by_index = text_column(&descr_root, descriptions, 255);
    let discontinuity_by_index = numeric_column(&discontinuity_root, discontinuities);
    build_interface_counter_samples(
        &high_in,
        &high_out,
        &low_in,
        &low_out,
        &name_by_index,
        &descr_by_index,
        &discontinuity_by_index,
    )
}

fn build_interface_counter_samples(
    high_in: &BTreeMap<u32, u64>,
    high_out: &BTreeMap<u32, u64>,
    low_in: &BTreeMap<u32, u64>,
    low_out: &BTreeMap<u32, u64>,
    name_by_index: &BTreeMap<u32, String>,
    descr_by_index: &BTreeMap<u32, String>,
    discontinuity_by_index: &BTreeMap<u32, u32>,
) -> Vec<CounterSample> {
    let indexes = high_in
        .keys()
        .chain(high_out.keys())
        .chain(low_in.keys())
        .chain(low_out.keys())
        .copied()
        .collect::<HashSet<_>>();

    let mut samples = Vec::with_capacity(indexes.len() * 2);
    for index in indexes {
        let Some(if_index) = i32::try_from(index).ok() else {
            continue;
        };
        let if_name = name_by_index.get(&index).cloned();
        let if_descr = descr_by_index.get(&index).cloned();
        let discontinuity_ticks = discontinuity_by_index.get(&index).copied();
        if let Some(value) = high_in.get(&index).copied() {
            samples.push(CounterSample {
                if_index,
                direction: "in",
                value,
                bits: 64,
                if_name: if_name.clone(),
                if_descr: if_descr.clone(),
                discontinuity_ticks,
            });
        } else if let Some(value) = low_in.get(&index).copied() {
            samples.push(CounterSample {
                if_index,
                direction: "in",
                value,
                bits: 32,
                if_name: if_name.clone(),
                if_descr: if_descr.clone(),
                discontinuity_ticks,
            });
        }
        if let Some(value) = high_out.get(&index).copied() {
            samples.push(CounterSample {
                if_index,
                direction: "out",
                value,
                bits: 64,
                if_name: if_name.clone(),
                if_descr: if_descr.clone(),
                discontinuity_ticks,
            });
        } else if let Some(value) = low_out.get(&index).copied() {
            samples.push(CounterSample {
                if_index,
                direction: "out",
                value,
                bits: 32,
                if_name,
                if_descr,
                discontinuity_ticks,
            });
        }
    }
    samples
}

fn counter64_column(root: &async_snmp::Oid, bindings: &[VarBind]) -> BTreeMap<u32, u64> {
    bindings
        .iter()
        .filter_map(|binding| Some((table_index(binding, root)?, binding.value.as_u64()?)))
        .collect()
}

fn counter32_column(root: &async_snmp::Oid, bindings: &[VarBind]) -> BTreeMap<u32, u64> {
    bindings
        .iter()
        .filter_map(|binding| {
            let index = table_index(binding, root)?;
            match binding.value {
                Value::Counter32(value) => Some((index, u64::from(value))),
                _ => None,
            }
        })
        .collect()
}

fn text_column(
    root: &async_snmp::Oid,
    bindings: &[VarBind],
    max_chars: usize,
) -> BTreeMap<u32, String> {
    bindings
        .iter()
        .filter_map(|binding| {
            Some((
                table_index(binding, root)?,
                bounded_octet_string(&binding.value, max_chars)?,
            ))
        })
        .collect()
}

fn table_index(binding: &VarBind, root: &async_snmp::Oid) -> Option<u32> {
    let suffix = binding.oid.strip_prefix(root)?;
    match suffix.arcs() {
        [index] if *index > 0 => Some(*index),
        _ => None,
    }
}

fn ucd_memory_oids() -> [async_snmp::Oid; 4] {
    [
        oid!(1, 3, 6, 1, 4, 1, 2021, 4, 5, 0),  // memTotalReal.0
        oid!(1, 3, 6, 1, 4, 1, 2021, 4, 6, 0),  // memAvailReal.0
        oid!(1, 3, 6, 1, 4, 1, 2021, 4, 14, 0), // memBuffer.0
        oid!(1, 3, 6, 1, 4, 1, 2021, 4, 15, 0), // memCached.0
    ]
}

fn hr_processor_load_oid() -> async_snmp::Oid {
    oid!(1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2)
}
fn hr_storage_type_oid() -> async_snmp::Oid {
    oid!(1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 2)
}
fn hr_storage_size_oid() -> async_snmp::Oid {
    oid!(1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 5)
}
fn hr_storage_used_oid() -> async_snmp::Oid {
    oid!(1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 6)
}
fn hr_storage_ram_type_oid() -> async_snmp::Oid {
    oid!(1, 3, 6, 1, 2, 1, 25, 2, 1, 2)
}
fn if_in_octets_oid() -> async_snmp::Oid {
    oid!(1, 3, 6, 1, 2, 1, 2, 2, 1, 10)
}
fn if_out_octets_oid() -> async_snmp::Oid {
    oid!(1, 3, 6, 1, 2, 1, 2, 2, 1, 16)
}
fn if_hc_in_octets_oid() -> async_snmp::Oid {
    oid!(1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6)
}
fn if_hc_out_octets_oid() -> async_snmp::Oid {
    oid!(1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 10)
}
fn if_name_oid() -> async_snmp::Oid {
    oid!(1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1)
}
fn if_descr_oid() -> async_snmp::Oid {
    oid!(1, 3, 6, 1, 2, 1, 2, 2, 1, 2)
}
fn if_counter_discontinuity_oid() -> async_snmp::Oid {
    oid!(1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 19)
}

fn bounded_octet_string(value: &Value, max_chars: usize) -> Option<String> {
    let value = value.as_str()?.trim();
    if value.is_empty() {
        return None;
    }
    let bounded = value.chars().take(max_chars).collect::<String>();
    Some(bounded)
}

#[cfg(test)]
mod tests {
    use async_snmp::{Value, VarBind};
    use uuid::Uuid;

    use crate::{
        crypto::SecretCipher,
        polling::{CounterSample, PollDevice, metric_with_series},
    };

    use super::{
        RamUsageSample, SnmpProbeError, average_cpu_percent, build_snmp_auth,
        collect_optional_snmp_groups, hr_processor_load_oid, hr_storage_ram_type_oid,
        hr_storage_size_oid, hr_storage_type_oid, hr_storage_used_oid, if_hc_in_octets_oid,
        if_in_octets_oid, if_name_oid, if_out_octets_oid, interface_counter_samples,
        parse_auth_protocol, parse_priv_protocol, parse_snmp_bindings, ram_used_percent,
        system_oids, table_index, ucd_memory_oids, ucd_ram_used_percent,
    };

    #[test]
    fn averages_valid_hr_processor_load_rows() {
        let root = hr_processor_load_oid();
        assert_eq!(
            average_cpu_percent(&[
                VarBind::new(root.child(1), Value::Integer(25)),
                VarBind::new(root.child(2), Value::Integer(75)),
                VarBind::new(root.child(3), Value::Integer(101)),
            ]),
            Some(50.0)
        );
        assert_eq!(average_cpu_percent(&[]), None);
    }

    #[test]
    fn accepts_only_a_single_positive_table_index_suffix() {
        let root = hr_processor_load_oid();
        assert_eq!(
            table_index(&VarBind::new(root.child(1), Value::Integer(20)), &root),
            Some(1)
        );
        assert_eq!(
            table_index(&VarBind::new(root.child(0), Value::Integer(20)), &root),
            None
        );
        assert_eq!(
            table_index(
                &VarBind::new(root.child(1).child(2), Value::Integer(20)),
                &root
            ),
            None
        );
    }

    #[test]
    fn selects_ram_storage_and_ignores_non_ram_rows() {
        let type_root = hr_storage_type_oid();
        let size_root = hr_storage_size_oid();
        let used_root = hr_storage_used_oid();
        let ram_type = hr_storage_ram_type_oid();
        let disk_type = ram_type.child(999);
        let result = ram_used_percent(
            &[
                VarBind::new(type_root.child(1), Value::ObjectIdentifier(ram_type)),
                VarBind::new(type_root.child(2), Value::ObjectIdentifier(disk_type)),
            ],
            &[
                VarBind::new(size_root.child(1), Value::Integer(100)),
                VarBind::new(size_root.child(2), Value::Integer(100)),
            ],
            &[
                VarBind::new(used_root.child(1), Value::Integer(40)),
                VarBind::new(used_root.child(2), Value::Integer(99)),
            ],
        );
        assert_eq!(result, Some((40.0, 1)));
    }

    #[test]
    fn prefers_hc_interface_counters_and_keeps_ifindex_series_identity() {
        let samples = interface_counter_samples(
            &[VarBind::new(
                if_hc_in_octets_oid().child(7),
                Value::Counter64(9_000_000_000),
            )],
            &[],
            &[VarBind::new(
                if_in_octets_oid().child(7),
                Value::Counter32(123),
            )],
            &[VarBind::new(
                if_out_octets_oid().child(7),
                Value::Counter32(456),
            )],
            &[VarBind::new(
                if_name_oid().child(7),
                Value::OctetString("eth7".into()),
            )],
            &[],
            &[],
        );
        let inbound = samples.iter().find(|sample| sample.direction == "in");
        let outbound = samples.iter().find(|sample| sample.direction == "out");
        assert_eq!(inbound.map(|sample| sample.value), Some(9_000_000_000));
        assert_eq!(inbound.map(|sample| sample.bits), Some(64));
        assert_eq!(
            inbound.and_then(|sample| sample.if_name.as_deref()),
            Some("eth7")
        );
        assert_eq!(outbound.map(|sample| sample.value), Some(456));
        assert_eq!(outbound.map(|sample| sample.bits), Some(32));

        let metric = metric_with_series(
            "snmp_if_in_bps",
            1.0,
            Some("bps"),
            "snmp",
            "ifIndex=7".to_owned(),
            serde_json::json!({"ifIndex": 7}),
        );
        assert_eq!(metric.series_key, "ifIndex=7");
    }

    #[test]
    fn maps_supported_snmpv3_authentication_protocols() {
        assert_eq!(
            parse_auth_protocol("md5"),
            Some(async_snmp::AuthProtocol::Md5)
        );
        assert_eq!(
            parse_auth_protocol("sha1"),
            Some(async_snmp::AuthProtocol::Sha1)
        );
        assert_eq!(
            parse_auth_protocol("sha224"),
            Some(async_snmp::AuthProtocol::Sha224)
        );
        assert_eq!(
            parse_auth_protocol("sha256"),
            Some(async_snmp::AuthProtocol::Sha256)
        );
        assert_eq!(
            parse_auth_protocol("sha384"),
            Some(async_snmp::AuthProtocol::Sha384)
        );
        assert_eq!(
            parse_auth_protocol("sha512"),
            Some(async_snmp::AuthProtocol::Sha512)
        );
        assert_eq!(parse_auth_protocol("unsupported"), None);
    }

    #[test]
    fn maps_supported_snmpv3_privacy_protocols() {
        assert_eq!(
            parse_priv_protocol("des"),
            Some(async_snmp::PrivProtocol::Des)
        );
        assert_eq!(
            parse_priv_protocol("3des"),
            Some(async_snmp::PrivProtocol::Des3)
        );
        assert_eq!(
            parse_priv_protocol("aes128"),
            Some(async_snmp::PrivProtocol::Aes128)
        );
        assert_eq!(
            parse_priv_protocol("aes192"),
            Some(async_snmp::PrivProtocol::Aes192Blumenthal)
        );
        assert_eq!(
            parse_priv_protocol("aes192c"),
            Some(async_snmp::PrivProtocol::Aes192Reeder)
        );
        assert_eq!(
            parse_priv_protocol("aes256"),
            Some(async_snmp::PrivProtocol::Aes256Blumenthal)
        );
        assert_eq!(
            parse_priv_protocol("aes256c"),
            Some(async_snmp::PrivProtocol::Aes256Reeder)
        );
        assert_eq!(parse_priv_protocol("unsupported"), None);
    }

    #[test]
    fn calculates_ucd_linux_ram_excluding_buffers_and_cache() {
        let [total_oid, avail_oid, buffer_oid, cached_oid] = ucd_memory_oids();
        let bindings = [
            VarBind::new(total_oid.clone(), Value::Integer(16_000_000)),
            VarBind::new(avail_oid.clone(), Value::Integer(1_000_000)),
            VarBind::new(buffer_oid, Value::Integer(1_000_000)),
            VarBind::new(cached_oid, Value::Integer(10_000_000)),
        ];
        let sample = ucd_ram_used_percent(&bindings)
            .expect("UCD-SNMP Linux memory sample should be computed");
        assert!((sample.used_percent - 25.0).abs() < 0.001);
        assert_eq!(sample.labels["source"], "ucdSnmpMemory");
        assert_eq!(sample.labels["excludes_buffers_cache"], true);

        let missing = [
            VarBind::new(total_oid, Value::NoSuchObject),
            VarBind::new(avail_oid, Value::NoSuchObject),
        ];
        assert!(ucd_ram_used_percent(&missing).is_none());
    }

    #[test]
    fn parses_system_identity_and_uptime_from_snmp_bindings() {
        let [sys_descr, sys_uptime, sys_name] = system_oids();
        let data = parse_snmp_bindings(&[
            VarBind::new(
                sys_descr,
                Value::OctetString("Linux network appliance".into()),
            ),
            VarBind::new(sys_uptime, Value::TimeTicks(123_450)),
            VarBind::new(sys_name, Value::OctetString("edge-sw-01".into())),
        ]);
        assert_eq!(data.sys_descr.as_deref(), Some("Linux network appliance"));
        assert_eq!(data.sys_name.as_deref(), Some("edge-sw-01"));
        assert_eq!(data.uptime_seconds, Some(1234.5));
    }

    #[test]
    fn snmp_credential_errors_never_expose_secret_material() {
        let write_cipher = SecretCipher::new([0x11; 32]);
        let wrong_cipher = SecretCipher::new([0x22; 32]);
        let device_id = Uuid::new_v4();

        let community_secret = "super-secret-community-xyz";
        let community_aad = format!("device:{device_id}:snmp_v2c_community");
        let community_ct = write_cipher
            .encrypt(community_aad.as_bytes(), community_secret.as_bytes())
            .expect("community should encrypt");
        let v2c_device = PollDevice {
            id: device_id,
            ip_address: "10.0.0.10".to_owned(),
            poll_interval_seconds: 30,
            probe_timeout_ms: 1000,
            tcp_probe_ports: vec![],
            snmp_version: Some("v2c".to_owned()),
            snmp_port: 161,
            snmp_v2c_community_ciphertext: Some(community_ct),
            snmp_v3_username: None,
            snmp_v3_auth_protocol: None,
            snmp_v3_auth_secret_ciphertext: None,
            snmp_v3_priv_protocol: None,
            snmp_v3_priv_secret_ciphertext: None,
            ssh_port: 22,
            ssh_username: None,
            ssh_private_key_ciphertext: None,
        };
        let v2c_err = build_snmp_auth(&wrong_cipher, &v2c_device)
            .expect_err("wrong key must fail decryption");
        assert!(matches!(v2c_err, SnmpProbeError::Credentials(_)));
        assert!(!format!("{v2c_err:?}").contains(community_secret));

        let short_auth_secret = "tiny7!!";
        let auth_aad = format!("device:{device_id}:snmp_v3_auth_secret");
        let auth_ct = write_cipher
            .encrypt(auth_aad.as_bytes(), short_auth_secret.as_bytes())
            .expect("auth secret should encrypt");
        let v3_device = PollDevice {
            id: device_id,
            ip_address: "10.0.0.11".to_owned(),
            poll_interval_seconds: 30,
            probe_timeout_ms: 1000,
            tcp_probe_ports: vec![],
            snmp_version: Some("v3".to_owned()),
            snmp_port: 161,
            snmp_v2c_community_ciphertext: None,
            snmp_v3_username: Some("noc-user".to_owned()),
            snmp_v3_auth_protocol: Some("sha256".to_owned()),
            snmp_v3_auth_secret_ciphertext: Some(auth_ct),
            snmp_v3_priv_protocol: None,
            snmp_v3_priv_secret_ciphertext: None,
            ssh_port: 22,
            ssh_username: None,
            ssh_private_key_ciphertext: None,
        };
        let v3_err =
            build_snmp_auth(&write_cipher, &v3_device).expect_err("short USM passphrase must fail");
        assert!(matches!(v3_err, SnmpProbeError::Credentials(_)));
        assert!(!format!("{v3_err:?}").contains(short_auth_secret));
        assert!(!format!("{v3_err:?}").contains("noc-user"));
    }

    #[tokio::test]
    async fn optional_snmp_group_timeout_isolates_slow_mib_and_respects_cancellation() {
        let shutdown = tokio_util::sync::CancellationToken::new();
        let device_id = Uuid::new_v4();

        let (metrics, counters) = collect_optional_snmp_groups(
            device_id,
            std::time::Duration::from_millis(30),
            &shutdown,
            std::future::pending::<Vec<VarBind>>(),
            async move {
                Some(RamUsageSample {
                    used_percent: 50.0,
                    labels: serde_json::json!({
                        "probe": "snmp",
                        "source": "ucdSnmpMemory",
                        "excludes_buffers_cache": true
                    }),
                })
            },
            async {
                vec![CounterSample {
                    if_index: 2,
                    direction: "in",
                    value: 123_456,
                    bits: 64,
                    if_name: Some("eth0".to_owned()),
                    if_descr: Some("Uplink".to_owned()),
                    discontinuity_ticks: Some(0),
                }]
            },
        )
        .await
        .expect("non-cancelled walk should return partial results");

        assert!(
            metrics.iter().any(|m| m.name == "snmp_memory_used_percent"),
            "RAM metric must survive CPU walk timeout"
        );
        assert!(
            !metrics.iter().any(|m| m.name == "snmp_cpu_percent"),
            "timed-out CPU walk should be omitted"
        );
        assert_eq!(
            counters.len(),
            1,
            "interface counters must survive CPU walk timeout"
        );

        let cancelled = tokio_util::sync::CancellationToken::new();
        cancelled.cancel();
        let started = std::time::Instant::now();
        let aborted = collect_optional_snmp_groups(
            device_id,
            std::time::Duration::from_secs(5),
            &cancelled,
            std::future::pending::<Vec<VarBind>>(),
            std::future::pending::<Option<RamUsageSample>>(),
            std::future::pending::<Vec<CounterSample>>(),
        )
        .await;
        assert!(aborted.is_none());
        assert!(started.elapsed() < std::time::Duration::from_millis(100));
    }
}
