use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use ipnet::IpNet;
use serde::Deserialize;
use uuid::Uuid;

use crate::{
    auth::AuthUser,
    discovery::{DiscoveryError, is_allowed_subnet, ping_hosts, targets_for_subnet},
    error::ApiError,
    state::{AppState, DiscoveredHost, DiscoveryJob, DiscoveryScanStatus},
};

#[derive(Deserialize)]
pub struct DiscoveryRequest {
    cidr: String,
}

pub async fn scan(
    State(state): State<AppState>,
    user: AuthUser,
    Json(request): Json<DiscoveryRequest>,
) -> Result<(StatusCode, Json<DiscoveryJob>), ApiError> {
    user.require_inventory_write()?;
    if state.discovery_networks.is_empty() {
        return Err(ApiError::Forbidden);
    }

    let subnet = request
        .cidr
        .parse::<IpNet>()
        .map_err(|_| ApiError::BadRequest("cidr must be a valid IPv4 or IPv6 network"))?;
    if !is_allowed_subnet(&subnet, &state.discovery_networks) {
        return Err(ApiError::Forbidden);
    }

    let targets = targets_for_subnet(&subnet)
        .map_err(|_| ApiError::BadRequest("cidr contains more than 1024 host addresses"))?;
    let scanned = targets.len();
    let job = state
        .discovery_jobs
        .start_job(subnet.to_string(), scanned)
        .await
        .ok_or(ApiError::TooManyRequests {
            retry_after_seconds: 5,
        })?;

    let job_id = job.id;
    let worker_state = state.clone();
    tokio::spawn(async move {
        run_discovery_job(worker_state, job_id, targets).await;
    });

    Ok((StatusCode::ACCEPTED, Json(job)))
}

pub async fn get_scan(
    State(state): State<AppState>,
    _user: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<DiscoveryJob>, ApiError> {
    let job = state
        .discovery_jobs
        .get(id)
        .await
        .ok_or(ApiError::NotFound)?;
    Ok(Json(job))
}

async fn run_discovery_job(state: AppState, job_id: Uuid, targets: Vec<std::net::IpAddr>) {
    let reachable = match ping_hosts(
        targets,
        state.icmp_clients.clone(),
        state.discovery_semaphore.clone(),
        state.discovery_max_concurrency,
        state.shutdown.clone(),
    )
    .await
    {
        Ok(reachable) => reachable,
        Err(DiscoveryError::Cancelled) => {
            state
                .discovery_jobs
                .finish_with_status(
                    job_id,
                    DiscoveryScanStatus::Cancelled,
                    Some("discovery scan cancelled during shutdown".to_owned()),
                )
                .await;
            return;
        }
        Err(error) => {
            tracing::error!(job_id = %job_id, error = %error, "discovery scan failed");
            state
                .discovery_jobs
                .finish_with_status(
                    job_id,
                    DiscoveryScanStatus::Failed,
                    Some("discovery scan failed".to_owned()),
                )
                .await;
            return;
        }
    };

    let reachable_count = reachable.len();
    let mut transaction = match state.db.begin().await {
        Ok(tx) => tx,
        Err(error) => {
            tracing::error!(job_id = %job_id, error = %error, "failed to begin discovery persistence transaction");
            state
                .discovery_jobs
                .finish_with_status(
                    job_id,
                    DiscoveryScanStatus::Failed,
                    Some("failed to persist discovered devices".to_owned()),
                )
                .await;
            return;
        }
    };

    let mut hosts = Vec::with_capacity(reachable_count);
    let mut added = 0;
    for address in reachable {
        let ip_network = IpNet::from(address);
        let inserted_id = match sqlx::query_scalar!(
            r#"INSERT INTO devices (
                ip_address, device_type, last_status, last_checked_at, last_seen_at
            ) VALUES ($1, 'other', 'up', now(), now())
            ON CONFLICT (ip_address) WHERE deleted_at IS NULL DO NOTHING
            RETURNING id"#,
            ip_network
        )
        .fetch_optional(&mut *transaction)
        .await
        {
            Ok(id) => id,
            Err(error) => {
                tracing::error!(job_id = %job_id, error = %error, "failed to insert discovered device");
                state
                    .discovery_jobs
                    .finish_with_status(
                        job_id,
                        DiscoveryScanStatus::Failed,
                        Some("failed to persist discovered devices".to_owned()),
                    )
                    .await;
                return;
            }
        };
        let was_added = inserted_id.is_some();
        if was_added {
            added += 1;
        }
        hosts.push(DiscoveredHost {
            ip_address: address.to_string(),
            added: was_added,
        });
    }

    if let Err(error) = transaction.commit().await {
        tracing::error!(job_id = %job_id, error = %error, "failed to commit discovery persistence transaction");
        state
            .discovery_jobs
            .finish_with_status(
                job_id,
                DiscoveryScanStatus::Failed,
                Some("failed to commit discovered devices".to_owned()),
            )
            .await;
        return;
    }

    state
        .discovery_jobs
        .complete(job_id, reachable_count, added, hosts)
        .await;
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use axum::{
        Json,
        extract::{Path, State},
        http::StatusCode,
    };
    use ipnet::IpNet;
    use sqlx::postgres::PgPoolOptions;
    use tokio_util::sync::CancellationToken;
    use uuid::Uuid;

    use crate::{
        auth::{AuthUser, UserRole},
        crypto::SecretCipher,
        state::{AppState, DiscoveryScanStatus},
    };

    use super::{DiscoveryRequest, get_scan, scan};

    #[tokio::test]
    async fn discovery_scan_returns_202_immediately_and_isolates_semaphore_from_polling() {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgresql://postgres:postgres@127.0.0.1:1/rust_nms_unused")
            .expect("lazy pool should construct");
        let shutdown = CancellationToken::new();
        let state = AppState::new(
            pool,
            vec![0x55_u8; 32],
            SecretCipher::new([0x66_u8; 32]),
            vec!["203.0.113.0/24".parse::<IpNet>().unwrap()],
            2,
            shutdown.clone(),
        )
        .with_discovery_concurrency(4);

        // Exhaust the live polling semaphore completely to prove discovery never competes with it.
        let _polling_p1 = state.probe_semaphore.clone().try_acquire_owned().unwrap();
        let _polling_p2 = state.probe_semaphore.clone().try_acquire_owned().unwrap();
        assert_eq!(state.probe_semaphore.available_permits(), 0);
        assert_eq!(state.discovery_semaphore.available_permits(), 4);

        let operator = AuthUser {
            id: Uuid::new_v4(),
            role: UserRole::Operator,
        };
        let started = Instant::now();
        let (status, Json(job)) = scan(
            State(state.clone()),
            operator.clone(),
            Json(DiscoveryRequest {
                cidr: "203.0.113.0/24".to_owned(),
            }),
        )
        .await
        .expect("allowed CIDR scan should be accepted immediately");
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(job.status, DiscoveryScanStatus::Running);
        assert_eq!(job.scanned, 254);
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "POST /api/v1/discovery/scans must not block HTTP request: {:?}",
            started.elapsed()
        );

        let viewer = AuthUser {
            id: Uuid::new_v4(),
            role: UserRole::Viewer,
        };
        let Json(fetched) = get_scan(State(state.clone()), viewer, Path(job.id))
            .await
            .expect("job status should be readable");
        assert_eq!(fetched.id, job.id);
        assert_eq!(fetched.cidr, "203.0.113.0/24");

        // Cancel shutdown so the background scan stops cleanly without lingering.
        shutdown.cancel();
    }
}
