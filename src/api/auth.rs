use std::net::{IpAddr, SocketAddr};

use axum::{
    Json,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

use crate::{
    auth::{
        AuthUser, UserRole, dummy_password_hash, hash_password_async, issue_token,
        validate_password_policy, verify_password_async,
    },
    error::ApiError,
    state::{AppState, WsTicketError},
};

#[derive(Deserialize)]
pub struct LoginRequest {
    email: String,
    password: String,
}

#[derive(Serialize)]
pub struct LoginResponse {
    access_token: String,
    token_type: &'static str,
    expires_in_seconds: u64,
    role: UserRole,
}

#[derive(FromRow)]
struct LoginRow {
    id: Uuid,
    password_hash: String,
    role: String,
}

pub async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, ApiError> {
    let client_ip = resolve_client_ip(&headers, peer_addr, state.trust_proxy());
    state
        .check_login_ip_rate_limit(client_ip)
        .await
        .map_err(|retry_after_seconds| ApiError::TooManyRequests {
            retry_after_seconds,
        })?;

    let email = request.email.trim().to_lowercase();
    if email.is_empty() || request.password.is_empty() {
        return Err(ApiError::Unauthorized);
    }

    state
        .check_login_email_rate_limit(&email)
        .await
        .map_err(|retry_after_seconds| ApiError::TooManyRequests {
            retry_after_seconds,
        })?;

    let user = sqlx::query_as!(
        LoginRow,
        "SELECT id, password_hash, role FROM users WHERE lower(email) = $1 AND is_active = TRUE",
        email
    )
    .fetch_optional(&state.db)
    .await?;

    let (hash_to_verify, user) = match user {
        Some(user) => (user.password_hash.clone(), Some(user)),
        None => (dummy_password_hash().to_owned(), None),
    };
    let password_valid = verify_password_async(request.password, hash_to_verify).await?;
    let user = match (user, password_valid) {
        (Some(user), true) => user,
        _ => return Err(ApiError::Unauthorized),
    };

    let role = UserRole::parse(&user.role).ok_or(ApiError::Internal)?;
    let (access_token, expires_in_seconds) = issue_token(state.jwt_secret.as_ref(), user.id, role)?;

    Ok(Json(LoginResponse {
        access_token,
        token_type: "Bearer",
        expires_in_seconds,
        role,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangePasswordRequest {
    current_password: String,
    new_password: String,
}

pub async fn change_password(
    State(state): State<AppState>,
    user: AuthUser,
    Json(request): Json<ChangePasswordRequest>,
) -> Result<StatusCode, ApiError> {
    if request.current_password.is_empty() {
        return Err(ApiError::Unauthorized);
    }
    validate_password_policy(&request.new_password)?;
    if request.new_password == request.current_password {
        return Err(ApiError::BadRequest(
            "new_password must differ from current_password",
        ));
    }

    let current_hash = sqlx::query_scalar!(
        "SELECT password_hash FROM users WHERE id = $1 AND is_active = TRUE",
        user.id
    )
    .fetch_optional(&state.db)
    .await?;

    let hash_to_verify = current_hash
        .clone()
        .unwrap_or_else(|| dummy_password_hash().to_owned());
    let valid = verify_password_async(request.current_password, hash_to_verify).await?;
    if current_hash.is_none() || !valid {
        return Err(ApiError::Unauthorized);
    }

    let new_hash = hash_password_async(request.new_password)
        .await
        .map_err(|_| ApiError::Internal)?;
    let updated = sqlx::query!(
        "UPDATE users SET password_hash = $2, updated_at = now() WHERE id = $1 AND is_active = TRUE",
        user.id,
        new_hash
    )
    .execute(&state.db)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(ApiError::Unauthorized);
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
pub struct WebSocketTicketResponse {
    ticket: String,
    expires_in_seconds: u32,
    subprotocol: &'static str,
}

pub async fn websocket_ticket(
    State(state): State<AppState>,
    user: AuthUser,
) -> Result<Json<WebSocketTicketResponse>, ApiError> {
    state
        .check_ws_ticket_rate_limit(user.id)
        .await
        .map_err(|retry_after_seconds| ApiError::TooManyRequests {
            retry_after_seconds,
        })?;

    let ticket = state
        .issue_ws_ticket(user.id, user.role)
        .await
        .map_err(|error| match error {
            WsTicketError::CapacityExceeded => ApiError::TooManyRequests {
                retry_after_seconds: 1,
            },
            WsTicketError::Random => ApiError::Internal,
        })?;
    Ok(Json(WebSocketTicketResponse {
        ticket,
        expires_in_seconds: 30,
        subprotocol: "cue-events-v1",
    }))
}

fn resolve_client_ip(headers: &HeaderMap, peer_addr: SocketAddr, trust_proxy: bool) -> IpAddr {
    if trust_proxy {
        if let Some(ip) = headers
            .get("x-real-ip")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<IpAddr>().ok())
        {
            return ip;
        }
        if let Some(ip) = headers
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| {
                value
                    .rsplit(',')
                    .find_map(|entry| entry.trim().parse::<IpAddr>().ok())
            })
        {
            return ip;
        }
    }
    peer_addr.ip()
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, SocketAddr},
        time::Duration,
    };

    use axum::{
        Json,
        extract::{ConnectInfo, State},
        http::{HeaderMap, HeaderValue},
    };
    use sqlx::postgres::PgPoolOptions;
    use tokio_util::sync::CancellationToken;
    use uuid::Uuid;

    use crate::{
        auth::{AuthUser, UserRole},
        crypto::SecretCipher,
        error::ApiError,
        state::{AppState, AuthSecurityConfig},
    };

    use super::{LoginRequest, login, resolve_client_ip, websocket_ticket};

    fn test_state(auth_security: AuthSecurityConfig) -> AppState {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgresql://postgres:postgres@127.0.0.1:5432/unused")
            .expect("lazy pool URL should parse");
        AppState::new(
            pool,
            vec![7_u8; 32],
            SecretCipher::new([9_u8; 32]),
            Vec::new(),
            4,
            CancellationToken::new(),
        )
        .with_auth_security(auth_security)
    }

    #[test]
    fn resolves_client_ip_only_from_proxy_headers_when_trusted() -> anyhow::Result<()> {
        let peer: SocketAddr = "127.0.0.1:54321".parse()?;
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.1, 203.0.113.9"),
        );

        assert_eq!(
            resolve_client_ip(&headers, peer, false),
            "127.0.0.1".parse::<IpAddr>()?
        );
        // Uses rightmost entry appended by the trusted proxy rather than spoofable leftmost entry.
        assert_eq!(
            resolve_client_ip(&headers, peer, true),
            "203.0.113.9".parse::<IpAddr>()?
        );

        headers.insert("x-real-ip", HeaderValue::from_static("203.0.113.42"));
        assert_eq!(
            resolve_client_ip(&headers, peer, true),
            "203.0.113.42".parse::<IpAddr>()?
        );
        Ok(())
    }

    #[tokio::test]
    async fn ws_ticket_handler_enforces_per_user_rate_limit() {
        let state = test_state(AuthSecurityConfig {
            rate_limit_window: Duration::from_secs(60),
            ws_ticket_max_per_user: 2,
            ..AuthSecurityConfig::default()
        });
        let user = AuthUser {
            id: Uuid::new_v4(),
            role: UserRole::Viewer,
        };

        assert!(
            websocket_ticket(State(state.clone()), user.clone())
                .await
                .is_ok()
        );
        assert!(
            websocket_ticket(State(state.clone()), user.clone())
                .await
                .is_ok()
        );
        assert!(matches!(
            websocket_ticket(State(state), user).await,
            Err(ApiError::TooManyRequests { .. })
        ));
    }

    #[tokio::test]
    async fn login_handler_enforces_ip_rate_limit_before_database_lookup() -> anyhow::Result<()> {
        let state = test_state(AuthSecurityConfig {
            rate_limit_window: Duration::from_secs(60),
            login_max_per_ip: 1,
            ..AuthSecurityConfig::default()
        });
        let peer: SocketAddr = "203.0.113.50:40000".parse()?;

        let first = login(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(LoginRequest {
                email: "".to_owned(),
                password: "".to_owned(),
            }),
        )
        .await;
        assert!(matches!(first, Err(ApiError::Unauthorized)));

        let second = login(
            State(state),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(LoginRequest {
                email: "user@example.com".to_owned(),
                password: "some-password-value".to_owned(),
            }),
        )
        .await;
        assert!(matches!(second, Err(ApiError::TooManyRequests { .. })));
        Ok(())
    }

    #[test]
    fn too_many_requests_response_sets_status_and_retry_after() {
        use axum::{http::StatusCode, http::header::RETRY_AFTER, response::IntoResponse};

        let response = ApiError::TooManyRequests {
            retry_after_seconds: 42,
        }
        .into_response();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            response
                .headers()
                .get(RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some("42")
        );
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "memerlukan basis data PostgreSQL khusus yang sudah dimigrasikan"]
    async fn login_db_handles_dummy_hash_email_rate_limit_and_parallel_responsiveness()
    -> anyhow::Result<()> {
        let database_url = std::env::var("NMS_AUTH_TEST_DATABASE_URL")?;
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect(&database_url)
            .await?;
        let state = AppState::new(
            pool.clone(),
            vec![7_u8; 32],
            SecretCipher::new([9_u8; 32]),
            Vec::new(),
            4,
            CancellationToken::new(),
        )
        .with_auth_security(AuthSecurityConfig {
            rate_limit_window: Duration::from_secs(60),
            login_max_per_ip: 20,
            login_max_per_email: 2,
            ..AuthSecurityConfig::default()
        });

        let user_id = Uuid::new_v4();
        let email = format!("auth-test-{}@example.test", user_id);
        let password = "correct-horse-battery-staple-99";
        let password_hash = crate::auth::hash_password_async(password.to_owned()).await?;
        sqlx::query(
            "INSERT INTO users (id, email, password_hash, role, is_active) VALUES ($1, $2, $3, 'operator', TRUE)",
        )
        .bind(user_id)
        .bind(&email)
        .bind(&password_hash)
        .execute(&pool)
        .await?;

        // Missing user returns Unauthorized after running dummy Argon2id verification.
        let missing = login(
            State(state.clone()),
            ConnectInfo("198.51.100.10:1234".parse()?),
            HeaderMap::new(),
            Json(LoginRequest {
                email: format!("missing-{}@example.test", Uuid::new_v4()),
                password: "some-wrong-password".to_owned(),
            }),
        )
        .await;
        assert!(matches!(missing, Err(ApiError::Unauthorized)));

        // Valid login succeeds.
        let ok = login(
            State(state.clone()),
            ConnectInfo("198.51.100.11:1234".parse()?),
            HeaderMap::new(),
            Json(LoginRequest {
                email: email.clone(),
                password: password.to_owned(),
            }),
        )
        .await
        .map_err(|error| anyhow::anyhow!("valid login failed: {error:?}"))?;
        assert_eq!(ok.0.role, UserRole::Operator);
        assert!(!ok.0.access_token.is_empty());

        // Second attempt from a different IP uses the 2nd per-email slot; 3rd is rate-limited.
        let wrong = login(
            State(state.clone()),
            ConnectInfo("198.51.100.12:1234".parse()?),
            HeaderMap::new(),
            Json(LoginRequest {
                email: email.clone(),
                password: "wrong-password-attempt".to_owned(),
            }),
        )
        .await;
        assert!(matches!(wrong, Err(ApiError::Unauthorized)));

        let limited = login(
            State(state.clone()),
            ConnectInfo("198.51.100.13:1234".parse()?),
            HeaderMap::new(),
            Json(LoginRequest {
                email: email.clone(),
                password: password.to_owned(),
            }),
        )
        .await;
        assert!(matches!(limited, Err(ApiError::TooManyRequests { .. })));

        // Parallel logins on a single-threaded Tokio runtime must not starve /health/live.
        let mut handles = Vec::new();
        for idx in 0..4_u8 {
            let state = state.clone();
            let peer: SocketAddr = format!("198.51.100.{}:2000", 100 + idx).parse()?;
            let unknown = format!("burst-{idx}-{}@example.test", Uuid::new_v4());
            handles.push(tokio::spawn(async move {
                login(
                    State(state),
                    ConnectInfo(peer),
                    HeaderMap::new(),
                    Json(LoginRequest {
                        email: unknown,
                        password: "burst-password-123".to_owned(),
                    }),
                )
                .await
            }));
        }
        tokio::task::yield_now().await;
        let health_status =
            tokio::time::timeout(Duration::from_millis(50), super::super::health::live()).await;
        assert_eq!(
            health_status.ok(),
            Some(axum::http::StatusCode::OK),
            "async health task was starved by parallel logins"
        );
        for handle in handles {
            assert!(matches!(handle.await?, Err(ApiError::Unauthorized)));
        }

        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await?;
        pool.close().await;
        Ok(())
    }
}
