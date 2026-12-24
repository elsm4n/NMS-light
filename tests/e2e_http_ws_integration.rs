use std::{env, net::SocketAddr, time::Duration};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use chrono::Utc;
use futures_util::StreamExt;
use ipnet::IpNet;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rust_nms::{alerting::evaluate_metric, api, crypto::SecretCipher, db, state::AppState};
use serde::Serialize;
use serde_json::{Value as JsonValue, json};
use sqlx::postgres::PgPoolOptions;
use tokio::{net::TcpListener, time};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{Message, client::IntoClientRequest, error::Error as WsError},
};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

#[derive(Serialize)]
struct ExpiredClaims {
    sub: String,
    role: &'static str,
    iat: usize,
    exp: usize,
}

#[tokio::test]
#[ignore = "memerlukan database PostgreSQL 17 + TimescaleDB khusus (bersih) yang akan dimigrasikan"]
async fn e2e_auth_rbac_websocket_tickets_events_and_core_crud() -> anyhow::Result<()> {
    let database_url = env::var("NMS_E2E_TEST_DATABASE_URL")?;
    let pool = PgPoolOptions::new()
        .max_connections(6)
        .connect(&database_url)
        .await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    db::ensure_metrics_chunks_at(&pool, Utc::now()).await?;

    let admin_email = "admin-e2e@example.com";
    let admin_password = "AdminE2ePassword!2026";
    db::bootstrap_admin(&pool, Some(admin_email), Some(admin_password)).await?;

    let jwt_secret = vec![0x91_u8; 32];
    let cipher = SecretCipher::new([0xA2_u8; 32]);
    let shutdown = CancellationToken::new();
    let state = AppState::new(
        pool.clone(),
        jwt_secret.clone(),
        cipher.clone(),
        Vec::<IpNet>::new(),
        4,
        shutdown.clone(),
    );

    // 1. In-process tower::ServiceExt::oneshot checks for health and expired/invalid JWTs.
    let oneshot_router = api::router(state.clone());
    let live_res = oneshot_router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/health/live")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(live_res.status(), StatusCode::OK);

    let ready_res = oneshot_router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/health/ready")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(ready_res.status(), StatusCode::OK);

    let expired_token = jsonwebtoken::encode(
        &Header::new(Algorithm::HS256),
        &ExpiredClaims {
            sub: Uuid::new_v4().to_string(),
            role: "admin",
            iat: 1_000,
            exp: 1_060,
        },
        &EncodingKey::from_secret(&jwt_secret)?,
    )?;
    for bad_auth in [
        format!("Bearer {expired_token}"),
        "Bearer not-a-valid-jwt".to_owned(),
    ] {
        let res = oneshot_router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/devices")
                    .header(header::AUTHORIZATION, bad_auth)
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    // 2. Start ephemeral HTTP + WebSocket server for full E2E flows.
    let app = api::router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr: SocketAddr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let base_url = format!("http://{addr}");
    let ws_url = format!("ws://{addr}/api/v1/ws");
    let client = reqwest::Client::builder().no_proxy().build()?;

    // Login as bootstrapped admin + verify invalid credentials fail with 401.
    let bad_login = client
        .post(format!("{base_url}/api/v1/auth/login"))
        .json(&json!({"email": admin_email, "password": "WrongPassword!2026"}))
        .send()
        .await?;
    assert_eq!(bad_login.status(), StatusCode::UNAUTHORIZED);

    let admin_login: JsonValue = client
        .post(format!("{base_url}/api/v1/auth/login"))
        .json(&json!({"email": admin_email, "password": admin_password}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let admin_token = admin_login["access_token"].as_str().unwrap().to_owned();

    // Create operator and viewer accounts and log them in.
    for (email, password, role) in [
        (
            "operator-e2e@example.com",
            "OperatorE2ePass!2026",
            "operator",
        ),
        ("viewer-e2e@example.com", "ViewerE2ePass!2026", "viewer"),
    ] {
        let res = client
            .post(format!("{base_url}/api/v1/users"))
            .bearer_auth(&admin_token)
            .json(&json!({"email": email, "password": password, "role": role}))
            .send()
            .await?;
        assert_eq!(res.status(), StatusCode::CREATED);
    }

    let operator_token = client
        .post(format!("{base_url}/api/v1/auth/login"))
        .json(&json!({"email": "operator-e2e@example.com", "password": "OperatorE2ePass!2026"}))
        .send()
        .await?
        .error_for_status()?
        .json::<JsonValue>()
        .await?["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let viewer_token = client
        .post(format!("{base_url}/api/v1/auth/login"))
        .json(&json!({"email": "viewer-e2e@example.com", "password": "ViewerE2ePass!2026"}))
        .send()
        .await?
        .error_for_status()?
        .json::<JsonValue>()
        .await?["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // 3. RBAC enforcement across admin, operator, and viewer.
    assert_eq!(
        client
            .get(format!("{base_url}/api/v1/users"))
            .bearer_auth(&operator_token)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .get(format!("{base_url}/api/v1/users"))
            .bearer_auth(&viewer_token)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(format!("{base_url}/api/v1/devices"))
            .bearer_auth(&viewer_token)
            .json(&json!({"ip_address": "198.51.100.70", "device_type": "router"}))
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    // 4. Core CRUD: operator creates device with SNMPv3 + SSH secrets; verify secrets never leak.
    let secret_auth = "super-secret-snmp-auth-key";
    let secret_priv = "super-secret-snmp-priv-key";
    let secret_ssh = "-----BEGIN OPENSSH PRIVATE KEY-----fake-test-key";
    let created_device_res = client
        .post(format!("{base_url}/api/v1/devices"))
        .bearer_auth(&operator_token)
        .json(&json!({
            "ip_address": "198.51.100.71",
            "hostname": "core-e2e-01",
            "device_type": "router",
            "group_name": "core",
            "snmp_version": "v3",
            "snmp_v3_username": "e2e-noc",
            "snmp_v3_auth_protocol": "sha256",
            "snmp_v3_auth_secret": secret_auth,
            "snmp_v3_priv_protocol": "aes256c",
            "snmp_v3_priv_secret": secret_priv,
            "ssh_username": "e2e-ssh",
            "ssh_private_key": secret_ssh
        }))
        .send()
        .await?;
    assert_eq!(created_device_res.status(), StatusCode::CREATED);
    let created_device_text = created_device_res.text().await?;
    for secret in [secret_auth, secret_priv, secret_ssh] {
        assert!(!created_device_text.contains(secret));
    }
    let created_device: JsonValue = serde_json::from_str(&created_device_text)?;
    let device_id = Uuid::parse_str(created_device["id"].as_str().unwrap())?;
    assert_eq!(created_device["has_snmp_credentials"], true);
    assert_eq!(created_device["has_ssh_credentials"], true);

    // Viewer can read device list and detail without secrets leaking.
    let get_device_text = client
        .get(format!("{base_url}/api/v1/devices/{device_id}"))
        .bearer_auth(&viewer_token)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    for secret in [secret_auth, secret_priv, secret_ssh] {
        assert!(!get_device_text.contains(secret));
    }

    // Seed encrypted webhook endpoint (without any outbound network call) and attach to an alert rule.
    let webhook_secret_url = "https://hooks.example.com/e2e-secret-path";
    let webhook_bearer = "e2e-secret-bearer-token";
    let endpoint_id = Uuid::new_v4();
    let endpoint_cfg = serde_json::to_vec(&json!({
        "url": webhook_secret_url,
        "bearer_token": webhook_bearer
    }))?;
    let endpoint_ct = cipher.encrypt(
        format!("webhook:{endpoint_id}:config").as_bytes(),
        &endpoint_cfg,
    )?;
    sqlx::query(
        "INSERT INTO webhook_endpoints (id, name, provider, config_ciphertext, is_enabled)
         VALUES ($1, 'E2E Ops Hook', 'generic', $2, TRUE)",
    )
    .bind(endpoint_id)
    .bind(endpoint_ct)
    .execute(&pool)
    .await?;

    let rule_res = client
        .post(format!("{base_url}/api/v1/alerts/rules"))
        .bearer_auth(&operator_token)
        .json(&json!({
            "name": "E2E High CPU",
            "metric_name": "snmp_cpu_percent",
            "comparison": "gte",
            "warning_threshold": 75.0,
            "critical_threshold": 90.0,
            "consecutive_failures": 1,
            "recovery_successes": 1,
            "cooldown_seconds": 300,
            "device_selector": {"group_name": "core"},
            "endpoint_ids": [endpoint_id]
        }))
        .send()
        .await?;
    assert_eq!(rule_res.status(), StatusCode::CREATED);

    // 5. WebSocket one-time ticket, replay rejection, live event streaming, and stream.gap.
    let ticket_body: JsonValue = client
        .post(format!("{base_url}/api/v1/auth/ws-ticket"))
        .bearer_auth(&viewer_token)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let ticket = ticket_body["ticket"].as_str().unwrap().to_owned();

    // Missing ticket must be rejected with 401.
    let mut missing_ticket_req = ws_url.as_str().into_client_request()?;
    missing_ticket_req
        .headers_mut()
        .insert(header::SEC_WEBSOCKET_PROTOCOL, "cue-events-v1".parse()?);
    let missing_err = connect_async(missing_ticket_req)
        .await
        .expect_err("WS handshake without ticket must fail");
    assert!(matches!(
        missing_err,
        WsError::Http(ref response) if response.status() == StatusCode::UNAUTHORIZED
    ));

    // Valid one-time ticket upgrades cleanly.
    let mut valid_req = ws_url.as_str().into_client_request()?;
    valid_req.headers_mut().insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        format!("cue-events-v1, cue-ticket.{ticket}").parse()?,
    );
    let (mut ws_stream, ws_response) = connect_async(valid_req).await?;
    assert_eq!(ws_response.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        ws_response
            .headers()
            .get(header::SEC_WEBSOCKET_PROTOCOL)
            .and_then(|v| v.to_str().ok()),
        Some("cue-events-v1")
    );

    // Replaying the consumed ticket must fail with 401.
    let mut replay_req = ws_url.as_str().into_client_request()?;
    replay_req.headers_mut().insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        format!("cue-events-v1, cue-ticket.{ticket}").parse()?,
    );
    let replay_err = connect_async(replay_req)
        .await
        .expect_err("replayed WS ticket must be rejected");
    assert!(matches!(
        replay_err,
        WsError::Http(ref response) if response.status() == StatusCode::UNAUTHORIZED
    ));

    // Emit a device.status event and trigger a live alert.transition -> outbox pending flow.
    let _ = state.events.send(json!({
        "type": "device.status",
        "occurred_at": Utc::now(),
        "data": {"device_id": device_id, "status": "up"}
    }));

    let alert_events = {
        let mut tx = pool.begin().await?;
        let events =
            evaluate_metric(&mut tx, device_id, "snmp_cpu_percent", "", 96.0, Utc::now()).await?;
        tx.commit().await?;
        events
    };
    assert_eq!(alert_events.len(), 1);
    for event in alert_events {
        let _ = state.events.send(event);
    }

    let first_msg = time::timeout(Duration::from_secs(2), ws_stream.next())
        .await?
        .expect("expected device.status frame")?;
    let first_json: JsonValue = match first_msg {
        Message::Text(text) => serde_json::from_str(&text)?,
        other => anyhow::bail!("unexpected WS message: {other:?}"),
    };
    assert_eq!(first_json["type"], "device.status");
    assert_eq!(first_json["data"]["device_id"], device_id.to_string());

    let second_msg = time::timeout(Duration::from_secs(2), ws_stream.next())
        .await?
        .expect("expected alert.transition frame")?;
    let second_json: JsonValue = match second_msg {
        Message::Text(text) => serde_json::from_str(&text)?,
        other => anyhow::bail!("unexpected WS message: {other:?}"),
    };
    assert_eq!(second_json["type"], "alert.transition");
    assert_eq!(second_json["data"]["to_state"], "critical");

    // Verify pending outbox delivery is visible via REST without exposing webhook secrets.
    let deliveries_text = client
        .get(format!(
            "{base_url}/api/v1/webhooks/deliveries?status=pending"
        ))
        .bearer_auth(&viewer_token)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    assert!(!deliveries_text.contains(webhook_secret_url));
    assert!(!deliveries_text.contains(webhook_bearer));
    let deliveries: JsonValue = serde_json::from_str(&deliveries_text)?;
    assert_eq!(deliveries["total"], 1);
    assert_eq!(deliveries["items"][0]["status"], "pending");
    assert_eq!(
        deliveries["items"][0]["endpoint_id"],
        endpoint_id.to_string()
    );

    // Overflow the broadcast channel (> 1024 messages) to verify stream.gap signaling.
    for i in 0..1_100_u32 {
        let _ = state.events.send(json!({
            "type": "device.status",
            "data": {"seq": i}
        }));
    }
    let gap_msg = time::timeout(Duration::from_secs(2), ws_stream.next())
        .await?
        .expect("expected stream.gap frame")?;
    let gap_json: JsonValue = match gap_msg {
        Message::Text(text) => serde_json::from_str(&text)?,
        other => anyhow::bail!("unexpected WS message: {other:?}"),
    };
    assert_eq!(gap_json["type"], "stream.gap");
    assert!(gap_json["data"]["lost_messages"].as_u64().unwrap_or(0) > 0);

    shutdown.cancel();
    server.abort();
    Ok(())
}
