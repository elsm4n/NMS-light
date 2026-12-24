use std::{env, net::SocketAddr};

use chrono::{Duration, Utc};
use ipnet::IpNet;
use reqwest::StatusCode;
use rust_nms::{
    alerting::{MetricObservation, evaluate_metrics_batch},
    api,
    auth::{UserRole, issue_token},
    crypto::SecretCipher,
    state::AppState,
};
use serde_json::{Value as JsonValue, json};
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[tokio::test]
#[ignore = "memerlukan database PostgreSQL 17 + TimescaleDB khusus (bersih) yang akan dimigrasikan"]
async fn snmpv3_reeder_wildcard_ifname_rules_and_preflight_work_end_to_end() -> anyhow::Result<()> {
    let database_url = env::var("NMS_TICKET11_TEST_DATABASE_URL")?;
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url)
        .await?;
    sqlx::migrate!("./migrations").run(&pool).await?;

    let jwt_secret = vec![0x71_u8; 32];
    let cipher = SecretCipher::new([0x82_u8; 32]);
    let state = AppState::new(
        pool.clone(),
        jwt_secret.clone(),
        cipher.clone(),
        Vec::<IpNet>::new(),
        4,
        CancellationToken::new(),
    );
    let app = api::router(state);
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
    let client = reqwest::Client::builder().no_proxy().build()?;
    let (admin_token, _) = issue_token(&jwt_secret, Uuid::new_v4(), UserRole::Admin)
        .map_err(|error| anyhow::anyhow!("issue_token failed: {error:?}"))?;

    // 1. Create SNMPv3 devices using Reeder privacy variants (aes192c & aes256c) via HTTP API.
    let create_v3_device = |ip: &str, hostname: &str, priv_protocol: &str| {
        client
            .post(format!("{base_url}/api/v1/devices"))
            .bearer_auth(&admin_token)
            .json(&json!({
                "ip_address": ip,
                "hostname": hostname,
                "device_type": "switch",
                "snmp_version": "v3",
                "snmp_v3_username": "nms-ops",
                "snmp_v3_auth_protocol": "sha256",
                "snmp_v3_auth_secret": "super-secret-auth-key",
                "snmp_v3_priv_protocol": priv_protocol,
                "snmp_v3_priv_secret": "super-secret-priv-key"
            }))
    };

    let res_192c = create_v3_device("198.51.100.41", "sw-reeder-192c", "aes192c")
        .send()
        .await?;
    assert_eq!(res_192c.status(), StatusCode::CREATED);
    let device_192c: JsonValue = res_192c.json().await?;
    let device_id = Uuid::parse_str(device_192c["id"].as_str().unwrap())?;
    assert_eq!(device_192c["has_snmp_credentials"], true);

    let res_256c = create_v3_device("198.51.100.42", "sw-reeder-256c", "aes256c")
        .send()
        .await?;
    assert_eq!(res_256c.status(), StatusCode::CREATED);

    let stored_priv: String =
        sqlx::query_scalar("SELECT snmp_v3_priv_protocol FROM devices WHERE id = $1")
            .bind(device_id)
            .fetch_one(&pool)
            .await?;
    assert_eq!(stored_priv, "aes192c");

    // DB CHECK constraint must reject unsupported privacy protocols directly.
    let bad_insert = sqlx::query(
        "INSERT INTO devices (
             ip_address, device_type, snmp_version, snmp_v3_username,
             snmp_v3_auth_protocol, snmp_v3_auth_secret_ciphertext,
             snmp_v3_priv_protocol, snmp_v3_priv_secret_ciphertext
         ) VALUES ('198.51.100.43'::inet, 'switch', 'v3', 'u', 'sha256', '\\x01', 'invalid_priv', '\\x01')",
    )
    .execute(&pool)
    .await;
    assert!(bad_insert.is_err());

    // 2. Seed two webhook endpoints (one disabled public host, one forbidden localhost).
    let disabled_endpoint_id = Uuid::new_v4();
    let disabled_cfg = serde_json::to_vec(&json!({
        "url": "https://hooks.example.com/alerts",
        "bearer_token": "secret-token-value"
    }))?;
    let disabled_ct = cipher.encrypt(
        format!("webhook:{disabled_endpoint_id}:config").as_bytes(),
        &disabled_cfg,
    )?;
    sqlx::query(
        "INSERT INTO webhook_endpoints (id, name, provider, config_ciphertext, is_enabled)
         VALUES ($1, 'Paused Ops Hook', 'generic', $2, FALSE)",
    )
    .bind(disabled_endpoint_id)
    .bind(disabled_ct)
    .execute(&pool)
    .await?;

    let localhost_endpoint_id = Uuid::new_v4();
    let localhost_cfg = serde_json::to_vec(&json!({
        "url": "https://127.0.0.1/internal"
    }))?;
    let localhost_ct = cipher.encrypt(
        format!("webhook:{localhost_endpoint_id}:config").as_bytes(),
        &localhost_cfg,
    )?;
    sqlx::query(
        "INSERT INTO webhook_endpoints (id, name, provider, config_ciphertext, is_enabled)
         VALUES ($1, 'Bad Localhost Hook', 'generic', $2, TRUE)",
    )
    .bind(localhost_endpoint_id)
    .bind(localhost_ct)
    .execute(&pool)
    .await?;

    // 3. Create one wildcard interface rule ('*') and one stable ifName rule ('ifName=eth0').
    let wildcard_rule_res = client
        .post(format!("{base_url}/api/v1/alerts/rules"))
        .bearer_auth(&admin_token)
        .json(&json!({
            "name": "Any switch port high inbound traffic",
            "metric_name": "snmp_if_in_bps",
            "series_key": "*",
            "comparison": "gte",
            "warning_threshold": 500_000_000.0,
            "critical_threshold": 900_000_000.0,
            "consecutive_failures": 1,
            "recovery_successes": 1,
            "cooldown_seconds": 300,
            "device_selector": {"device_type": "switch"},
            "endpoint_ids": []
        }))
        .send()
        .await?;
    assert_eq!(wildcard_rule_res.status(), StatusCode::CREATED);
    let wildcard_rule: JsonValue = wildcard_rule_res.json().await?;
    let wildcard_rule_id = Uuid::parse_str(wildcard_rule["id"].as_str().unwrap())?;

    let ifname_rule_res = client
        .post(format!("{base_url}/api/v1/alerts/rules"))
        .bearer_auth(&admin_token)
        .json(&json!({
            "name": "Uplink eth0 high inbound traffic",
            "metric_name": "snmp_if_in_bps",
            "series_key": "ifName=eth0",
            "comparison": "gte",
            "warning_threshold": 500_000_000.0,
            "critical_threshold": 900_000_000.0,
            "consecutive_failures": 1,
            "recovery_successes": 1,
            "cooldown_seconds": 300,
            "device_selector": {},
            "endpoint_ids": []
        }))
        .send()
        .await?;
    assert_eq!(ifname_rule_res.status(), StatusCode::CREATED);
    let ifname_rule: JsonValue = ifname_rule_res.json().await?;
    let ifname_rule_id = Uuid::parse_str(ifname_rule["id"].as_str().unwrap())?;

    // 4. Evaluate batch observations for multiple interfaces under the wildcard + ifName rules.
    let now = Utc::now();
    let t0 = now - Duration::minutes(10);
    {
        let mut tx = pool.begin().await?;
        let obs = [
            MetricObservation {
                metric_name: "snmp_if_in_bps",
                series_key: "ifIndex=1",
                value: 950_000_000.0,
                if_name: Some("eth0"),
            },
            MetricObservation {
                metric_name: "snmp_if_in_bps",
                series_key: "ifIndex=2",
                value: 600_000_000.0,
                if_name: Some("eth1"),
            },
            MetricObservation {
                metric_name: "snmp_if_in_bps",
                series_key: "ifIndex=3",
                value: 100_000_000.0,
                if_name: Some("eth2"),
            },
        ];
        evaluate_metrics_batch(&mut tx, device_id, &obs, t0).await?;
        tx.commit().await?;
    }

    // Wildcard rule must track independent alert states per (rule_id, device_id, series_key).
    let wildcard_states: Vec<(String, String)> = sqlx::query_as(
        "SELECT series_key, state FROM alerts WHERE rule_id = $1 AND device_id = $2 ORDER BY series_key",
    )
    .bind(wildcard_rule_id)
    .bind(device_id)
    .fetch_all(&pool)
    .await?;
    assert_eq!(
        wildcard_states,
        vec![
            ("ifIndex=1".to_owned(), "critical".to_owned()),
            ("ifIndex=2".to_owned(), "warning".to_owned()),
            ("ifIndex=3".to_owned(), "ok".to_owned()),
        ]
    );

    // ifName=eth0 rule must match only eth0 (initially ifIndex=1), and continue matching if eth0 renumbers to ifIndex=9 after reboot.
    let ifname_states_before: Vec<(String, String)> = sqlx::query_as(
        "SELECT series_key, state FROM alerts WHERE rule_id = $1 AND device_id = $2 ORDER BY series_key",
    )
    .bind(ifname_rule_id)
    .bind(device_id)
    .fetch_all(&pool)
    .await?;
    assert_eq!(
        ifname_states_before,
        vec![("ifIndex=1".to_owned(), "critical".to_owned())]
    );

    // Updating the wildcard rule threshold must NOT falsely resolve its open alerts.
    let update_wildcard_res = client
        .put(format!("{base_url}/api/v1/alerts/rules/{wildcard_rule_id}"))
        .bearer_auth(&admin_token)
        .json(&json!({
            "name": "Any switch port high inbound traffic (tuned)",
            "metric_name": "snmp_if_in_bps",
            "series_key": "*",
            "comparison": "gte",
            "warning_threshold": 550_000_000.0,
            "critical_threshold": 900_000_000.0,
            "consecutive_failures": 1,
            "recovery_successes": 1,
            "cooldown_seconds": 300,
            "device_selector": {"device_type": "switch"},
            "endpoint_ids": []
        }))
        .send()
        .await?;
    assert_eq!(update_wildcard_res.status(), StatusCode::OK);
    let still_open_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM alerts WHERE rule_id = $1 AND state IN ('warning', 'critical')",
    )
    .bind(wildcard_rule_id)
    .fetch_one(&pool)
    .await?;
    assert_eq!(still_open_count, 2);

    // 5. Preflight with disabled endpoint + flapping cooldown + ifName resolution + static localhost rejection.
    let samples = [
        (now - Duration::seconds(200), 800_000_000.0), // ok -> warning (would_notify: true)
        (now - Duration::seconds(170), 100_000_000.0), // warning -> resolved (would_notify: true)
        (now - Duration::seconds(140), 800_000_000.0), // resolved -> warning within 300s cooldown (suppressed: true)
    ];
    for (ts, val) in samples {
        sqlx::query(
            "INSERT INTO metrics (observed_at, device_id, metric_name, series_key, value, unit, labels)
             VALUES ($1, $2, 'snmp_if_in_bps', 'ifIndex=9', $3, 'bps', '{\"ifName\":\"eth0\"}'::jsonb)",
        )
        .bind(ts)
        .bind(device_id)
        .bind(val)
        .execute(&pool)
        .await?;
    }

    let preflight_res = client
        .post(format!("{base_url}/api/v1/alerts/preflight"))
        .bearer_auth(&admin_token)
        .json(&json!({
            "rule": {
                "name": "Uplink eth0 preflight",
                "metric_name": "snmp_if_in_bps",
                "series_key": "ifName=eth0",
                "comparison": "gte",
                "warning_threshold": 500_000_000.0,
                "critical_threshold": 900_000_000.0,
                "consecutive_failures": 1,
                "recovery_successes": 1,
                "cooldown_seconds": 300,
                "device_selector": {},
                "endpoint_ids": [disabled_endpoint_id]
            },
            "device_id": device_id,
            "endpoint_id": disabled_endpoint_id,
            "start_at": now - Duration::minutes(5),
            "end_at": now - Duration::seconds(10)
        }))
        .send()
        .await?;
    assert_eq!(preflight_res.status(), StatusCode::OK);
    let body: JsonValue = preflight_res.json().await?;
    assert_eq!(body["series_key"], "ifIndex=9");
    assert_eq!(body["endpoint_enabled"], false);
    assert!(
        !body["warnings"].as_array().unwrap().is_empty(),
        "disabled endpoint must produce a warning"
    );
    let transitions = body["transitions"].as_array().unwrap();
    assert_eq!(transitions.len(), 3);
    assert_eq!(transitions[0]["would_notify"], true);
    assert_eq!(transitions[0]["suppressed_by_cooldown"], false);
    assert_eq!(transitions[1]["would_notify"], true);
    assert_eq!(transitions[1]["suppressed_by_cooldown"], false);
    assert_eq!(transitions[2]["would_notify"], false);
    assert_eq!(transitions[2]["suppressed_by_cooldown"], true);

    // Preflight must statically reject stored localhost/IP generic webhook endpoints without DNS lookup.
    let bad_preflight = client
        .post(format!("{base_url}/api/v1/alerts/preflight"))
        .bearer_auth(&admin_token)
        .json(&json!({
            "rule": {
                "name": "Localhost check",
                "metric_name": "snmp_if_in_bps",
                "series_key": "ifName=eth0",
                "comparison": "gte",
                "warning_threshold": 500_000_000.0,
                "critical_threshold": 900_000_000.0,
                "consecutive_failures": 1,
                "recovery_successes": 1,
                "cooldown_seconds": 300,
                "device_selector": {},
                "endpoint_ids": [localhost_endpoint_id]
            },
            "device_id": device_id,
            "endpoint_id": localhost_endpoint_id,
            "start_at": now - Duration::minutes(5),
            "end_at": now - Duration::seconds(10)
        }))
        .send()
        .await?;
    assert_eq!(bad_preflight.status(), StatusCode::BAD_REQUEST);

    server.abort();
    Ok(())
}
