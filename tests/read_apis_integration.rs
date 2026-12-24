use std::{env, net::SocketAddr};

use chrono::{Duration, TimeZone, Utc};
use ipnet::IpNet;
use reqwest::StatusCode;
use rust_nms::{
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
#[ignore = "memerlukan basis data PostgreSQL 17 + TimescaleDB yang sudah dimigrasikan"]
async fn read_apis_expose_metrics_series_device_metadata_and_rule_endpoints() -> anyhow::Result<()>
{
    let database_url = env::var("NMS_READ_API_TEST_DATABASE_URL")?;
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url)
        .await?;

    let jwt_secret = vec![0x42_u8; 32];
    let cipher = SecretCipher::new([0x33_u8; 32]);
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
    let (viewer_token, _) = issue_token(&jwt_secret, Uuid::new_v4(), UserRole::Viewer)
        .map_err(|_| anyhow::anyhow!("failed to issue viewer token"))?;
    let client = reqwest::Client::builder().no_proxy().build()?;

    let active_device_id = Uuid::new_v4();
    let deleted_device_id = Uuid::new_v4();
    let endpoint_a = Uuid::new_v4();
    let endpoint_b = Uuid::new_v4();
    let rule_with_endpoints = Uuid::new_v4();
    let rule_without_endpoints = Uuid::new_v4();

    let secret_community = "ultra-secret-snmp-community-ticket06";
    let community_ct = cipher.encrypt(
        format!("device:{active_device_id}:snmp_v2c_community").as_bytes(),
        secret_community.as_bytes(),
    )?;

    let seed_result: anyhow::Result<()> = async {
        sqlx::query(
            r#"INSERT INTO devices (
                   id, ip_address, hostname, sys_name, sys_descr, vendor, device_type,
                   location, group_name, is_enabled, consecutive_failures,
                   snmp_version, snmp_port, snmp_v2c_community_ciphertext, ssh_port, tcp_probe_ports
               ) VALUES (
                   $1, $2::inet, 'core-sw-01', 'core-sw-01.lab', 'Arista EOS 4.31', 'Arista', 'switch',
                   'DC-1', 'core', TRUE, 2,
                   'v2c', 1161, $3, 2222, ARRAY[22, 443]
               )"#,
        )
        .bind(active_device_id)
        .bind("198.51.100.61")
        .bind(&community_ct)
        .execute(&pool)
        .await?;

        sqlx::query(
            r#"INSERT INTO devices (
                   id, ip_address, hostname, is_enabled, deleted_at
               ) VALUES (
                   $1, $2::inet, 'retired-sw-01', FALSE, now()
               )"#,
        )
        .bind(deleted_device_id)
        .bind("198.51.100.62")
        .execute(&pool)
        .await?;

        let t0 = Utc
            .with_ymd_and_hms(2026, 12, 20, 10, 0, 0)
            .single()
            .unwrap();
        let samples = [
            (t0, "snmp_cpu_percent", "", 20.0, "%", json!({})),
            (
                t0 + Duration::seconds(60),
                "snmp_cpu_percent",
                "",
                40.0,
                "%",
                json!({}),
            ),
            (
                t0 + Duration::seconds(120),
                "snmp_cpu_percent",
                "",
                60.0,
                "%",
                json!({}),
            ),
            (
                t0 + Duration::seconds(360),
                "snmp_cpu_percent",
                "",
                80.0,
                "%",
                json!({}),
            ),
            (
                t0,
                "snmp_if_in_bps",
                "ifIndex=2",
                1000.0,
                "bps",
                json!({"ifIndex": 2, "ifName": "eth0", "ifDescr": "Old Label"}),
            ),
            (
                t0 + Duration::seconds(60),
                "snmp_if_in_bps",
                "ifIndex=2",
                2500.0,
                "bps",
                json!({"ifIndex": 2, "ifName": "eth0", "ifDescr": "Uplink Primary"}),
            ),
            (
                t0 + Duration::seconds(60),
                "snmp_if_in_bps",
                "ifIndex=5",
                500.0,
                "bps",
                json!({"ifIndex": 5, "ifName": "eth1", "ifDescr": "Peer Link"}),
            ),
        ];
        for (observed_at, metric_name, series_key, value, unit, labels) in samples {
            sqlx::query(
                r#"INSERT INTO metrics (observed_at, device_id, metric_name, series_key, value, unit, labels)
                   VALUES ($1, $2, $3, $4, $5, $6, $7)"#,
            )
            .bind(observed_at)
            .bind(active_device_id)
            .bind(metric_name)
            .bind(series_key)
            .bind(value)
            .bind(unit)
            .bind(labels)
            .execute(&pool)
            .await?;
        }

        for (endpoint_id, name) in [
            (endpoint_a, "ticket06-hook-a"),
            (endpoint_b, "ticket06-hook-b"),
        ] {
            sqlx::query(
                "INSERT INTO webhook_endpoints (id, name, provider, config_ciphertext) VALUES ($1, $2, 'generic', $3)",
            )
            .bind(endpoint_id)
            .bind(name)
            .bind(vec![1_u8])
            .execute(&pool)
            .await?;
        }

        sqlx::query(
            r#"INSERT INTO alert_rules (
                   id, name, metric_name, comparison, warning_threshold, critical_threshold
               ) VALUES ($1, 'Ticket06 CPU Rule', 'snmp_cpu_percent', 'gte', 70, 90)"#,
        )
        .bind(rule_with_endpoints)
        .execute(&pool)
        .await?;

        sqlx::query(
            r#"INSERT INTO alert_rules (
                   id, name, metric_name, comparison
               ) VALUES ($1, 'Ticket06 ICMP Rule', 'icmp_reachable', 'unreachable')"#,
        )
        .bind(rule_without_endpoints)
        .execute(&pool)
        .await?;

        sqlx::query(
            "INSERT INTO alert_rule_endpoints (rule_id, endpoint_id, created_at) VALUES ($1, $2, $3), ($1, $4, $5)",
        )
        .bind(rule_with_endpoints)
        .bind(endpoint_a)
        .bind(t0)
        .bind(endpoint_b)
        .bind(t0 + Duration::seconds(1))
        .execute(&pool)
        .await?;

        // 1. Auth is required on all new read routes.
        let unauth_metrics = client
            .get(format!(
                "{base_url}/api/v1/devices/{active_device_id}/metrics?metric_name=snmp_cpu_percent"
            ))
            .send()
            .await?;
        assert_eq!(unauth_metrics.status(), StatusCode::UNAUTHORIZED);

        let unauth_rule = client
            .get(format!("{base_url}/api/v1/alerts/rules/{rule_with_endpoints}"))
            .send()
            .await?;
        assert_eq!(unauth_rule.status(), StatusCode::UNAUTHORIZED);

        // 2. DeviceResponse exposes SNMP metadata and probe ports without leaking secrets.
        let device_resp = client
            .get(format!("{base_url}/api/v1/devices/{active_device_id}"))
            .bearer_auth(&viewer_token)
            .send()
            .await?;
        assert_eq!(device_resp.status(), StatusCode::OK);
        let device_text = device_resp.text().await?;
        assert!(!device_text.contains(secret_community));
        assert!(!device_text.contains("ciphertext"));
        let device_json: JsonValue = serde_json::from_str(&device_text)?;
        assert_eq!(device_json["sys_name"], "core-sw-01.lab");
        assert_eq!(device_json["sys_descr"], "Arista EOS 4.31");
        assert_eq!(device_json["consecutive_failures"], 2);
        assert_eq!(device_json["snmp_version"], "v2c");
        assert_eq!(device_json["snmp_port"], 1161);
        assert_eq!(device_json["ssh_port"], 2222);
        assert_eq!(device_json["has_snmp_credentials"], true);

        // 3. Raw metrics query + limit/truncation.
        let start_str = (t0 - Duration::seconds(1)).to_rfc3339();
        let end_str = (t0 + Duration::minutes(10)).to_rfc3339();
        let raw_url = reqwest::Url::parse_with_params(
            &format!("{base_url}/api/v1/devices/{active_device_id}/metrics"),
            &[
                ("metric_name", "snmp_cpu_percent"),
                ("start_at", start_str.as_str()),
                ("end_at", end_str.as_str()),
                ("limit", "2"),
            ],
        )?;
        let raw_resp = client.get(raw_url).bearer_auth(&viewer_token).send().await?;
        assert_eq!(raw_resp.status(), StatusCode::OK);
        let raw_json: JsonValue = raw_resp.json().await?;
        assert_eq!(raw_json["truncated"], true);
        let raw_points = raw_json["points"].as_array().unwrap();
        assert_eq!(raw_points.len(), 2);
        assert_eq!(raw_points[0]["value"], 20.0);
        assert_eq!(raw_points[1]["value"], 40.0);

        // 4. TimescaleDB time_bucket aggregation (300s = 5m buckets: [20, 40, 60] and [80]).
        let bucket_url = reqwest::Url::parse_with_params(
            &format!("{base_url}/api/v1/devices/{active_device_id}/metrics"),
            &[
                ("metric_name", "snmp_cpu_percent"),
                ("start_at", start_str.as_str()),
                ("end_at", end_str.as_str()),
                ("bucket_seconds", "300"),
            ],
        )?;
        let bucket_resp = client
            .get(bucket_url)
            .bearer_auth(&viewer_token)
            .send()
            .await?;
        assert_eq!(bucket_resp.status(), StatusCode::OK);
        let bucket_json: JsonValue = bucket_resp.json().await?;
        assert_eq!(bucket_json["truncated"], false);
        let buckets = bucket_json["points"].as_array().unwrap();
        assert_eq!(buckets.len(), 2);
        assert_eq!(buckets[0]["avg"], 40.0);
        assert_eq!(buckets[0]["min"], 20.0);
        assert_eq!(buckets[0]["max"], 60.0);
        assert_eq!(buckets[0]["sample_count"], 3);
        assert_eq!(buckets[1]["avg"], 80.0);
        assert_eq!(buckets[1]["sample_count"], 1);

        // 5. Series filtering on metrics + excessive range rejected + soft-deleted device -> 404.
        let filtered_url = reqwest::Url::parse_with_params(
            &format!("{base_url}/api/v1/devices/{active_device_id}/metrics"),
            &[
                ("metric_name", "snmp_if_in_bps"),
                ("series_key", "ifIndex=2"),
                ("start_at", start_str.as_str()),
                ("end_at", end_str.as_str()),
            ],
        )?;
        let filtered_resp = client
            .get(filtered_url)
            .bearer_auth(&viewer_token)
            .send()
            .await?;
        assert_eq!(filtered_resp.status(), StatusCode::OK);
        let filtered_json: JsonValue = filtered_resp.json().await?;
        assert_eq!(filtered_json["points"].as_array().unwrap().len(), 2);

        let huge_start = (t0 - Duration::days(40)).to_rfc3339();
        let bad_range_url = reqwest::Url::parse_with_params(
            &format!("{base_url}/api/v1/devices/{active_device_id}/metrics"),
            &[
                ("metric_name", "snmp_cpu_percent"),
                ("start_at", huge_start.as_str()),
                ("end_at", end_str.as_str()),
            ],
        )?;
        let bad_range = client
            .get(bad_range_url)
            .bearer_auth(&viewer_token)
            .send()
            .await?;
        assert_eq!(bad_range.status(), StatusCode::BAD_REQUEST);

        let deleted_metrics_url = reqwest::Url::parse_with_params(
            &format!("{base_url}/api/v1/devices/{deleted_device_id}/metrics"),
            &[
                ("metric_name", "snmp_cpu_percent"),
                ("start_at", start_str.as_str()),
                ("end_at", end_str.as_str()),
            ],
        )?;
        let deleted_metrics = client
            .get(deleted_metrics_url)
            .bearer_auth(&viewer_token)
            .send()
            .await?;
        assert_eq!(deleted_metrics.status(), StatusCode::NOT_FOUND);

        // 6. Device series discovery returns latest labels/values and rejects deleted devices.
        let series_url = reqwest::Url::parse_with_params(
            &format!("{base_url}/api/v1/devices/{active_device_id}/series"),
            &[("metric_name", "snmp_if_in_bps")],
        )?;
        let series_resp = client
            .get(series_url)
            .bearer_auth(&viewer_token)
            .send()
            .await?;
        assert_eq!(series_resp.status(), StatusCode::OK);
        let series_json: JsonValue = series_resp.json().await?;
        let items = series_json["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["series_key"], "ifIndex=2");
        assert_eq!(items[0]["last_value"], 2500.0);
        assert_eq!(items[0]["labels"]["ifName"], "eth0");
        assert_eq!(items[0]["labels"]["ifDescr"], "Uplink Primary");
        assert_eq!(items[1]["series_key"], "ifIndex=5");
        assert_eq!(items[1]["labels"]["ifName"], "eth1");

        let deleted_series = client
            .get(format!("{base_url}/api/v1/devices/{deleted_device_id}/series"))
            .bearer_auth(&viewer_token)
            .send()
            .await?;
        assert_eq!(deleted_series.status(), StatusCode::NOT_FOUND);

        // 7. Alert rules GET list and GET by ID return endpoint_ids accurately.
        let rule_one = client
            .get(format!("{base_url}/api/v1/alerts/rules/{rule_with_endpoints}"))
            .bearer_auth(&viewer_token)
            .send()
            .await?;
        assert_eq!(rule_one.status(), StatusCode::OK);
        let rule_one_json: JsonValue = rule_one.json().await?;
        assert_eq!(
            rule_one_json["endpoint_ids"],
            json!([endpoint_a.to_string(), endpoint_b.to_string()])
        );

        let missing_rule = client
            .get(format!("{base_url}/api/v1/alerts/rules/{}", Uuid::new_v4()))
            .bearer_auth(&viewer_token)
            .send()
            .await?;
        assert_eq!(missing_rule.status(), StatusCode::NOT_FOUND);

        let rules_list = client
            .get(format!("{base_url}/api/v1/alerts/rules"))
            .bearer_auth(&viewer_token)
            .send()
            .await?;
        assert_eq!(rules_list.status(), StatusCode::OK);
        let rules_json: JsonValue = rules_list.json().await?;
        let rules_arr = rules_json["items"].as_array().unwrap();
        assert!(rules_json["total"].as_i64().unwrap() >= 2);
        let found_with = rules_arr
            .iter()
            .find(|r| r["id"] == rule_with_endpoints.to_string())
            .expect("rule_with_endpoints should be in list");
        assert_eq!(
            found_with["endpoint_ids"],
            json!([endpoint_a.to_string(), endpoint_b.to_string()])
        );
        let found_without = rules_arr
            .iter()
            .find(|r| r["id"] == rule_without_endpoints.to_string())
            .expect("rule_without_endpoints should be in list");
        assert_eq!(found_without["endpoint_ids"], json!([]));

        Ok(())
    }
    .await;

    server.abort();

    // Always clean up seeded test rows so repeated runs stay isolated.
    let _ = sqlx::query("DELETE FROM alert_rule_endpoints WHERE rule_id = ANY($1)")
        .bind(&[rule_with_endpoints, rule_without_endpoints][..])
        .execute(&pool)
        .await;
    let _ = sqlx::query("DELETE FROM alert_rules WHERE id = ANY($1)")
        .bind(&[rule_with_endpoints, rule_without_endpoints][..])
        .execute(&pool)
        .await;
    let _ = sqlx::query("DELETE FROM webhook_endpoints WHERE id = ANY($1)")
        .bind(&[endpoint_a, endpoint_b][..])
        .execute(&pool)
        .await;
    let _ = sqlx::query("DELETE FROM metrics WHERE device_id = ANY($1)")
        .bind(&[active_device_id, deleted_device_id][..])
        .execute(&pool)
        .await;
    let _ = sqlx::query("DELETE FROM devices WHERE id = ANY($1)")
        .bind(&[active_device_id, deleted_device_id][..])
        .execute(&pool)
        .await;

    seed_result
}
