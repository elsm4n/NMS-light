use std::{env, net::SocketAddr};

use ipnet::IpNet;
use reqwest::StatusCode;
use rust_nms::{
    alerting::evaluate_metric,
    api,
    auth::{UserRole, hash_password, issue_token},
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
async fn crud_soft_delete_rbac_outbox_and_pagination_lifecycle() -> anyhow::Result<()> {
    let database_url = env::var("NMS_CRUD_TEST_DATABASE_URL")?;
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url)
        .await?;
    sqlx::migrate!("./migrations").run(&pool).await?;

    let jwt_secret = vec![0x51_u8; 32];
    let cipher = SecretCipher::new([0x62_u8; 32]);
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

    let admin_id = Uuid::new_v4();
    let admin_email = format!("admin-{}@example.com", Uuid::new_v4());
    let admin_password = "InitialAdminPassword!1234";
    let admin_hash = hash_password(admin_password)?;
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, role, is_active) VALUES ($1, $2, $3, 'admin', TRUE)",
    )
    .bind(admin_id)
    .bind(&admin_email)
    .bind(&admin_hash)
    .execute(&pool)
    .await?;

    let (admin_token, _) = issue_token(&jwt_secret, admin_id, UserRole::Admin)
        .map_err(|_| anyhow::anyhow!("failed to issue admin token"))?;
    let (operator_token, _) = issue_token(&jwt_secret, Uuid::new_v4(), UserRole::Operator)
        .map_err(|_| anyhow::anyhow!("failed to issue operator token"))?;
    let (viewer_token, _) = issue_token(&jwt_secret, Uuid::new_v4(), UserRole::Viewer)
        .map_err(|_| anyhow::anyhow!("failed to issue viewer token"))?;

    // 1. Device PATCH preserves stored SNMP & SSH credentials, clears explicit null, updates metadata.
    let create_device = client
        .post(format!("{base_url}/api/v1/devices"))
        .bearer_auth(&operator_token)
        .json(&json!({
            "ip_address": "198.51.100.71",
            "hostname": "edge-gw-01",
            "vendor": "MikroTik",
            "device_type": "router",
            "location": "Rack-A",
            "group_name": "edge",
            "snmp_version": "v2c",
            "snmp_v2c_community": "secret-ro-community",
            "ssh_username": "noc",
            "ssh_private_key": "-----BEGIN OPENSSH PRIVATE KEY-----fake"
        }))
        .send()
        .await?;
    assert_eq!(create_device.status(), StatusCode::CREATED);
    let created_device: JsonValue = create_device.json().await?;
    let device_id = Uuid::parse_str(created_device["id"].as_str().unwrap())?;
    assert_eq!(created_device["has_snmp_credentials"], true);
    assert_eq!(created_device["has_ssh_credentials"], true);

    let patch_device = client
        .patch(format!("{base_url}/api/v1/devices/{device_id}"))
        .bearer_auth(&operator_token)
        .json(&json!({
            "hostname": "edge-gw-01-renamed",
            "location": null,
            "group_name": "core-100%",
            "is_enabled": false
        }))
        .send()
        .await?;
    assert_eq!(patch_device.status(), StatusCode::OK);
    let patched_device: JsonValue = patch_device.json().await?;
    assert_eq!(patched_device["hostname"], "edge-gw-01-renamed");
    assert_eq!(patched_device["location"], JsonValue::Null);
    assert_eq!(patched_device["group_name"], "core-100%");
    assert_eq!(patched_device["is_enabled"], false);
    assert_eq!(patched_device["has_snmp_credentials"], true);
    assert_eq!(patched_device["has_ssh_credentials"], true);

    // 2. Device list filters (group_name, device_type, is_enabled, q with literal `%`).
    let filter_url = reqwest::Url::parse_with_params(
        &format!("{base_url}/api/v1/devices"),
        &[
            ("device_type", "router"),
            ("is_enabled", "false"),
            ("group_name", "core-100%"),
            ("q", "100%"),
        ],
    )?;
    let filtered = client
        .get(filter_url)
        .bearer_auth(&viewer_token)
        .send()
        .await?;
    assert_eq!(filtered.status(), StatusCode::OK);
    let filtered_json: JsonValue = filtered.json().await?;
    assert_eq!(filtered_json["total"], 1);
    assert_eq!(filtered_json["items"][0]["id"], device_id.to_string());

    // 3. Soft-deleted IP can be re-created without 409; restore rejects conflict then succeeds once IP is free.
    let del_first = client
        .delete(format!("{base_url}/api/v1/devices/{device_id}"))
        .bearer_auth(&operator_token)
        .send()
        .await?;
    assert_eq!(del_first.status(), StatusCode::NO_CONTENT);

    let recreate = client
        .post(format!("{base_url}/api/v1/devices"))
        .bearer_auth(&operator_token)
        .json(&json!({
            "ip_address": "198.51.100.71",
            "hostname": "edge-gw-01-replacement",
            "device_type": "router"
        }))
        .send()
        .await?;
    assert_eq!(recreate.status(), StatusCode::CREATED);
    let replacement: JsonValue = recreate.json().await?;
    let replacement_id = Uuid::parse_str(replacement["id"].as_str().unwrap())?;

    // Discovery-style ON CONFLICT (ip_address) WHERE deleted_at IS NULL ignores active IP.
    let conflict_insert: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO devices (ip_address, device_type) VALUES ('198.51.100.71'::inet, 'other') ON CONFLICT (ip_address) WHERE deleted_at IS NULL DO NOTHING RETURNING id",
    )
    .fetch_optional(&pool)
    .await?;
    assert!(conflict_insert.is_none());

    let restore_conflict = client
        .post(format!("{base_url}/api/v1/devices/{device_id}/restore"))
        .bearer_auth(&operator_token)
        .send()
        .await?;
    assert_eq!(restore_conflict.status(), StatusCode::CONFLICT);

    let del_replacement = client
        .delete(format!("{base_url}/api/v1/devices/{replacement_id}"))
        .bearer_auth(&operator_token)
        .send()
        .await?;
    assert_eq!(del_replacement.status(), StatusCode::NO_CONTENT);

    let restored = client
        .post(format!("{base_url}/api/v1/devices/{device_id}/restore"))
        .bearer_auth(&operator_token)
        .send()
        .await?;
    assert_eq!(restored.status(), StatusCode::OK);
    let restored_json: JsonValue = restored.json().await?;
    assert_eq!(restored_json["is_enabled"], true);
    assert_eq!(restored_json["has_snmp_credentials"], true);

    // 4. Webhook + Alert Rule DELETE lifecycle & Outbox deliveries inspection.
    let endpoint_id = Uuid::new_v4();
    let secret_hook_url = "https://hooks.example.com/secret-token-should-never-leak";
    let hook_ct = cipher.encrypt(
        format!("webhook:{endpoint_id}:config").as_bytes(),
        serde_json::to_vec(&json!({"url": secret_hook_url, "bearer_token": "top-secret-bearer"}))?
            .as_slice(),
    )?;
    sqlx::query(
        "INSERT INTO webhook_endpoints (id, name, provider, config_ciphertext, is_enabled) VALUES ($1, 'NOC Primary', 'generic', $2, TRUE)",
    )
    .bind(endpoint_id)
    .bind(&hook_ct)
    .execute(&pool)
    .await?;

    let create_rule = client
        .post(format!("{base_url}/api/v1/alerts/rules"))
        .bearer_auth(&operator_token)
        .json(&json!({
            "name": "High CPU Rule",
            "metric_name": "snmp_cpu_percent",
            "comparison": "gte",
            "warning_threshold": 70.0,
            "critical_threshold": 90.0,
            "consecutive_failures": 1,
            "recovery_successes": 1,
            "endpoint_ids": [endpoint_id]
        }))
        .send()
        .await?;
    assert_eq!(create_rule.status(), StatusCode::CREATED);
    let rule_json: JsonValue = create_rule.json().await?;
    let rule_id = Uuid::parse_str(rule_json["id"].as_str().unwrap())?;

    // Trigger an alert & outbox delivery row.
    let mut tx = pool.begin().await?;
    evaluate_metric(
        &mut tx,
        device_id,
        "snmp_cpu_percent",
        "",
        95.0,
        chrono::Utc::now(),
    )
    .await?;
    tx.commit().await?;

    // Deleting webhook while attached to an active rule returns 409 Conflict.
    let delete_in_use_hook = client
        .delete(format!("{base_url}/api/v1/webhooks/{endpoint_id}"))
        .bearer_auth(&operator_token)
        .send()
        .await?;
    assert_eq!(delete_in_use_hook.status(), StatusCode::CONFLICT);

    // Deleting rule resolves open alerts while preserving alerts/alert_events audit trail.
    let delete_rule = client
        .delete(format!("{base_url}/api/v1/alerts/rules/{rule_id}"))
        .bearer_auth(&operator_token)
        .send()
        .await?;
    assert_eq!(delete_rule.status(), StatusCode::NO_CONTENT);

    let get_deleted_rule = client
        .get(format!("{base_url}/api/v1/alerts/rules/{rule_id}"))
        .bearer_auth(&viewer_token)
        .send()
        .await?;
    assert_eq!(get_deleted_rule.status(), StatusCode::NOT_FOUND);

    // Now webhook can be deleted safely while preserving notification_outbox audit rows.
    let delete_hook = client
        .delete(format!("{base_url}/api/v1/webhooks/{endpoint_id}"))
        .bearer_auth(&operator_token)
        .send()
        .await?;
    assert_eq!(delete_hook.status(), StatusCode::NO_CONTENT);

    let webhooks_page: JsonValue = client
        .get(format!("{base_url}/api/v1/webhooks?page=1&per_page=10"))
        .bearer_auth(&viewer_token)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(webhooks_page["total"], 0);

    // Outbox deliveries endpoint exposes status without leaking URL/token.
    let deliveries_resp = client
        .get(format!(
            "{base_url}/api/v1/webhooks/deliveries?status=pending&endpoint_id={endpoint_id}"
        ))
        .bearer_auth(&viewer_token)
        .send()
        .await?;
    assert_eq!(deliveries_resp.status(), StatusCode::OK);
    let deliveries_text = deliveries_resp.text().await?;
    assert!(!deliveries_text.contains(secret_hook_url));
    assert!(!deliveries_text.contains("top-secret-bearer"));
    let deliveries_json: JsonValue = serde_json::from_str(&deliveries_text)?;
    assert_eq!(deliveries_json["total"], 1);
    assert_eq!(deliveries_json["items"][0]["endpoint_name"], "NOC Primary");
    assert_eq!(deliveries_json["items"][0]["status"], "pending");

    // Alerts and alert_events remain intact and paginated with resolved transition.
    let alerts_page: JsonValue = client
        .get(format!("{base_url}/api/v1/alerts?page=1&per_page=10"))
        .bearer_auth(&viewer_token)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(alerts_page["total"], 1);
    assert_eq!(alerts_page["items"][0]["state"], "resolved");

    let events_page: JsonValue = client
        .get(format!(
            "{base_url}/api/v1/alerts/events?page=1&per_page=10"
        ))
        .bearer_auth(&viewer_token)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(events_page["total"], 2);

    // 5. RBAC on /api/v1/users: operator & viewer get 403; admin manages users + last-admin guard.
    for non_admin in [&operator_token, &viewer_token] {
        let forbidden_list = client
            .get(format!("{base_url}/api/v1/users"))
            .bearer_auth(non_admin)
            .send()
            .await?;
        assert_eq!(forbidden_list.status(), StatusCode::FORBIDDEN);

        let forbidden_create = client
            .post(format!("{base_url}/api/v1/users"))
            .bearer_auth(non_admin)
            .json(&json!({
                "email": "blocked@example.com",
                "password": "VeryLongPassword!9999",
                "role": "viewer"
            }))
            .send()
            .await?;
        assert_eq!(forbidden_create.status(), StatusCode::FORBIDDEN);
    }

    // Cannot deactivate or demote the last active admin.
    let deactivate_last = client
        .patch(format!("{base_url}/api/v1/users/{admin_id}"))
        .bearer_auth(&admin_token)
        .json(&json!({"is_active": false}))
        .send()
        .await?;
    assert_eq!(deactivate_last.status(), StatusCode::CONFLICT);

    let demote_last = client
        .patch(format!("{base_url}/api/v1/users/{admin_id}"))
        .bearer_auth(&admin_token)
        .json(&json!({"role": "operator"}))
        .send()
        .await?;
    assert_eq!(demote_last.status(), StatusCode::CONFLICT);

    // Admin creates a second user, updates role to admin, then can deactivate the first admin.
    let create_user = client
        .post(format!("{base_url}/api/v1/users"))
        .bearer_auth(&admin_token)
        .json(&json!({
            "email": "Ops.User@Example.com",
            "password": "OperatorPassword!1234",
            "role": "operator"
        }))
        .send()
        .await?;
    assert_eq!(create_user.status(), StatusCode::CREATED);
    let user_text = create_user.text().await?;
    assert!(!user_text.contains("password_hash"));
    let created_user: JsonValue = serde_json::from_str(&user_text)?;
    let second_user_id = Uuid::parse_str(created_user["id"].as_str().unwrap())?;
    assert_eq!(created_user["email"], "ops.user@example.com");
    assert_eq!(created_user["role"], "operator");

    let promote_second = client
        .patch(format!("{base_url}/api/v1/users/{second_user_id}"))
        .bearer_auth(&admin_token)
        .json(&json!({"role": "admin"}))
        .send()
        .await?;
    assert_eq!(promote_second.status(), StatusCode::OK);
    let promoted: JsonValue = promote_second.json().await?;
    assert_eq!(promoted["role"], "admin");

    // 6. Self-service password change works and updates login credentials.
    let change_pw = client
        .post(format!("{base_url}/api/v1/auth/change-password"))
        .bearer_auth(&admin_token)
        .json(&json!({
            "current_password": admin_password,
            "new_password": "UpdatedAdminPassword!5678"
        }))
        .send()
        .await?;
    assert_eq!(change_pw.status(), StatusCode::NO_CONTENT);

    let old_login = client
        .post(format!("{base_url}/api/v1/auth/login"))
        .json(&json!({
            "email": admin_email,
            "password": admin_password
        }))
        .send()
        .await?;
    assert_eq!(old_login.status(), StatusCode::UNAUTHORIZED);

    let new_login = client
        .post(format!("{base_url}/api/v1/auth/login"))
        .json(&json!({
            "email": admin_email,
            "password": "UpdatedAdminPassword!5678"
        }))
        .send()
        .await?;
    assert_eq!(new_login.status(), StatusCode::OK);

    // With two active admins, deactivating the first admin now succeeds.
    let deactivate_first = client
        .patch(format!("{base_url}/api/v1/users/{admin_id}"))
        .bearer_auth(&admin_token)
        .json(&json!({"is_active": false}))
        .send()
        .await?;
    assert_eq!(deactivate_first.status(), StatusCode::OK);

    let users_page: JsonValue = client
        .get(format!("{base_url}/api/v1/users?page=1&per_page=10"))
        .bearer_auth(&admin_token)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(users_page["total"], 2);

    server.abort();
    Ok(())
}
