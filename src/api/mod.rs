mod alert_preflight;
mod alerts;
mod auth;
mod devices;
mod discovery;
mod health;
mod metrics;
mod pagination;
mod users;
mod webhooks;
mod websocket;

use std::time::Duration;

use axum::{
    Router,
    http::{HeaderValue, Method, StatusCode, header},
    routing::{get, patch, post, put},
};
use tower_http::{
    cors::{AllowOrigin, CorsLayer},
    limit::RequestBodyLimitLayer,
    timeout::TimeoutLayer,
    trace::TraceLayer,
};

use crate::state::AppState;

pub fn router(state: AppState) -> Router {
    let http_security = state.http_security().clone();
    let cors = build_cors_layer(&http_security.cors_allowed_origins);

    // Apply request timeout and body limit to standard HTTP routes, while keeping the
    // WebSocket upgrade route outside TimeoutLayer so active streams are not terminated.
    let http_routes = Router::new()
        .route("/health/live", get(health::live))
        .route("/health/ready", get(health::ready))
        .route("/api/v1/auth/login", post(auth::login))
        .route("/api/v1/auth/change-password", post(auth::change_password))
        .route("/api/v1/auth/ws-ticket", post(auth::websocket_ticket))
        .route("/api/v1/users", get(users::list).post(users::create))
        .route("/api/v1/users/{id}", patch(users::update))
        .route("/api/v1/discovery/scans", post(discovery::scan))
        .route("/api/v1/discovery/scans/{id}", get(discovery::get_scan))
        .route("/api/v1/alerts/preflight", post(alert_preflight::preflight))
        .route(
            "/api/v1/alerts/rules",
            get(alerts::list_rules).post(alerts::create_rule),
        )
        .route(
            "/api/v1/alerts/rules/{id}",
            get(alerts::get_rule)
                .put(alerts::update_rule)
                .delete(alerts::delete_rule),
        )
        .route(
            "/api/v1/alerts/rules/{id}/enabled",
            patch(alerts::set_rule_enabled),
        )
        .route("/api/v1/alerts", get(alerts::list_alerts))
        .route("/api/v1/alerts/events", get(alerts::list_events))
        .route(
            "/api/v1/webhooks",
            get(webhooks::list).post(webhooks::create),
        )
        .route(
            "/api/v1/webhooks/deliveries",
            get(webhooks::list_deliveries),
        )
        .route(
            "/api/v1/webhooks/{id}",
            put(webhooks::update).delete(webhooks::delete),
        )
        .route(
            "/api/v1/webhooks/{id}/enabled",
            patch(webhooks::set_enabled),
        )
        .route("/api/v1/devices", get(devices::list).post(devices::create))
        .route(
            "/api/v1/devices/{id}",
            get(devices::get_one)
                .put(devices::update)
                .patch(devices::patch)
                .delete(devices::delete),
        )
        .route("/api/v1/devices/{id}/restore", post(devices::restore))
        .route("/api/v1/devices/{id}/metrics", get(metrics::device_metrics))
        .route("/api/v1/devices/{id}/series", get(metrics::device_series))
        .layer(RequestBodyLimitLayer::new(64 * 1024))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            http_security.request_timeout,
        ));

    let ws_routes = Router::new().route("/api/v1/ws", get(websocket::upgrade));

    http_routes
        .merge(ws_routes)
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

fn build_cors_layer(allowed_origins: &[String]) -> CorsLayer {
    let origins = allowed_origins
        .iter()
        .filter_map(|origin| HeaderValue::from_str(origin).ok())
        .collect::<Vec<_>>();
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE, header::ACCEPT])
        .max_age(Duration::from_secs(600))
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, time::Duration};

    use axum::{Router, http::StatusCode, routing::get};
    use tokio::net::TcpListener;
    use tower_http::timeout::TimeoutLayer;

    use super::build_cors_layer;

    #[tokio::test]
    async fn cors_layer_allows_only_configured_origins_and_defaults_restrictive()
    -> anyhow::Result<()> {
        let app = Router::new()
            .route("/health/live", get(|| async { StatusCode::OK }))
            .layer(build_cors_layer(&["https://nms.example.com".to_owned()]));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr: SocketAddr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::builder().no_proxy().build()?;
        let allowed = client
            .get(format!("http://{addr}/health/live"))
            .header("Origin", "https://nms.example.com")
            .send()
            .await?;
        assert_eq!(allowed.status(), StatusCode::OK);
        assert_eq!(
            allowed
                .headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://nms.example.com")
        );

        let disallowed = client
            .get(format!("http://{addr}/health/live"))
            .header("Origin", "https://evil.example.org")
            .send()
            .await?;
        assert_eq!(disallowed.status(), StatusCode::OK);
        assert!(
            disallowed
                .headers()
                .get("access-control-allow-origin")
                .is_none()
        );

        server.abort();

        let default_app = Router::new()
            .route("/health/live", get(|| async { StatusCode::OK }))
            .layer(build_cors_layer(&[]));
        let default_listener = TcpListener::bind("127.0.0.1:0").await?;
        let default_addr: SocketAddr = default_listener.local_addr()?;
        let default_server = tokio::spawn(async move {
            let _ = axum::serve(default_listener, default_app).await;
        });

        let default_res = client
            .get(format!("http://{default_addr}/health/live"))
            .header("Origin", "https://nms.example.com")
            .send()
            .await?;
        assert!(
            default_res
                .headers()
                .get("access-control-allow-origin")
                .is_none()
        );
        default_server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn timeout_layer_returns_408_for_slow_http_handlers() -> anyhow::Result<()> {
        let app = Router::new()
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    StatusCode::OK
                }),
            )
            .layer(TimeoutLayer::with_status_code(
                StatusCode::REQUEST_TIMEOUT,
                Duration::from_millis(40),
            ));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr: SocketAddr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::builder().no_proxy().build()?;
        let response = client.get(format!("http://{addr}/slow")).send().await?;
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);

        server.abort();
        Ok(())
    }
}
