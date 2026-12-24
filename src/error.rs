use axum::{
    Json,
    http::{HeaderValue, StatusCode, header::RETRY_AFTER},
    response::{IntoResponse, Response},
};
use serde_json::json;

use crate::crypto::CryptoError;

#[derive(Debug)]
pub enum ApiError {
    BadRequest(&'static str),
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict(&'static str),
    TooManyRequests { retry_after_seconds: u64 },
    Database(sqlx::Error),
    Crypto(CryptoError),
    Internal,
}

impl From<sqlx::Error> for ApiError {
    fn from(error: sqlx::Error) -> Self {
        if let Some(database_error) = error.as_database_error()
            && let Some(mapped) = map_database_sqlstate(database_error.code().as_deref())
        {
            return mapped;
        }
        Self::Database(error)
    }
}

fn map_database_sqlstate(code: Option<&str>) -> Option<ApiError> {
    match code {
        Some("23505") => Some(ApiError::Conflict("resource conflicts with existing data")),
        Some("23514") => Some(ApiError::BadRequest("request violates a data constraint")),
        Some("23503") => Some(ApiError::BadRequest(
            "request references an unknown or in-use resource",
        )),
        _ => None,
    }
}

impl From<CryptoError> for ApiError {
    fn from(error: CryptoError) -> Self {
        tracing::error!(error = %error, "credential encryption operation failed");
        Self::Crypto(error)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut retry_after = None;
        let (status, code, message) = match self {
            Self::BadRequest(message) => (StatusCode::BAD_REQUEST, "bad_request", message),
            Self::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "authentication required",
            ),
            Self::Forbidden => (
                StatusCode::FORBIDDEN,
                "forbidden",
                "insufficient permissions",
            ),
            Self::NotFound => (StatusCode::NOT_FOUND, "not_found", "resource not found"),
            Self::Conflict(message) => (StatusCode::CONFLICT, "conflict", message),
            Self::TooManyRequests {
                retry_after_seconds,
            } => {
                retry_after = Some(retry_after_seconds.max(1));
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    "too_many_requests",
                    "too many requests; please try again later",
                )
            }
            Self::Database(error) => {
                tracing::error!(error = %error, "database operation failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "internal server error",
                )
            }
            Self::Crypto(_) | Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "internal server error",
            ),
        };

        let mut response = (
            status,
            Json(json!({"error": {"code": code, "message": message}})),
        )
            .into_response();
        if let Some(seconds) = retry_after
            && let Ok(value) = HeaderValue::from_str(&seconds.to_string())
        {
            response.headers_mut().insert(RETRY_AFTER, value);
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use axum::{http::StatusCode, response::IntoResponse};

    use super::{ApiError, map_database_sqlstate};

    #[test]
    fn maps_integrity_sqlstates_to_client_errors() {
        assert!(matches!(
            map_database_sqlstate(Some("23505")),
            Some(ApiError::Conflict(_))
        ));
        assert!(matches!(
            map_database_sqlstate(Some("23514")),
            Some(ApiError::BadRequest(_))
        ));
        let fk = map_database_sqlstate(Some("23503")).expect("23503 should map");
        assert_eq!(fk.into_response().status(), StatusCode::BAD_REQUEST);
        assert!(map_database_sqlstate(Some("40P01")).is_none());
        assert!(map_database_sqlstate(None).is_none());
    }
}
