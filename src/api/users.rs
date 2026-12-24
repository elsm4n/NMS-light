use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

use crate::{
    auth::{AuthUser, UserRole, hash_password_async, validate_password_policy},
    error::ApiError,
    state::AppState,
};

use super::pagination::{Page, PaginationQuery};

#[derive(Debug, Serialize, FromRow)]
pub struct UserResponse {
    pub id: Uuid,
    pub email: String,
    pub role: String,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserCreateRequest {
    email: String,
    password: String,
    role: UserRole,
    #[serde(default = "default_is_active")]
    is_active: bool,
}

fn default_is_active() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserPatchRequest {
    role: Option<UserRole>,
    is_active: Option<bool>,
    password: Option<String>,
}

fn validate_and_normalize_email(raw: &str) -> Result<String, ApiError> {
    let email = raw.trim().to_lowercase();
    if email.is_empty()
        || email.len() > 254
        || email
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err(ApiError::BadRequest("email address is invalid"));
    }
    let Some((local, domain)) = email.split_once('@') else {
        return Err(ApiError::BadRequest("email address is invalid"));
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || domain.starts_with('.')
        || domain.ends_with('.')
    {
        return Err(ApiError::BadRequest("email address is invalid"));
    }
    Ok(email)
}

pub async fn list(
    State(state): State<AppState>,
    user: AuthUser,
    Query(query): Query<PaginationQuery>,
) -> Result<Json<Page<UserResponse>>, ApiError> {
    user.require_admin()?;
    let pagination = query.validate()?;

    let items = sqlx::query_as!(
        UserResponse,
        r#"SELECT id, email, role, is_active, created_at, updated_at
           FROM users
           ORDER BY created_at DESC, id ASC
           LIMIT $1 OFFSET $2"#,
        pagination.limit,
        pagination.offset
    )
    .fetch_all(&state.db)
    .await?;

    let total = sqlx::query_scalar!(r#"SELECT COUNT(*) AS "count!" FROM users"#)
        .fetch_one(&state.db)
        .await?;

    Ok(Json(Page {
        items,
        page: pagination.page,
        per_page: pagination.per_page,
        total,
    }))
}

pub async fn create(
    State(state): State<AppState>,
    user: AuthUser,
    Json(request): Json<UserCreateRequest>,
) -> Result<(StatusCode, Json<UserResponse>), ApiError> {
    user.require_admin()?;
    let email = validate_and_normalize_email(&request.email)?;
    validate_password_policy(&request.password)?;

    let password_hash = hash_password_async(request.password)
        .await
        .map_err(|_| ApiError::Internal)?;

    let created = sqlx::query_as!(
        UserResponse,
        r#"INSERT INTO users (email, password_hash, role, is_active)
           VALUES ($1, $2, $3, $4)
           RETURNING id, email, role, is_active, created_at, updated_at"#,
        email,
        password_hash,
        request.role.as_str(),
        request.is_active
    )
    .fetch_one(&state.db)
    .await?;

    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn update(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(request): Json<UserPatchRequest>,
) -> Result<Json<UserResponse>, ApiError> {
    user.require_admin()?;
    if let Some(ref password) = request.password {
        validate_password_policy(password)?;
    }
    let next_password_hash = match request.password {
        Some(password) => Some(
            hash_password_async(password)
                .await
                .map_err(|_| ApiError::Internal)?,
        ),
        None => None,
    };

    let mut transaction = state.db.begin().await?;
    let target = sqlx::query!(
        "SELECT role, is_active FROM users WHERE id = $1 FOR UPDATE",
        id
    )
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or(ApiError::NotFound)?;

    let next_role = request
        .role
        .map(UserRole::as_str)
        .unwrap_or(target.role.as_str());
    let next_is_active = request.is_active.unwrap_or(target.is_active);
    let loses_active_admin =
        target.role == "admin" && target.is_active && (next_role != "admin" || !next_is_active);

    if loses_active_admin {
        let active_admin_ids = sqlx::query_scalar!(
            "SELECT id FROM users WHERE role = 'admin' AND is_active = TRUE FOR UPDATE"
        )
        .fetch_all(&mut *transaction)
        .await?;
        if active_admin_ids.len() <= 1 && active_admin_ids.contains(&id) {
            return Err(ApiError::Conflict(
                "cannot deactivate or demote the last active admin",
            ));
        }
    }

    let updated = sqlx::query_as!(
        UserResponse,
        r#"UPDATE users
           SET role = $2,
               is_active = $3,
               password_hash = COALESCE($4, password_hash),
               updated_at = now()
           WHERE id = $1
           RETURNING id, email, role, is_active, created_at, updated_at"#,
        id,
        next_role,
        next_is_active,
        next_password_hash
    )
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(Json(updated))
}

#[cfg(test)]
mod tests {
    use super::validate_and_normalize_email;

    #[test]
    fn validates_and_normalizes_user_emails() {
        assert_eq!(
            validate_and_normalize_email("  Ops@Example.COM ").unwrap(),
            "ops@example.com"
        );
        assert!(validate_and_normalize_email("").is_err());
        assert!(validate_and_normalize_email("missing-at-sign").is_err());
        assert!(validate_and_normalize_email("a@b@c.com").is_err());
        assert!(validate_and_normalize_email("bad user@example.com").is_err());
        assert!(validate_and_normalize_email("user@.example.com").is_err());
    }
}
