//! 管理员登录、登出与会话管理路由。

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Path, State};
use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};

use super::{AdminSession, ApiError, AppState};
use crate::auth;
use crate::db::{NewAdminSession, NewAuditLog};

/// 登录请求体。
#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub password: String,
    #[serde(default)]
    pub operator_label: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct LoginResponse {
    session_id: String,
    operator_label: String,
    expires_at: i64,
}

#[derive(Debug, Serialize)]
pub struct OkResponse {
    ok: bool,
}

#[derive(Debug, Serialize)]
pub struct SessionView {
    id: String,
    operator_label: Option<String>,
    remote_ip: Option<String>,
    user_agent: Option<String>,
    created_at: i64,
    last_seen_at: i64,
    expires_at: i64,
    is_current: bool,
}

#[derive(Debug, Serialize)]
pub struct SessionsResponse {
    sessions: Vec<SessionView>,
}

/// 管理员登录：校验口令、防爆破限流、签发会话 Cookie 并写审计日志。
pub async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<LoginRequest>,
) -> Result<Response, ApiError> {
    let client_ip = auth::resolve_client_ip(state.trust_proxy_headers, &headers, peer);
    if let Err(retry_after_secs) = state.limiter.check(client_ip) {
        return Err(ApiError::TooManyRequests { retry_after_secs });
    }

    let verified = auth::verify_admin_password(&state.db, &payload.password)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "管理员口令校验失败");
            ApiError::Internal
        })?;
    if !verified {
        state.limiter.record_failure(client_ip);
        return Err(ApiError::Unauthorized("口令错误".to_string()));
    }
    state.limiter.clear(client_ip);

    let operator_label = auth::resolve_operator_label(
        state.cf_access_header.as_deref(),
        &headers,
        payload.operator_label.as_deref(),
    );
    let (token, token_hash, session_id) = auth::generate_session_credentials().map_err(|err| {
        tracing::error!(error = %err, "会话凭据生成失败");
        ApiError::Internal
    })?;
    let now = auth::now_secs();
    let expires_at = now + state.session_ttl_secs;
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(|text| text.chars().take(256).collect::<String>());
    let session = state
        .db
        .create_admin_session(
            NewAdminSession {
                id: session_id.clone(),
                token_hash,
                operator_label: Some(operator_label.clone()),
                remote_ip: Some(client_ip.to_string()),
                user_agent,
                expires_at,
            },
            now,
        )
        .await?;
    state
        .db
        .insert_audit_log(
            NewAuditLog {
                session_id: Some(session_id.clone()),
                operator_label: Some(operator_label.clone()),
                action: "auth.login".to_string(),
                target_id: Some(session_id.clone()),
                detail: Some(format!("remote_ip={client_ip}")),
            },
            now,
        )
        .await?;

    let secure = state.trust_proxy_headers && auth::is_https_request(&headers);
    let cookie = auth::build_session_cookie(
        &state.base_path,
        &token,
        state.session_ttl_secs,
        secure,
    );
    let mut response = Json(LoginResponse {
        session_id: session.id,
        operator_label,
        expires_at: session.expires_at,
    })
    .into_response();
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    Ok(response)
}

/// 管理员登出：撤销当前会话并清空客户端 Cookie。
pub async fn logout(
    State(state): State<AppState>,
    session: AdminSession,
) -> Result<Response, ApiError> {
    let now = auth::now_secs();
    state.db.revoke_admin_session(&session.id, now).await?;
    state
        .db
        .insert_audit_log(
            NewAuditLog {
                session_id: Some(session.id.clone()),
                operator_label: Some(session.operator_label.clone()),
                action: "auth.logout".to_string(),
                target_id: Some(session.id.clone()),
                detail: None,
            },
            now,
        )
        .await?;
    let mut response = Json(OkResponse { ok: true }).into_response();
    if let Ok(value) = HeaderValue::from_str(&auth::build_clear_cookie(&state.base_path)) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    Ok(response)
}

/// 列出当前全部有效会话（绝不返回 `token_hash`，并标出 `is_current`）。
pub async fn list_sessions(
    State(state): State<AppState>,
    session: AdminSession,
) -> Result<Json<SessionsResponse>, ApiError> {
    let now = auth::now_secs();
    let records = state.db.list_active_admin_sessions(now).await?;
    let sessions = records
        .into_iter()
        .map(|record| SessionView {
            is_current: record.id == session.id,
            id: record.id,
            operator_label: record.operator_label,
            remote_ip: record.remote_ip,
            user_agent: record.user_agent,
            created_at: record.created_at,
            last_seen_at: record.last_seen_at,
            expires_at: record.expires_at,
        })
        .collect();
    Ok(Json(SessionsResponse { sessions }))
}

/// 撤销指定会话。
pub async fn revoke_session(
    State(state): State<AppState>,
    session: AdminSession,
    Path(sid): Path<String>,
) -> Result<Json<OkResponse>, ApiError> {
    let now = auth::now_secs();
    let revoked = state.db.revoke_admin_session(&sid, now).await?;
    if !revoked {
        return Err(ApiError::NotFound("会话不存在或已失效".to_string()));
    }
    state
        .db
        .insert_audit_log(
            NewAuditLog {
                session_id: Some(session.id.clone()),
                operator_label: Some(session.operator_label.clone()),
                action: "auth.session.revoke".to_string(),
                target_id: Some(sid),
                detail: None,
            },
            now,
        )
        .await?;
    Ok(Json(OkResponse { ok: true }))
}
