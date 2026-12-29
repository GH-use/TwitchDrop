//! 浏览器交互登录、同端口 noVNC 反代、`auth-token` 导入与一次性 Helper 上报路由。

use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::extract::ws::{Message as AxumWsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Path, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message as TungsteniteMessage;

use super::{AdminSession, ApiError, AppState};
use crate::auth;
use crate::browser_client::BrowserClientError;
use crate::crypto::{constant_time_eq, generate_random_token, hash_token};
use crate::db::{AccountCredentialsUpdate, DbError, NewAuditLog};

/// 一次性 Helper 口令请求头。
pub const HELPER_TOKEN_HEADER: &str = "X-TwitchDrop-Helper-Token";
/// 一次性 Helper 口令默认有效期（秒）。
pub const HELPER_NONCE_TTL_SECS: i64 = 600;
/// HTTP 反代请求体上限（字节）。
const PROXY_BODY_LIMIT_BYTES: usize = 1024 * 1024;
/// WebSocket 上游握手超时（秒）。
const WS_CONNECT_TIMEOUT_SECS: u64 = 15;

#[derive(Debug, Deserialize)]
pub struct LoginTokenRequest {
    pub auth_token: String,
    #[serde(default)]
    pub trigger_integrity_refresh: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct HelperReportRequest {
    #[serde(default)]
    pub helper_token: Option<String>,
    #[serde(default)]
    pub auth_token: Option<String>,
    #[serde(default)]
    pub client_integrity: Option<String>,
    #[serde(default)]
    pub integrity_expires_at: Option<i64>,
    #[serde(default)]
    pub cookies_json: Option<String>,
    #[serde(default)]
    pub twitch_user_id: Option<String>,
    #[serde(default)]
    pub login: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct BrowserLoginStartResponse {
    session_id: String,
    entry_path: String,
    expires_at: i64,
}

#[derive(Debug, Serialize)]
pub struct BrowserSessionStatusResponse {
    session_id: String,
    account_id: i64,
    status: String,
    synced: bool,
    has_auth_token: bool,
    has_integrity_token: bool,
    integrity_expires_at: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct DeleteBrowserSessionResponse {
    ok: bool,
    session_id: String,
}

#[derive(Debug, Serialize)]
pub struct LoginTokenResponse {
    ok: bool,
    account_id: i64,
    has_auth_token: bool,
    integrity_status: String,
}

#[derive(Debug, Serialize)]
pub struct HelperTokenResponse {
    token: String,
    report_url: String,
    expires_at: i64,
}

#[derive(Debug, Serialize)]
pub struct HelperReportResponse {
    ok: bool,
    account_id: i64,
}

fn base_prefix(state: &AppState) -> &str {
    if state.base_path.is_empty() {
        ""
    } else {
        state.base_path.as_str()
    }
}

fn map_browser_error(err: BrowserClientError) -> ApiError {
    match err {
        BrowserClientError::NotFound => ApiError::NotFound("浏览器会话不存在".to_string()),
        other => ApiError::BadGateway(format!("浏览器侧车请求失败：{other}")),
    }
}

fn map_db_write_error(err: DbError) -> ApiError {
    match err {
        DbError::NotFound => ApiError::NotFound("账号不存在".to_string()),
        DbError::VersionConflict => ApiError::Conflict("版本冲突，请刷新后重试".to_string()),
        DbError::Sqlx(ref message) if message.contains("UNIQUE") => {
            ApiError::Conflict("login 已存在".to_string())
        }
        other => ApiError::from(other),
    }
}

fn decrypt_optional_secret(
    state: &AppState,
    encrypted: Option<&str>,
) -> Result<Option<String>, ApiError> {
    match encrypted {
        None => Ok(None),
        Some(value) => Ok(Some(state.crypto.decrypt_str(value)?.to_string())),
    }
}

fn encrypt_non_empty(state: &AppState, value: Option<&str>) -> Result<Option<String>, ApiError> {
    match value.map(str::trim).filter(|text| !text.is_empty()) {
        None => Ok(None),
        Some(text) => Ok(Some(state.crypto.encrypt_str(text)?)),
    }
}

fn non_empty_owned(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(|text| text.to_string())
}

/// 申请交互登录会话并记录会话归属映射。
pub async fn create_browser_session(
    State(state): State<AppState>,
    session: AdminSession,
    Path(id): Path<i64>,
) -> Result<Json<BrowserLoginStartResponse>, ApiError> {
    let account = state
        .db
        .get_account(id)
        .await?
        .ok_or_else(|| ApiError::NotFound("账号不存在".to_string()))?;
    let proxy = decrypt_optional_secret(&state, account.proxy_url_enc.as_deref())?;
    let created = state
        .browser_client
        .create_interactive_session(&id.to_string(), proxy.as_deref(), None)
        .await
        .map_err(map_browser_error)?;
    state
        .browser_sessions
        .insert(created.session_id.clone(), id);
    let entry_path = format!(
        "{}/admin/browser-sessions/{}/vnc.html",
        base_prefix(&state),
        created.session_id
    );
    let now = auth::now_secs();
    state
        .db
        .insert_audit_log(
            NewAuditLog {
                session_id: Some(session.id.clone()),
                operator_label: Some(session.operator_label.clone()),
                action: "account.login.browser.start".to_string(),
                target_id: Some(id.to_string()),
                detail: Some(format!("session_id={}", created.session_id)),
            },
            now,
        )
        .await?;
    Ok(Json(BrowserLoginStartResponse {
        session_id: created.session_id,
        entry_path,
        expires_at: created.expires_at,
    }))
}

/// 查询会话状态；检测到 `completed` 时加密落库凭据、清理远端会话并返回脱敏结果。
pub async fn get_browser_session(
    State(state): State<AppState>,
    _session: AdminSession,
    Path(sid): Path<String>,
) -> Result<Json<BrowserSessionStatusResponse>, ApiError> {
    let account_id = state
        .browser_sessions
        .get(&sid)
        .map(|entry| *entry.value())
        .ok_or_else(|| ApiError::NotFound("浏览器会话不存在或已回收".to_string()))?;
    let snapshot = state
        .browser_client
        .get_session_status(&sid)
        .await
        .map_err(map_browser_error)?;
    let now = auth::now_secs();

    if snapshot.status == "completed" {
        let update = AccountCredentialsUpdate {
            auth_token_enc: encrypt_non_empty(&state, snapshot.auth_token.as_deref())?,
            integrity_token_enc: encrypt_non_empty(&state, snapshot.client_integrity.as_deref())?,
            integrity_expires_at: snapshot.integrity_expires_at,
            cookies_enc: encrypt_non_empty(&state, snapshot.cookies_json.as_deref())?,
            twitch_user_id: non_empty_owned(snapshot.twitch_user_id.as_deref()),
            login: non_empty_owned(snapshot.login.as_deref()),
        };
        let updated = state
            .db
            .update_account_credentials(account_id, update, now)
            .await
            .map_err(map_db_write_error)?;
        if let Err(err) = state.browser_client.delete_session(&sid).await {
            tracing::warn!(error = %err, "回收远端浏览器会话失败");
        }
        state.browser_sessions.remove(&sid);
        state
            .db
            .insert_audit_log(
                NewAuditLog {
                    session_id: None,
                    operator_label: Some("browser-session".to_string()),
                    action: "account.login.browser.completed".to_string(),
                    target_id: Some(account_id.to_string()),
                    detail: Some(format!(
                        "session_id={sid} synced=1 version={}",
                        updated.version
                    )),
                },
                now,
            )
            .await?;
        return Ok(Json(BrowserSessionStatusResponse {
            session_id: sid,
            account_id,
            status: "completed".to_string(),
            synced: true,
            has_auth_token: updated.auth_token_enc.is_some(),
            has_integrity_token: updated.integrity_token_enc.is_some(),
            integrity_expires_at: updated.integrity_expires_at,
        }));
    }

    let terminal = snapshot.status == "expired" || snapshot.status == "error";
    if terminal {
        if let Err(err) = state.browser_client.delete_session(&sid).await {
            tracing::warn!(error = %err, "回收终态浏览器会话失败");
        }
        state.browser_sessions.remove(&sid);
    }
    Ok(Json(BrowserSessionStatusResponse {
        session_id: sid,
        account_id,
        status: snapshot.status,
        synced: false,
        has_auth_token: false,
        has_integrity_token: false,
        integrity_expires_at: None,
    }))
}

/// 销毁会话并清理内存归属映射。
pub async fn delete_browser_session(
    State(state): State<AppState>,
    session: AdminSession,
    Path(sid): Path<String>,
) -> Result<Json<DeleteBrowserSessionResponse>, ApiError> {
    let account_id = state.browser_sessions.remove(&sid).map(|(_, id)| id);
    match state.browser_client.delete_session(&sid).await {
        Ok(()) => {}
        Err(BrowserClientError::NotFound) if account_id.is_none() => {
            return Err(ApiError::NotFound("浏览器会话不存在".to_string()));
        }
        Err(BrowserClientError::NotFound) => {}
        Err(err) => return Err(map_browser_error(err)),
    }
    let now = auth::now_secs();
    state
        .db
        .insert_audit_log(
            NewAuditLog {
                session_id: Some(session.id.clone()),
                operator_label: Some(session.operator_label.clone()),
                action: "account.login.browser.delete".to_string(),
                target_id: account_id.map(|id| id.to_string()),
                detail: Some(format!("session_id={sid}")),
            },
            now,
        )
        .await?;
    Ok(Json(DeleteBrowserSessionResponse { ok: true, session_id: sid }))
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::UPGRADE)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false)
}

/// 单端口 noVNC 反代：同一路由分别处理普通 HTTP 与 WebSocket 升级。
pub async fn proxy_browser_session(
    State(state): State<AppState>,
    _session: AdminSession,
    Path((sid, rest)): Path<(String, String)>,
    request: Request<Body>,
) -> Result<Response, ApiError> {
    let normalized_rest = rest.trim_start_matches('/').to_string();
    let (mut parts, body) = request.into_parts();
    if is_websocket_upgrade(&parts.headers) {
        let ws = WebSocketUpgrade::from_request_parts(&mut parts, &state)
            .await
            .map_err(|_| ApiError::BadRequest("WebSocket 升级请求非法".to_string()))?;
        let upstream_request = state
            .browser_client
            .build_novnc_ws_request(&sid, &normalized_rest)
            .map_err(map_browser_error)?;
        return Ok(ws.on_upgrade(move |socket| handle_websocket_proxy(socket, upstream_request)));
    }

    let query = parts.uri.query().map(|value| value.to_string());
    let forwarded_headers: Vec<(String, String)> = parts
        .headers
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|text| (name.as_str().to_string(), text.to_string()))
        })
        .collect();
    let body = to_bytes(body, PROXY_BODY_LIMIT_BYTES)
        .await
        .map_err(|_| ApiError::BadRequest("请求体过大或读取失败".to_string()))?;
    let upstream = state
        .browser_client
        .proxy_novnc_http(
            &sid,
            &normalized_rest,
            query.as_deref(),
            parts.method.as_str(),
            &forwarded_headers,
            body,
        )
        .await
        .map_err(map_browser_error)?;
    let status = StatusCode::from_u16(upstream.status).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut response = Response::builder()
        .status(status)
        .body(Body::from(upstream.body))
        .map_err(|_| ApiError::Internal)?;
    for (name, value) in upstream.headers {
        if let (Ok(header_name), Ok(header_value)) = (
            axum::http::HeaderName::from_bytes(name.as_bytes()),
            axum::http::HeaderValue::from_str(&value),
        ) {
            response.headers_mut().append(header_name, header_value);
        }
    }
    Ok(response)
}

async fn handle_websocket_proxy(
    client_socket: WebSocket,
    upstream_request: tokio_tungstenite::tungstenite::http::Request<()>,
) {
    let upstream = match tokio::time::timeout(
        Duration::from_secs(WS_CONNECT_TIMEOUT_SECS),
        connect_async(upstream_request),
    )
    .await
    {
        Ok(Ok((stream, _))) => stream,
        _ => {
            let mut socket = client_socket;
            let _ = socket.send(AxumWsMessage::Close(None)).await;
            return;
        }
    };
    let (mut client_tx, mut client_rx) = client_socket.split();
    let (mut upstream_tx, mut upstream_rx) = upstream.split();

    let client_to_upstream = async {
        while let Some(item) = client_rx.next().await {
            let message = match item {
                Ok(message) => message,
                Err(_) => break,
            };
            match axum_to_tungstenite(message) {
                Some(converted) => {
                    if upstream_tx.send(converted).await.is_err() {
                        break;
                    }
                }
                None => break,
            }
        }
    };
    let upstream_to_client = async {
        while let Some(item) = upstream_rx.next().await {
            let message = match item {
                Ok(message) => message,
                Err(_) => break,
            };
            match tungstenite_to_axum(message) {
                Some(converted) => {
                    if client_tx.send(converted).await.is_err() {
                        break;
                    }
                }
                None => break,
            }
        }
    };

    tokio::select! {
        _ = client_to_upstream => {}
        _ = upstream_to_client => {}
    }
    let _ = client_tx.close().await;
    let _ = upstream_tx.close().await;
}

fn axum_to_tungstenite(message: AxumWsMessage) -> Option<TungsteniteMessage> {
    match message {
        AxumWsMessage::Text(text) => Some(TungsteniteMessage::Text(text.to_string().into())),
        AxumWsMessage::Binary(data) => Some(TungsteniteMessage::Binary(data.to_vec().into())),
        AxumWsMessage::Ping(data) => Some(TungsteniteMessage::Ping(data.to_vec().into())),
        AxumWsMessage::Pong(data) => Some(TungsteniteMessage::Pong(data.to_vec().into())),
        AxumWsMessage::Close(_) => None,
    }
}

fn tungstenite_to_axum(message: TungsteniteMessage) -> Option<AxumWsMessage> {
    match message {
        TungsteniteMessage::Text(text) => Some(AxumWsMessage::Text(text.to_string().into())),
        TungsteniteMessage::Binary(data) => Some(AxumWsMessage::Binary(data.to_vec().into())),
        TungsteniteMessage::Ping(data) => Some(AxumWsMessage::Ping(data.to_vec().into())),
        TungsteniteMessage::Pong(data) => Some(AxumWsMessage::Pong(data.to_vec().into())),
        TungsteniteMessage::Close(_) => None,
        _ => None,
    }
}

/// 导入 `auth-token`：先加密落库，再按需尝试静默 Integrity 续期；侧车不可达时降级为待续期。
pub async fn import_auth_token(
    State(state): State<AppState>,
    session: AdminSession,
    Path(id): Path<i64>,
    Json(payload): Json<LoginTokenRequest>,
) -> Result<Json<LoginTokenResponse>, ApiError> {
    let auth_token = payload.auth_token.trim();
    if auth_token.is_empty() {
        return Err(ApiError::BadRequest("auth_token 不能为空".to_string()));
    }
    let account = state
        .db
        .get_account(id)
        .await?
        .ok_or_else(|| ApiError::NotFound("账号不存在".to_string()))?;
    let now = auth::now_secs();
    let auth_token_enc = state.crypto.encrypt_str(auth_token)?;
    state
        .db
        .update_account_credentials(
            id,
            AccountCredentialsUpdate {
                auth_token_enc: Some(auth_token_enc),
                ..Default::default()
            },
            now,
        )
        .await
        .map_err(map_db_write_error)?;

    let trigger = payload.trigger_integrity_refresh.unwrap_or(true);
    let mut integrity_status = if trigger {
        "pending_no_cookies".to_string()
    } else {
        "skipped".to_string()
    };

    if trigger {
        if let Some(cookies) = decrypt_optional_secret(&state, account.cookies_enc.as_deref())? {
            if !cookies.trim().is_empty() {
                let proxy = decrypt_optional_secret(&state, account.proxy_url_enc.as_deref())?;
                match state
                    .browser_client
                    .refresh_integrity(proxy.as_deref().unwrap_or(""), &cookies, None)
                    .await
                {
                    Ok(result) => {
                        let next_update = AccountCredentialsUpdate {
                            integrity_token_enc: encrypt_non_empty(
                                &state,
                                result.client_integrity.as_deref(),
                            )?,
                            integrity_expires_at: result.integrity_expires_at,
                            cookies_enc: encrypt_non_empty(
                                &state,
                                result.cookies_json.as_deref(),
                            )?,
                            ..Default::default()
                        };
                        match state
                            .db
                            .update_account_credentials(id, next_update, auth::now_secs())
                            .await
                        {
                            Ok(_) => integrity_status = "refreshed".to_string(),
                            Err(err) => {
                                tracing::warn!(error = %err, "Integrity 续期结果落库失败");
                                integrity_status = "pending_refresh_failed".to_string();
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "浏览器侧车 Integrity 续期失败，已降级为待续期");
                        integrity_status = "pending_refresh_failed".to_string();
                    }
                }
            }
        }
    }

    state
        .db
        .insert_audit_log(
            NewAuditLog {
                session_id: Some(session.id.clone()),
                operator_label: Some(session.operator_label.clone()),
                action: "account.login.token".to_string(),
                target_id: Some(id.to_string()),
                detail: Some(format!("integrity_status={integrity_status}")),
            },
            auth::now_secs(),
        )
        .await?;
    Ok(Json(LoginTokenResponse {
        ok: true,
        account_id: id,
        has_auth_token: true,
        integrity_status,
    }))
}

/// 签发一次性短时 Helper 上报口令（库内仅存 `blake3` 摘要）。
pub async fn issue_helper_token(
    State(state): State<AppState>,
    session: AdminSession,
    Path(id): Path<i64>,
) -> Result<Json<HelperTokenResponse>, ApiError> {
    if state.db.get_account(id).await?.is_none() {
        return Err(ApiError::NotFound("账号不存在".to_string()));
    }
    let token = generate_random_token()?;
    let token_text = token.expose_secret().to_string();
    let nonce_hash = hash_token(&token_text);
    let now = auth::now_secs();
    let expires_at = now + HELPER_NONCE_TTL_SECS;
    state
        .db
        .create_helper_nonce(&nonce_hash, id, expires_at)
        .await?;
    state
        .db
        .insert_audit_log(
            NewAuditLog {
                session_id: Some(session.id.clone()),
                operator_label: Some(session.operator_label.clone()),
                action: "account.login.helper_token".to_string(),
                target_id: Some(id.to_string()),
                detail: Some(format!("expires_at={expires_at}")),
            },
            now,
        )
        .await?;
    let report_url = format!("{}/api/v1/helper/report", base_prefix(&state));
    Ok(Json(HelperTokenResponse {
        token: token_text,
        report_url,
        expires_at,
    }))
}

/// 接收本地 Helper 上报：免管理员 Cookie，凭一次性口令原子消费并加密落库。
pub async fn helper_report(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<HelperReportRequest>,
) -> Result<Json<HelperReportResponse>, ApiError> {
    let token = headers
        .get(HELPER_TOKEN_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(|text| text.to_string())
        .or_else(|| payload.helper_token.as_deref().and_then(|v| non_empty_owned(Some(v))))
        .ok_or_else(|| ApiError::Unauthorized("一次性口令无效或已过期".to_string()))?;
    let auth_token = payload
        .auth_token
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| ApiError::BadRequest("auth_token 不能为空".to_string()))?;

    let now = auth::now_secs();
    let provided_hash = hash_token(&token);
    let consumed = state
        .db
        .consume_helper_nonce(&provided_hash, now)
        .await?;
    let record = consumed.ok_or_else(|| ApiError::Unauthorized("一次性口令无效或已过期".to_string()))?;
    if !constant_time_eq(record.nonce_hash.as_bytes(), provided_hash.as_bytes()) {
        return Err(ApiError::Unauthorized(
            "一次性口令无效或已过期".to_string(),
        ));
    }

    let update = AccountCredentialsUpdate {
        auth_token_enc: Some(state.crypto.encrypt_str(auth_token)?),
        integrity_token_enc: encrypt_non_empty(&state, payload.client_integrity.as_deref())?,
        integrity_expires_at: payload.integrity_expires_at,
        cookies_enc: encrypt_non_empty(&state, payload.cookies_json.as_deref())?,
        twitch_user_id: non_empty_owned(payload.twitch_user_id.as_deref()),
        login: non_empty_owned(payload.login.as_deref()),
    };
    let updated = state
        .db
        .update_account_credentials(record.account_id, update, now)
        .await
        .map_err(map_db_write_error)?;
    state
        .db
        .insert_audit_log(
            NewAuditLog {
                session_id: None,
                operator_label: Some("helper".to_string()),
                action: "account.login.helper_report".to_string(),
                target_id: Some(record.account_id.to_string()),
                detail: Some(format!("version={}", updated.version)),
            },
            now,
        )
        .await?;
    Ok(Json(HelperReportResponse {
        ok: true,
        account_id: record.account_id,
    }))
}
