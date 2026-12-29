//! 账号与代理加密 CRUD 及审计日志查询路由（响应全程脱敏）。

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use url::Url;

use super::{AdminSession, ApiError, AppState};
use crate::auth;
use crate::db::{Account, AccountUpdateFull, DbError, NewAccount, NewAccountSecrets, NewAuditLog};

const ALLOWED_PROXY_SCHEMES: [&str; 4] = ["http", "https", "socks5", "socks5h"];

#[derive(Debug, Serialize)]
pub struct OkResponse {
    ok: bool,
}

#[derive(Debug, Serialize)]
pub struct AccountView {
    id: i64,
    twitch_user_id: Option<String>,
    login: String,
    display_name: Option<String>,
    enabled: bool,
    has_proxy: bool,
    proxy_masked: Option<String>,
    has_auth_token: bool,
    has_integrity_token: bool,
    integrity_expires_at: Option<i64>,
    priority_games: Vec<String>,
    version: i64,
    created_at: i64,
    updated_at: i64,
}

#[derive(Debug, Serialize)]
pub struct AccountsResponse {
    accounts: Vec<AccountView>,
}

#[derive(Debug, Deserialize)]
pub struct CreateAccountRequest {
    #[serde(default)]
    pub twitch_user_id: Option<String>,
    pub login: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub proxy_url: Option<String>,
    #[serde(default)]
    pub priority_games: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateAccountRequest {
    pub version: i64,
    #[serde(default)]
    pub twitch_user_id: Option<String>,
    pub login: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub proxy_url: Option<String>,
    #[serde(default)]
    pub priority_games: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
pub struct VersionQuery {
    pub version: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct AuditLogView {
    id: i64,
    session_id: Option<String>,
    operator_label: Option<String>,
    action: String,
    target_id: Option<String>,
    detail: Option<String>,
    created_at: i64,
}

#[derive(Debug, Serialize)]
pub struct AuditLogsResponse {
    items: Vec<AuditLogView>,
    total: i64,
    limit: i64,
    offset: i64,
}

fn validate_login(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 64 {
        return Err(ApiError::BadRequest(
            "login 长度必须在 1 到 64 个字符之间".to_string(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(ApiError::BadRequest(
            "login 不得包含控制字符".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_proxy_url(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed)
        .map_err(|_| ApiError::BadRequest("proxy_url 不是合法的 URL".to_string()))?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if !ALLOWED_PROXY_SCHEMES.contains(&scheme.as_str()) {
        return Err(ApiError::BadRequest(
            "proxy_url 仅支持 http/https/socks5/socks5h 协议".to_string(),
        ));
    }
    if parsed.host_str().is_none() {
        return Err(ApiError::BadRequest(
            "proxy_url 缺少主机地址".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn mask_proxy_url(plain: &str) -> Option<String> {
    let parsed = Url::parse(plain).ok()?;
    let host = parsed.host_str()?;
    let port_part = parsed
        .port()
        .map(|port| format!(":{port}"))
        .unwrap_or_default();
    let has_credentials = !parsed.username().is_empty() || parsed.password().is_some();
    if has_credentials {
        Some(format!("{}://***@{}{}", parsed.scheme(), host, port_part))
    } else {
        Some(format!("{}://{}{}", parsed.scheme(), host, port_part))
    }
}

fn validate_priority_games(games: &[String]) -> Result<Vec<String>, ApiError> {
    let mut cleaned = Vec::with_capacity(games.len());
    for game in games {
        let trimmed = game.trim();
        if trimmed.is_empty() {
            return Err(ApiError::BadRequest(
                "priority_games 不允许空字符串".to_string(),
            ));
        }
        cleaned.push(trimmed.to_string());
    }
    Ok(cleaned)
}

fn proxy_masked_from_encrypted(state: &AppState, encrypted: Option<&str>) -> Option<String> {
    let encrypted = encrypted?;
    match state.crypto.decrypt_str(encrypted) {
        Ok(plain) => mask_proxy_url(plain.as_str()),
        Err(err) => {
            tracing::warn!(error = %err, "代理地址解密失败，已返回空脱敏字段");
            None
        }
    }
}

fn parse_priority_games(raw: Option<&str>) -> Vec<String> {
    raw.and_then(|text| serde_json::from_str::<Vec<String>>(text).ok())
        .unwrap_or_default()
}

fn build_account_view(state: &AppState, account: &Account) -> AccountView {
    AccountView {
        id: account.id,
        twitch_user_id: account.twitch_user_id.clone(),
        login: account.login.clone(),
        display_name: account.display_name.clone(),
        enabled: account.enabled,
        has_proxy: account.proxy_url_enc.is_some(),
        proxy_masked: proxy_masked_from_encrypted(state, account.proxy_url_enc.as_deref()),
        has_auth_token: account.auth_token_enc.is_some(),
        has_integrity_token: account.integrity_token_enc.is_some(),
        integrity_expires_at: account.integrity_expires_at,
        priority_games: parse_priority_games(account.priority_games_json.as_deref()),
        version: account.version,
        created_at: account.created_at,
        updated_at: account.updated_at,
    }
}

fn map_account_write_error(err: DbError) -> ApiError {
    match err {
        DbError::NotFound => ApiError::NotFound("账号不存在".to_string()),
        DbError::VersionConflict => ApiError::Conflict("版本冲突，请刷新后重试".to_string()),
        DbError::Sqlx(ref message) if message.contains("UNIQUE") => {
            ApiError::Conflict("login 已存在".to_string())
        }
        other => ApiError::from(other),
    }
}

/// 列出全部账号（脱敏视图）。
pub async fn list_accounts(
    State(state): State<AppState>,
    _session: AdminSession,
) -> Result<Json<AccountsResponse>, ApiError> {
    let accounts = state.db.list_accounts().await?;
    let items = accounts
        .iter()
        .map(|account| build_account_view(&state, account))
        .collect();
    Ok(Json(AccountsResponse { accounts: items }))
}

/// 创建账号：代理地址校验后加密落库，响应仅返回脱敏字段。
pub async fn create_account(
    State(state): State<AppState>,
    session: AdminSession,
    Json(payload): Json<CreateAccountRequest>,
) -> Result<(StatusCode, Json<AccountView>), ApiError> {
    let login = validate_login(&payload.login)?;
    let proxy_url_enc = match payload.proxy_url.as_deref() {
        None => None,
        Some(raw) if raw.trim().is_empty() => None,
        Some(raw) => {
            let validated = validate_proxy_url(raw)?;
            Some(state.crypto.encrypt_str(&validated)?)
        }
    };
    let priority_games_json = match payload.priority_games {
        None => None,
        Some(games) => {
            let cleaned = validate_priority_games(&games)?;
            Some(serde_json::to_string(&cleaned).map_err(|_| ApiError::Internal)?)
        }
    };
    let now = auth::now_secs();
    let account = state
        .db
        .create_account_with_secrets(
            NewAccount {
                twitch_user_id: payload.twitch_user_id,
                login: login.clone(),
                display_name: payload.display_name,
                enabled: payload.enabled,
            },
            NewAccountSecrets {
                proxy_url_enc,
                priority_games_json,
            },
            now,
        )
        .await
        .map_err(map_account_write_error)?;
    state
        .db
        .insert_audit_log(
            NewAuditLog {
                session_id: Some(session.id.clone()),
                operator_label: Some(session.operator_label.clone()),
                action: "account.create".to_string(),
                target_id: Some(account.id.to_string()),
                detail: Some(format!("login={login}")),
            },
            now,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(build_account_view(&state, &account)),
    ))
}

/// 读取单个账号（脱敏视图）。
pub async fn get_account(
    State(state): State<AppState>,
    _session: AdminSession,
    Path(id): Path<i64>,
) -> Result<Json<AccountView>, ApiError> {
    let account = state
        .db
        .get_account(id)
        .await?
        .ok_or_else(|| ApiError::NotFound("账号不存在".to_string()))?;
    Ok(Json(build_account_view(&state, &account)))
}

/// 乐观锁更新账号：`proxy_url` 省略/null 保留原密文、空串清空、非空覆盖。
pub async fn update_account(
    State(state): State<AppState>,
    session: AdminSession,
    Path(id): Path<i64>,
    Json(payload): Json<UpdateAccountRequest>,
) -> Result<Json<AccountView>, ApiError> {
    let login = validate_login(&payload.login)?;
    let current = state
        .db
        .get_account(id)
        .await?
        .ok_or_else(|| ApiError::NotFound("账号不存在".to_string()))?;
    let proxy_url_enc = match payload.proxy_url.as_deref() {
        None => current.proxy_url_enc.clone(),
        Some(raw) if raw.trim().is_empty() => None,
        Some(raw) => {
            let validated = validate_proxy_url(raw)?;
            Some(state.crypto.encrypt_str(&validated)?)
        }
    };
    let priority_games_json = match payload.priority_games {
        None => current.priority_games_json.clone(),
        Some(games) => {
            let cleaned = validate_priority_games(&games)?;
            Some(serde_json::to_string(&cleaned).map_err(|_| ApiError::Internal)?)
        }
    };
    let now = auth::now_secs();
    let updated = state
        .db
        .update_account_full(
            id,
            AccountUpdateFull {
                expected_version: payload.version,
                twitch_user_id: payload.twitch_user_id,
                login: login.clone(),
                display_name: payload.display_name,
                enabled: payload.enabled,
                proxy_url_enc,
                priority_games_json,
            },
            now,
        )
        .await
        .map_err(map_account_write_error)?;
    state
        .db
        .insert_audit_log(
            NewAuditLog {
                session_id: Some(session.id.clone()),
                operator_label: Some(session.operator_label.clone()),
                action: "account.update".to_string(),
                target_id: Some(id.to_string()),
                detail: Some(format!("version={}", updated.version)),
            },
            now,
        )
        .await?;
    Ok(Json(build_account_view(&state, &updated)))
}

/// 乐观锁删除账号：必须通过 `?version=N` 提供期望版本号。
pub async fn delete_account(
    State(state): State<AppState>,
    session: AdminSession,
    Path(id): Path<i64>,
    Query(query): Query<VersionQuery>,
) -> Result<Json<OkResponse>, ApiError> {
    let version = query
        .version
        .ok_or_else(|| ApiError::BadRequest("缺少查询参数 version".to_string()))?;
    let now = auth::now_secs();
    state
        .db
        .delete_account_versioned(id, version)
        .await
        .map_err(map_account_write_error)?;
    state
        .db
        .insert_audit_log(
            NewAuditLog {
                session_id: Some(session.id.clone()),
                operator_label: Some(session.operator_label.clone()),
                action: "account.delete".to_string(),
                target_id: Some(id.to_string()),
                detail: Some(format!("version={version}")),
            },
            now,
        )
        .await?;
    Ok(Json(OkResponse { ok: true }))
}

/// 分页读取审计日志，`limit` 钳制到 `1..=200`，`offset` 下限为 0。
pub async fn list_audit_logs(
    State(state): State<AppState>,
    _session: AdminSession,
    Query(query): Query<AuditQuery>,
) -> Result<Json<AuditLogsResponse>, ApiError> {
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);
    let entries = state.db.list_audit_logs(limit, offset).await?;
    let total = state.db.count_audit_logs().await?;
    let items = entries
        .into_iter()
        .map(|entry| AuditLogView {
            id: entry.id,
            session_id: entry.session_id,
            operator_label: entry.operator_label,
            action: entry.action,
            target_id: entry.target_id,
            detail: entry.detail,
            created_at: entry.created_at,
        })
        .collect();
    Ok(Json(AuditLogsResponse {
        items,
        total,
        limit,
        offset,
    }))
}
