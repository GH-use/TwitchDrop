//! Axum 0.8 单端口路径路由：健康探针、管理员会话提取器与统一错误响应。

pub mod account_routes;
pub mod auth_routes;
pub mod browser_routes;
pub mod miner_routes;
pub mod ui_routes;

use std::sync::Arc;
use std::time::Duration;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post};
use axum::{Json, Router};
use dashmap::DashMap;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

use crate::auth;
use crate::browser_client::BrowserClient;
use crate::config::Config;
use crate::crypto::{constant_time_eq, hash_token, CryptoBox};
use crate::db::{Database, DbError};
use crate::miner::{MinerManager, MinerOptions};

/// 管理员会话活跃时间的写库节流间隔（秒）。
pub const ADMIN_SESSION_TOUCH_INTERVAL_SECS: i64 = 60;

/// 路由共享状态。
#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub crypto: Arc<CryptoBox>,
    pub limiter: Arc<auth::LoginLimiter>,
    pub base_path: String,
    pub trust_proxy_headers: bool,
    pub cf_access_header: Option<String>,
    pub session_ttl_secs: i64,
    pub browser_client: BrowserClient,
    pub browser_sessions: Arc<DashMap<String, i64>>,
    pub miner: MinerManager,
}

impl AppState {
    /// 由启动配置构造共享状态（使用默认调度参数）。
    pub fn from_config(db: Database, config: &Config) -> Self {
        Self::from_config_with_miner_options(db, config, MinerOptions::default())
    }

    /// 由启动配置与自定义调度参数构造共享状态（供测试缩短周期）。
    pub fn from_config_with_miner_options(
        db: Database,
        config: &Config,
        miner_options: MinerOptions,
    ) -> Self {
        let crypto = Arc::new(CryptoBox::from_zeroizing(config.master_key.clone()));
        let browser_client = BrowserClient::new(
            config.browser_worker_url.clone(),
            config.internal_secret.clone(),
        );
        let miner = MinerManager::new(
            db.clone(),
            crypto.clone(),
            browser_client.clone(),
            miner_options,
        );
        Self {
            db,
            crypto,
            limiter: Arc::new(auth::LoginLimiter::new()),
            base_path: config.base_path.clone(),
            trust_proxy_headers: config.trust_proxy_headers,
            cf_access_header: config.cf_access_header.clone(),
            session_ttl_secs: auth::SESSION_TTL_SECS,
            browser_client,
            browser_sessions: Arc::new(DashMap::new()),
            miner,
        }
    }
}

/// 统一 API 错误响应：始终输出 JSON，绝不泄露内部细节。
#[derive(Debug)]
pub enum ApiError {
    BadRequest(String),
    Unauthorized(String),
    NotFound(String),
    Conflict(String),
    TooManyRequests { retry_after_secs: u64 },
    BadGateway(String),
    Internal,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message, retry_after) = match self {
            ApiError::BadRequest(message) => (StatusCode::BAD_REQUEST, message, None),
            ApiError::Unauthorized(message) => (StatusCode::UNAUTHORIZED, message, None),
            ApiError::NotFound(message) => (StatusCode::NOT_FOUND, message, None),
            ApiError::Conflict(message) => (StatusCode::CONFLICT, message, None),
            ApiError::TooManyRequests { retry_after_secs } => (
                StatusCode::TOO_MANY_REQUESTS,
                "登录失败次数过多，请稍后再试".to_string(),
                Some(retry_after_secs),
            ),
            ApiError::BadGateway(message) => (StatusCode::BAD_GATEWAY, message, None),
            ApiError::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "内部服务错误".to_string(),
                None,
            ),
        };
        let mut response = (status, Json(serde_json::json!({ "error": message }))).into_response();
        if let Some(secs) = retry_after {
            if let Ok(value) = HeaderValue::from_str(&secs.to_string()) {
                response.headers_mut().insert(header::RETRY_AFTER, value);
            }
        }
        response
    }
}

impl From<DbError> for ApiError {
    fn from(err: DbError) -> Self {
        tracing::error!(error = %err, "数据库操作失败");
        ApiError::Internal
    }
}

impl From<crate::crypto::CryptoError> for ApiError {
    fn from(err: crate::crypto::CryptoError) -> Self {
        tracing::error!(error = %err, "密码学操作失败");
        ApiError::Internal
    }
}

impl From<crate::browser_client::BrowserClientError> for ApiError {
    fn from(err: crate::browser_client::BrowserClientError) -> Self {
        tracing::warn!(error = %err, "浏览器侧车请求失败");
        match err {
            crate::browser_client::BrowserClientError::NotFound => {
                ApiError::NotFound("浏览器会话不存在".to_string())
            }
            other => ApiError::BadGateway(format!("浏览器侧车请求失败：{other}")),
        }
    }
}

/// 已通过鉴权的管理员会话信息。
#[derive(Debug, Clone)]
pub struct AdminSession {
    pub id: String,
    pub operator_label: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub remote_ip: Option<String>,
}

impl FromRequestParts<AppState> for AdminSession {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = auth::parse_session_token(&parts.headers)
            .ok_or_else(|| ApiError::Unauthorized("未登录或会话已失效".to_string()))?;
        let expected_hash = hash_token(&token);
        let now = auth::now_secs();
        let record = state
            .db
            .get_active_admin_session_by_hash(&expected_hash, now)
            .await?
            .ok_or_else(|| ApiError::Unauthorized("未登录或会话已失效".to_string()))?;
        if !constant_time_eq(record.token_hash.as_bytes(), expected_hash.as_bytes()) {
            return Err(ApiError::Unauthorized("未登录或会话已失效".to_string()));
        }
        if now - record.last_seen_at >= ADMIN_SESSION_TOUCH_INTERVAL_SECS {
            state.db.touch_admin_session(&record.id, now).await?;
        }
        Ok(AdminSession {
            id: record.id,
            operator_label: record.operator_label.unwrap_or_else(|| "admin".to_string()),
            created_at: record.created_at,
            expires_at: record.expires_at,
            remote_ip: record.remote_ip,
        })
    }
}

async fn healthz() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "status": "ok" }))
}

/// 构建完整路由：单端口挂载健康探针、鉴权、会话、账号 CRUD 与审计日志。
pub fn build_router(state: AppState) -> Router {
    let api = Router::new()
        .route("/healthz", get(healthz))
        .route("/admin", get(ui_routes::admin_index))
        .route("/admin/assets/{file}", get(ui_routes::admin_asset))
        .route("/accounts/{id}", get(ui_routes::account_view))
        .route("/api/v1/auth/login", post(auth_routes::login))
        .route("/api/v1/auth/logout", post(auth_routes::logout))
        .route("/api/v1/auth/sessions", get(auth_routes::list_sessions))
        .route(
            "/api/v1/auth/sessions/{sid}",
            delete(auth_routes::revoke_session),
        )
        .route(
            "/api/v1/accounts",
            get(account_routes::list_accounts).post(account_routes::create_account),
        )
        .route(
            "/api/v1/accounts/{id}",
            get(account_routes::get_account)
                .put(account_routes::update_account)
                .delete(account_routes::delete_account),
        )
        .route(
            "/api/v1/accounts/{id}/login/browser",
            post(browser_routes::create_browser_session),
        )
        .route(
            "/api/v1/accounts/{id}/login/token",
            post(browser_routes::import_auth_token),
        )
        .route(
            "/api/v1/accounts/{id}/login/helper-token",
            post(browser_routes::issue_helper_token),
        )
        .route(
            "/api/v1/browser-sessions/{sid}",
            get(browser_routes::get_browser_session)
                .delete(browser_routes::delete_browser_session),
        )
        .route(
            "/admin/browser-sessions/{sid}/{*rest}",
            any(browser_routes::proxy_browser_session),
        )
        .route("/api/v1/helper/report", post(browser_routes::helper_report))
        .route("/api/v1/drops/claims", get(miner_routes::list_drop_claims))
        .route("/accounts/{id}/status", get(miner_routes::account_status))
        .route(
            "/accounts/{id}/actions/{action}",
            post(miner_routes::account_action),
        )
        .route("/accounts/{id}/events", get(miner_routes::account_events))
        .route("/api/v1/audit-logs", get(account_routes::list_audit_logs))
        .route("/api/v1/diagnostics", get(crate::diag::diagnostics));

    let base_path = state.base_path.clone();
    let app = if base_path.is_empty() {
        Router::new().merge(api)
    } else {
        Router::new().nest(base_path.as_str(), api)
    };
    app.layer(TraceLayer::new_for_http())
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .layer(RequestBodyLimitLayer::new(1024 * 1024))
        .with_state(state)
}
