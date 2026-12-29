//! 管理员口令引导、多人并发会话、客户端 IP 解析与登录防爆破限流。

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use axum::http::{header, HeaderMap};
use dashmap::DashMap;
use secrecy::ExposeSecret;
use thiserror::Error;

use crate::config::Config;
use crate::crypto::{generate_random_token, hash_password, hash_token, verify_password};
use crate::db::{Database, DbError, NewAuditLog};

/// 会话 Cookie 名称。
pub const SESSION_COOKIE_NAME: &str = "twitchdrop_session";
/// 管理员会话有效期（秒）。
pub const SESSION_TTL_SECS: i64 = 12 * 60 * 60;
/// 登录失败滑动窗口（秒）。
pub const LOGIN_WINDOW_SECS: u64 = 15 * 60;
/// 滑动窗口内允许的最大连续失败次数。
pub const LOGIN_MAX_FAILURES: usize = 5;
/// 操作者标记最大字符数。
pub const OPERATOR_LABEL_MAX_CHARS: usize = 64;

/// 鉴权模块错误。
#[derive(Debug, Error)]
pub enum AuthError {
    #[error("缺少初始管理员口令：TWITCHDROP_ADMIN_PASSWORD")]
    MissingAdminPassword,
    #[error("管理员口令尚未初始化")]
    AdminNotInitialized,
    #[error("数据库操作失败：{0}")]
    Db(#[from] DbError),
    #[error("密码学操作失败：{0}")]
    Crypto(#[from] crate::crypto::CryptoError),
}

/// 管理员口令引导结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootstrapOutcome {
    Initialized,
    Reset,
    Unchanged,
}

/// 当前 Unix 秒级时间戳。
pub fn now_secs() -> i64 {
    jiff::Timestamp::now().as_second()
}

/// 解析客户端 IP：信任反代时按 `CF-Connecting-IP` → `X-Forwarded-For` 首段 → 对端地址。
pub fn resolve_client_ip(trust_proxy: bool, headers: &HeaderMap, peer: SocketAddr) -> IpAddr {
    if trust_proxy {
        let cf_ip = headers
            .get("cf-connecting-ip")
            .and_then(|value| value.to_str().ok())
            .and_then(|text| text.trim().parse::<IpAddr>().ok());
        if let Some(ip) = cf_ip {
            return ip;
        }
        let forwarded_ip = headers
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok())
            .and_then(|text| text.split(',').next())
            .map(str::trim)
            .and_then(|text| text.parse::<IpAddr>().ok());
        if let Some(ip) = forwarded_ip {
            return ip;
        }
    }
    peer.ip()
}

/// 信任反代时依据 `X-Forwarded-Proto` 判定请求是否来自 HTTPS。
pub fn is_https_request(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .map(|text| {
            text.split(',')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("https")
        })
        .unwrap_or(false)
}

/// 去除控制字符并截断到指定长度上限。
pub fn sanitize_label(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    cleaned
        .trim()
        .chars()
        .take(OPERATOR_LABEL_MAX_CHARS)
        .collect()
}

/// 解析操作者标记：优先 Cloudflare Access 头，其次请求体 `operator_label`，否则 `admin`。
pub fn resolve_operator_label(
    cf_access_header: Option<&str>,
    headers: &HeaderMap,
    body_label: Option<&str>,
) -> String {
    if let Some(header_name) = cf_access_header {
        if let Some(value) = headers.get(header_name).and_then(|v| v.to_str().ok()) {
            let label = sanitize_label(value);
            if !label.is_empty() {
                return label;
            }
        }
    }
    if let Some(raw) = body_label {
        let label = sanitize_label(raw);
        if !label.is_empty() {
            return label;
        }
    }
    "admin".to_string()
}

/// 解析请求头中的会话令牌。
pub fn parse_session_token(headers: &HeaderMap) -> Option<String> {
    let cookie_header = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in cookie_header.split(';') {
        if let Some((name, value)) = part.trim().split_once('=') {
            if name.trim() == SESSION_COOKIE_NAME {
                let token = value.trim();
                if !token.is_empty() {
                    return Some(token.to_string());
                }
            }
        }
    }
    None
}

/// 构造会话 Cookie 响应头：`HttpOnly` + `SameSite=Lax`，路径随 `base_path` 适配。
pub fn build_session_cookie(
    base_path: &str,
    token: &str,
    max_age_secs: i64,
    secure: bool,
) -> String {
    let path = if base_path.is_empty() { "/" } else { base_path };
    let mut cookie = format!(
        "{SESSION_COOKIE_NAME}={token}; Path={path}; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}"
    );
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

/// 构造清空会话 Cookie 的响应头。
pub fn build_clear_cookie(base_path: &str) -> String {
    let path = if base_path.is_empty() { "/" } else { base_path };
    format!("{SESSION_COOKIE_NAME}=; Path={path}; HttpOnly; SameSite=Lax; Max-Age=0")
}

/// 生成会话令牌、令牌哈希与会话 ID，返回 `(token, token_hash, session_id)`。
pub fn generate_session_credentials() -> Result<(String, String, String), AuthError> {
    let token = generate_random_token()?;
    let token_hash = hash_token(token.expose_secret());
    let id_token = generate_random_token()?;
    let session_id = id_token.expose_secret().to_string();
    Ok((token.expose_secret().to_string(), token_hash, session_id))
}

/// 校验管理员口令：未初始化时返回明确错误，否则返回是否匹配。
pub async fn verify_admin_password(db: &Database, candidate: &str) -> Result<bool, AuthError> {
    let config = db
        .get_admin_config()
        .await?
        .ok_or(AuthError::AdminNotInitialized)?;
    Ok(verify_password(candidate, &config.password_hash)?)
}

/// 首次启动写入管理员口令哈希；重置开关打开时重写哈希并撤销全部旧会话。
pub async fn bootstrap_admin_password(
    db: &Database,
    config: &Config,
) -> Result<BootstrapOutcome, AuthError> {
    let now = now_secs();
    let existing = db.get_admin_config().await?;

    if existing.is_none() {
        let password = config
            .admin_password
            .as_ref()
            .ok_or(AuthError::MissingAdminPassword)?;
        let password_hash = hash_password(password.expose_secret())?;
        db.upsert_admin_password_hash(&password_hash, now).await?;
        db.insert_audit_log(
            NewAuditLog {
                session_id: None,
                operator_label: Some("bootstrap".to_string()),
                action: "admin.bootstrap".to_string(),
                target_id: Some("admin_config".to_string()),
                detail: Some("initial admin password initialized".to_string()),
            },
            now,
        )
        .await?;
        return Ok(BootstrapOutcome::Initialized);
    }

    if config.reset_admin_password {
        let password = config
            .admin_password
            .as_ref()
            .ok_or(AuthError::MissingAdminPassword)?;
        let password_hash = hash_password(password.expose_secret())?;
        db.upsert_admin_password_hash(&password_hash, now).await?;
        let revoked = db.revoke_all_admin_sessions(now).await?;
        db.insert_audit_log(
            NewAuditLog {
                session_id: None,
                operator_label: Some("bootstrap".to_string()),
                action: "admin.reset_password".to_string(),
                target_id: Some("admin_config".to_string()),
                detail: Some(format!("revoked_sessions={revoked}")),
            },
            now,
        )
        .await?;
        return Ok(BootstrapOutcome::Reset);
    }

    Ok(BootstrapOutcome::Unchanged)
}

/// 基于内存 `DashMap` 的按客户端 IP 滑动窗口登录限流器。
pub struct LoginLimiter {
    window: Duration,
    max_failures: usize,
    failures: DashMap<IpAddr, VecDeque<Instant>>,
}

impl LoginLimiter {
    /// 以默认窗口与阈值构造限流器。
    pub fn new() -> Self {
        Self {
            window: Duration::from_secs(LOGIN_WINDOW_SECS),
            max_failures: LOGIN_MAX_FAILURES,
            failures: DashMap::new(),
        }
    }

    fn prune(queue: &mut VecDeque<Instant>, window: Duration, now: Instant) {
        while let Some(oldest) = queue.front() {
            if now.duration_since(*oldest) >= window {
                queue.pop_front();
            } else {
                break;
            }
        }
    }

    /// 检查该 IP 是否被限流：被限流时返回建议的 `Retry-After` 秒数。
    pub fn check(&self, ip: IpAddr) -> Result<(), u64> {
        let now = Instant::now();
        let mut entry = self.failures.entry(ip).or_default();
        Self::prune(&mut entry, self.window, now);
        if entry.len() < self.max_failures {
            return Ok(());
        }
        let oldest = entry.front().copied().unwrap_or(now);
        let elapsed = now.duration_since(oldest);
        let remaining = self.window.saturating_sub(elapsed);
        Err(remaining.as_secs().max(1))
    }

    /// 记录一次登录失败。
    pub fn record_failure(&self, ip: IpAddr) {
        let now = Instant::now();
        let mut entry = self.failures.entry(ip).or_default();
        Self::prune(&mut entry, self.window, now);
        entry.push_back(now);
    }

    /// 登录成功后清除该 IP 的失败计数。
    pub fn clear(&self, ip: IpAddr) {
        self.failures.remove(&ip);
    }
}

impl Default for LoginLimiter {
    fn default() -> Self {
        Self::new()
    }
}
