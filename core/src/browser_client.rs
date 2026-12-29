//! 浏览器侧车内网客户端：统一超时、内部令牌鉴权与 noVNC 上游地址安全校验。

use std::str::FromStr;
use std::time::Duration;

use bytes::Bytes;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{
    HeaderName as WsHeaderName, HeaderValue as WsHeaderValue, Request as WsRequest,
};

/// 内网通信令牌请求头名称。
pub const INTERNAL_TOKEN_HEADER: &str = "X-TwitchDrop-Internal-Token";
/// 连接浏览器侧车的超时时间（秒）。
pub const CONNECT_TIMEOUT_SECS: u64 = 15;
/// 浏览器侧车普通 HTTP 请求总超时（秒）。
pub const REQUEST_TIMEOUT_SECS: u64 = 60;
/// noVNC 路径允许的会话 ID 最大长度。
const SESSION_ID_MAX_LEN: usize = 128;

/// 浏览器侧车客户端错误：错误信息不携带任何令牌或凭据明文。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BrowserClientError {
    #[error("浏览器侧车地址协议非法")]
    InvalidBaseUrl,
    #[error("缺少浏览器侧车内网密钥")]
    MissingInternalSecret,
    #[error("浏览器侧车内网密钥格式非法")]
    InvalidInternalSecret,
    #[error("浏览器侧车请求路径非法")]
    InvalidPath,
    #[error("浏览器侧车会话不存在")]
    NotFound,
    #[error("浏览器侧车请求失败")]
    RequestFailed,
    #[error("浏览器侧车返回异常状态码：{0}")]
    UnexpectedStatus(u16),
    #[error("浏览器侧车响应解析失败")]
    InvalidResponse,
}

/// 创建交互登录会话响应。
#[derive(Debug, Clone, Deserialize)]
pub struct InteractiveSessionCreated {
    pub session_id: String,
    pub novnc_ws_path: String,
    pub expires_at: i64,
}

/// 浏览器会话状态快照：凭据字段不实现 Debug，避免误写入日志。
#[derive(Clone, Deserialize)]
pub struct BrowserSessionStatus {
    pub status: String,
    pub auth_token: Option<String>,
    pub client_integrity: Option<String>,
    pub integrity_expires_at: Option<i64>,
    pub kp_uidz_ssn: Option<String>,
    pub cookies_json: Option<String>,
    pub twitch_user_id: Option<String>,
    pub login: Option<String>,
}

/// 静默 Integrity 续期结果：凭据字段不实现 Debug。
#[derive(Clone, Deserialize)]
pub struct IntegrityRefreshResult {
    pub client_integrity: Option<String>,
    pub integrity_expires_at: Option<i64>,
    pub kp_uidz_ssn: Option<String>,
    pub cookies_json: Option<String>,
}

/// noVNC HTTP 反代响应。
pub struct NovncHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
}

#[derive(Serialize)]
struct CreateInteractiveRequest<'a> {
    account_id: &'a str,
    proxy_url: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_secs: Option<u64>,
}

#[derive(Serialize)]
struct RefreshIntegrityRequest<'a> {
    proxy_url: &'a str,
    cookies_json: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_secs: Option<u64>,
}

/// 对接 `twitchdrop-browser` 的客户端。
#[derive(Clone)]
pub struct BrowserClient {
    base_url: String,
    internal_secret: Option<SecretString>,
    client: reqwest::Client,
}

impl BrowserClient {
    /// 构造客户端：连接超时 15 秒、请求总超时 60 秒，禁止自动跟随跨域重定向。
    pub fn new(base_url: impl Into<String>, internal_secret: Option<SecretString>) -> Self {
        let base_url = base_url.into().trim_end_matches('/').to_string();
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS))
            .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            base_url,
            internal_secret,
            client,
        }
    }

    fn authenticated(
        &self,
        builder: reqwest::RequestBuilder,
    ) -> Result<reqwest::RequestBuilder, BrowserClientError> {
        let secret = self
            .internal_secret
            .as_ref()
            .ok_or(BrowserClientError::MissingInternalSecret)?;
        let value = reqwest::header::HeaderValue::from_str(secret.expose_secret())
            .map_err(|_| BrowserClientError::InvalidInternalSecret)?;
        Ok(builder.header(INTERNAL_TOKEN_HEADER, value))
    }

    /// 健康检查：免内部令牌，返回侧车是否可达。
    pub async fn health(&self) -> Result<bool, BrowserClientError> {
        let url = format!("{}/internal/health", self.base_url);
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|_| BrowserClientError::RequestFailed)?;
        Ok(response.status().is_success())
    }

    /// 申请交互登录会话。
    pub async fn create_interactive_session(
        &self,
        account_id: &str,
        proxy_url: Option<&str>,
        timeout_secs: Option<u64>,
    ) -> Result<InteractiveSessionCreated, BrowserClientError> {
        let url = format!("{}/internal/sessions/interactive", self.base_url);
        let payload = CreateInteractiveRequest {
            account_id,
            proxy_url: proxy_url.unwrap_or(""),
            timeout_secs,
        };
        let builder = self.client.post(url).json(&payload);
        let response = self
            .authenticated(builder)?
            .send()
            .await
            .map_err(|_| BrowserClientError::RequestFailed)?;
        if !response.status().is_success() {
            return Err(BrowserClientError::UnexpectedStatus(
                response.status().as_u16(),
            ));
        }
        response
            .json::<InteractiveSessionCreated>()
            .await
            .map_err(|_| BrowserClientError::InvalidResponse)
    }

    /// 查询会话状态。
    pub async fn get_session_status(
        &self,
        session_id: &str,
    ) -> Result<BrowserSessionStatus, BrowserClientError> {
        validate_session_id(session_id)?;
        let url = format!(
            "{}/internal/sessions/{}/status",
            self.base_url, session_id
        );
        let response = self
            .authenticated(self.client.get(url))?
            .send()
            .await
            .map_err(|_| BrowserClientError::RequestFailed)?;
        if response.status().as_u16() == 404 {
            return Err(BrowserClientError::NotFound);
        }
        if !response.status().is_success() {
            return Err(BrowserClientError::UnexpectedStatus(
                response.status().as_u16(),
            ));
        }
        response
            .json::<BrowserSessionStatus>()
            .await
            .map_err(|_| BrowserClientError::InvalidResponse)
    }

    /// 销毁远端会话。
    pub async fn delete_session(&self, session_id: &str) -> Result<(), BrowserClientError> {
        validate_session_id(session_id)?;
        let url = format!("{}/internal/sessions/{}", self.base_url, session_id);
        let response = self
            .authenticated(self.client.delete(url))?
            .send()
            .await
            .map_err(|_| BrowserClientError::RequestFailed)?;
        if response.status().as_u16() == 404 {
            return Err(BrowserClientError::NotFound);
        }
        if !response.status().is_success() {
            return Err(BrowserClientError::UnexpectedStatus(
                response.status().as_u16(),
            ));
        }
        Ok(())
    }

    /// 静默刷新 `client_integrity` 与滑动续期 Cookie。
    pub async fn refresh_integrity(
        &self,
        proxy_url: &str,
        cookies_json: &str,
        timeout_secs: Option<u64>,
    ) -> Result<IntegrityRefreshResult, BrowserClientError> {
        let url = format!("{}/internal/integrity/refresh", self.base_url);
        let payload = RefreshIntegrityRequest {
            proxy_url,
            cookies_json,
            timeout_secs,
        };
        let builder = self.client.post(url).json(&payload);
        let response = self
            .authenticated(builder)?
            .send()
            .await
            .map_err(|_| BrowserClientError::RequestFailed)?;
        if !response.status().is_success() {
            return Err(BrowserClientError::UnexpectedStatus(
                response.status().as_u16(),
            ));
        }
        response
            .json::<IntegrityRefreshResult>()
            .await
            .map_err(|_| BrowserClientError::InvalidResponse)
    }

    /// 构造安全的 noVNC HTTP 上游地址；拦截路径穿越与非法会话 ID。
    pub fn build_novnc_http_url(
        &self,
        session_id: &str,
        rest: &str,
        query: Option<&str>,
    ) -> Result<String, BrowserClientError> {
        validate_session_id(session_id)?;
        let clean_rest = sanitize_novnc_rest(rest)?;
        let base = self.base_url.trim_end_matches('/');
        let mut url = if clean_rest.is_empty() {
            format!("{base}/novnc/{session_id}/")
        } else {
            format!("{base}/novnc/{session_id}/{clean_rest}")
        };
        if let Some(query) = query.filter(|value| !value.is_empty()) {
            if query.contains('\r') || query.contains('\n') {
                return Err(BrowserClientError::InvalidPath);
            }
            url.push('?');
            url.push_str(query);
        }
        Ok(url)
    }

    /// 构造附带内部令牌的 noVNC WebSocket 升级请求；拦截路径穿越。
    pub fn build_novnc_ws_request(
        &self,
        session_id: &str,
        rest: &str,
    ) -> Result<WsRequest<()>, BrowserClientError> {
        let http_url = self.build_novnc_http_url(session_id, rest, None)?;
        let ws_url = if let Some(tail) = http_url.strip_prefix("http://") {
            format!("ws://{tail}")
        } else if let Some(tail) = http_url.strip_prefix("https://") {
            format!("wss://{tail}")
        } else {
            return Err(BrowserClientError::InvalidBaseUrl);
        };
        let mut request = ws_url
            .as_str()
            .into_client_request()
            .map_err(|_| BrowserClientError::InvalidPath)?;
        let secret = self
            .internal_secret
            .as_ref()
            .ok_or(BrowserClientError::MissingInternalSecret)?;
        let value = WsHeaderValue::from_str(secret.expose_secret())
            .map_err(|_| BrowserClientError::InvalidInternalSecret)?;
        request
            .headers_mut()
            .insert(WsHeaderName::from_static("x-twitchdrop-internal-token"), value);
        Ok(request)
    }

    /// 透传 noVNC HTTP 请求：自动附带内部令牌，剔除敏感请求头与逐跳响应头。
    pub async fn proxy_novnc_http(
        &self,
        session_id: &str,
        rest: &str,
        query: Option<&str>,
        method: &str,
        headers: &[(String, String)],
        body: Bytes,
    ) -> Result<NovncHttpResponse, BrowserClientError> {
        let url = self.build_novnc_http_url(session_id, rest, query)?;
        let request_method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|_| BrowserClientError::InvalidPath)?;
        let mut builder = self.client.request(request_method, url).body(body);
        for (name, value) in headers {
            let lower = name.to_ascii_lowercase();
            if is_blocked_request_header(&lower) {
                continue;
            }
            if let (Ok(header_name), Ok(header_value)) = (
                reqwest::header::HeaderName::from_bytes(lower.as_bytes()),
                reqwest::header::HeaderValue::from_str(value),
            ) {
                builder = builder.header(header_name, header_value);
            }
        }
        let response = self
            .authenticated(builder)?
            .send()
            .await
            .map_err(|_| BrowserClientError::RequestFailed)?;
        if response.status().as_u16() == 404 {
            return Err(BrowserClientError::NotFound);
        }
        let status = response.status().as_u16();
        let mut out_headers = Vec::new();
        for (name, value) in response.headers() {
            let lower = name.as_str().to_ascii_lowercase();
            if is_blocked_response_header(&lower) {
                continue;
            }
            if let Ok(text) = value.to_str() {
                out_headers.push((lower, text.to_string()));
            }
        }
        let body = response
            .bytes()
            .await
            .map_err(|_| BrowserClientError::RequestFailed)?;
        Ok(NovncHttpResponse {
            status,
            headers: out_headers,
            body,
        })
    }
}

fn validate_session_id(session_id: &str) -> Result<(), BrowserClientError> {
    if session_id.is_empty() || session_id.len() > SESSION_ID_MAX_LEN {
        return Err(BrowserClientError::InvalidPath);
    }
    if !session_id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(BrowserClientError::InvalidPath);
    }
    Ok(())
}

fn sanitize_novnc_rest(rest: &str) -> Result<String, BrowserClientError> {
    let trimmed = rest.trim_start_matches('/');
    if trimmed.contains('\\') || trimmed.contains('\0') {
        return Err(BrowserClientError::InvalidPath);
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") {
        return Err(BrowserClientError::InvalidPath);
    }
    for segment in trimmed.split('/') {
        if segment == ".." || segment == "." {
            return Err(BrowserClientError::InvalidPath);
        }
        if segment.chars().any(|c| c.is_control()) {
            return Err(BrowserClientError::InvalidPath);
        }
    }
    Ok(trimmed.to_string())
}

fn is_blocked_request_header(name: &str) -> bool {
    matches!(
        name,
        "host"
            | "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            | "cookie"
            | "authorization"
            | "x-twitchdrop-internal-token"
    )
}

fn is_blocked_response_header(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            | "set-cookie"
    )
}
