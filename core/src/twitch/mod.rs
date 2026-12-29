//! Twitch GQL 掉宝发现、频道查询、Spade 无流心跳与自动领奖客户端。
//! 说明：所有凭据均经 `SecretString` 持有，错误与日志绝不输出明文令牌或代理密码。

use std::time::Duration;

use base64::Engine;
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use serde_json::{json, Value};
use thiserror::Error;
use url::Url;

/// 生产默认 GQL 地址。
pub const DEFAULT_GQL_URL: &str = "https://gql.twitch.tv/gql";
/// 生产默认 Web 基地址。
pub const DEFAULT_WEB_BASE_URL: &str = "https://www.twitch.tv";
/// Twitch Web 公共 Client-ID。
pub const TWITCH_CLIENT_ID: &str = "kimne78kx3ncx6brgo4mv6wki5h1ko";
/// GQL 请求连接超时（秒）。
pub const GQL_CONNECT_TIMEOUT_SECS: u64 = 15;
/// GQL 请求总超时（秒）。
pub const GQL_REQUEST_TIMEOUT_SECS: u64 = 30;

/// Twitch 客户端错误：绝不携带任何凭据明文。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TwitchError {
    #[error("Twitch 授权已失效")]
    Unauthorized,
    #[error("Twitch Integrity 已过期")]
    IntegrityExpired,
    #[error("Twitch 网络请求失败")]
    Network,
    #[error("Twitch 返回异常状态码：{0}")]
    UnexpectedStatus(u16),
    #[error("Twitch GQL 返回错误")]
    GraphQl,
    #[error("Twitch 响应解析失败")]
    Parse,
    #[error("代理地址非法")]
    InvalidProxy,
    #[error("未找到可用的 Spade 地址")]
    SpadeUrlNotFound,
    #[error("Spade 地址协议不安全")]
    UnsafeSpadeUrl,
}

impl TwitchError {
    /// 是否应触发一次 Integrity 静默续期后重试。
    pub fn needs_integrity_refresh(&self) -> bool {
        matches!(self, Self::Unauthorized | Self::IntegrityExpired)
    }
}

/// 掉宝条目与当前进度。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DropInfo {
    pub benefit_id: String,
    pub drop_instance_id: Option<String>,
    pub drop_name: String,
    pub required_minutes: i64,
    pub current_minutes: i64,
    pub is_claimed: bool,
}

/// 活跃掉宝活动。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CampaignInfo {
    pub campaign_id: String,
    pub name: String,
    pub game_name: String,
    pub ends_at: Option<i64>,
    pub allow_channels: Vec<String>,
    pub drops: Vec<DropInfo>,
}

/// 正在开播的掉宝频道候选。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TwitchChannel {
    pub channel_id: String,
    pub login: String,
    pub display_name: String,
    pub game_name: String,
    pub broadcast_id: Option<String>,
    pub viewer_count: i64,
    pub is_live: bool,
    pub drops_enabled: bool,
}

/// Spade 心跳输入参数。
#[derive(Debug, Clone)]
pub struct SpadeHeartbeatInput {
    pub channel_id: String,
    pub broadcast_id: String,
    pub user_id: String,
    pub game_name: String,
    pub channel_login: String,
}

/// Twitch GQL 与 Spade 客户端。
pub struct TwitchClient {
    http: reqwest::Client,
    gql_url: String,
    web_base_url: String,
    auth_token: SecretString,
    integrity: Option<SecretString>,
}

impl TwitchClient {
    /// 构造单账号客户端：可选代理、15 秒连接超时与 30 秒总超时。
    pub fn new(
        gql_url: Option<String>,
        web_base_url: Option<String>,
        auth_token: SecretString,
        integrity: Option<SecretString>,
        proxy_url: Option<&str>,
    ) -> Result<Self, TwitchError> {
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(GQL_CONNECT_TIMEOUT_SECS))
            .timeout(Duration::from_secs(GQL_REQUEST_TIMEOUT_SECS))
            .redirect(reqwest::redirect::Policy::none());
        if let Some(proxy) = proxy_url.map(str::trim).filter(|value| !value.is_empty()) {
            builder = builder.proxy(reqwest::Proxy::all(proxy).map_err(|_| TwitchError::InvalidProxy)?);
        }
        let http = builder.build().map_err(|_| TwitchError::Network)?;
        Ok(Self {
            http,
            gql_url: gql_url.unwrap_or_else(|| DEFAULT_GQL_URL.to_string()),
            web_base_url: web_base_url
                .unwrap_or_else(|| DEFAULT_WEB_BASE_URL.to_string())
                .trim_end_matches('/')
                .to_string(),
            auth_token,
            integrity,
        })
    }

    fn apply_headers(&self, builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let mut builder = builder.header("Client-ID", TWITCH_CLIENT_ID);
        builder = builder.header(
            "Authorization",
            format!("OAuth {}", self.auth_token.expose_secret()),
        );
        if let Some(integrity) = &self.integrity {
            builder = builder.header("Client-Integrity", integrity.expose_secret());
        }
        builder
    }

    async fn post_gql(&self, body: Value) -> Result<Value, TwitchError> {
        let request = self.apply_headers(self.http.post(&self.gql_url).json(&body));
        let response = request.send().await.map_err(|_| TwitchError::Network)?;
        let status = response.status();
        if status.as_u16() == 401 {
            return Err(TwitchError::Unauthorized);
        }
        if !status.is_success() {
            return Err(TwitchError::UnexpectedStatus(status.as_u16()));
        }
        let value: Value = response.json().await.map_err(|_| TwitchError::Parse)?;
        if let Some(errors) = value.get("errors").and_then(Value::as_array) {
            for error in errors {
                let message = error
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if message.to_ascii_lowercase().contains("integrity") {
                    return Err(TwitchError::IntegrityExpired);
                }
            }
            if !errors.is_empty() {
                return Err(TwitchError::GraphQl);
            }
        }
        Ok(value)
    }

    /// 拉取当前活跃掉宝活动与用户进度。
    pub async fn fetch_campaigns_and_inventory(&self) -> Result<Vec<CampaignInfo>, TwitchError> {
        let query = "query TwitchDrop_CampaignsAndInventory { currentUser { dropCampaigns { id name game { name } endsAt allow { channels { login } } timeBasedDrops { id name requiredMinutesWatched benefitEdges { benefit { id name } } self { currentMinutesWatched isClaimed dropInstanceID } } } } }";
        let body = json!({
            "operationName": "TwitchDrop_CampaignsAndInventory",
            "variables": {},
            "query": query,
        });
        let value = self.post_gql(body).await?;
        let campaigns_value = value
            .pointer("/data/currentUser/dropCampaigns")
            .and_then(Value::as_array)
            .ok_or(TwitchError::Parse)?;
        let mut campaigns = Vec::with_capacity(campaigns_value.len());
        for item in campaigns_value {
            let campaign_id = item
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if campaign_id.is_empty() {
                continue;
            }
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let game_name = item
                .pointer("/game/name")
                .and_then(Value::as_str)
                .or_else(|| item.get("game_name").and_then(Value::as_str))
                .unwrap_or_default()
                .to_string();
            let ends_at = item
                .get("endsAt")
                .and_then(parse_timestamp_value)
                .or_else(|| item.get("ends_at").and_then(parse_timestamp_value));
            let allow_channels = parse_allow_channels(item);

            let mut drops = Vec::new();
            let drop_values = item
                .get("timeBasedDrops")
                .or_else(|| item.get("drops"))
                .and_then(Value::as_array);
            if let Some(drop_values) = drop_values {
                for drop in drop_values {
                    let benefit_id = drop
                        .pointer("/benefitEdges/0/benefit/id")
                        .and_then(Value::as_str)
                        .or_else(|| drop.get("benefit_id").and_then(Value::as_str))
                        .unwrap_or_default()
                        .to_string();
                    let drop_instance_id = drop
                        .pointer("/self/dropInstanceID")
                        .and_then(Value::as_str)
                        .or_else(|| drop.get("drop_instance_id").and_then(Value::as_str))
                        .map(|text| text.to_string());
                    let drop_name = drop
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let required_minutes = drop
                        .get("requiredMinutesWatched")
                        .or_else(|| drop.get("required_minutes"))
                        .and_then(Value::as_i64)
                        .unwrap_or(0);
                    let current_minutes = drop
                        .pointer("/self/currentMinutesWatched")
                        .and_then(Value::as_i64)
                        .or_else(|| drop.get("current_minutes").and_then(Value::as_i64))
                        .unwrap_or(0);
                    let is_claimed = drop
                        .pointer("/self/isClaimed")
                        .and_then(Value::as_bool)
                        .or_else(|| drop.get("is_claimed").and_then(Value::as_bool))
                        .unwrap_or(false);
                    drops.push(DropInfo {
                        benefit_id,
                        drop_instance_id,
                        drop_name,
                        required_minutes,
                        current_minutes,
                        is_claimed,
                    });
                }
            }
            campaigns.push(CampaignInfo {
                campaign_id,
                name,
                game_name,
                ends_at,
                allow_channels,
                drops,
            });
        }
        Ok(campaigns)
    }

    /// 按游戏名拉取开播且开启掉宝的频道候选，按观众数降序返回。
    pub async fn fetch_live_drop_channels(
        &self,
        game_name: &str,
        allow_channels: &[String],
    ) -> Result<Vec<TwitchChannel>, TwitchError> {
        let query = "query TwitchDrop_LiveDropChannels($gameName: String!) { game(name: $gameName) { streams(first: 20) { edges { node { id broadcaster { id login displayName } viewersCount game { name } dropsEnabled } } } } }";
        let body = json!({
            "operationName": "TwitchDrop_LiveDropChannels",
            "variables": { "gameName": game_name },
            "query": query,
        });
        let value = self.post_gql(body).await?;
        let edges = value
            .pointer("/data/game/streams/edges")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let allow_lower: Vec<String> = allow_channels
            .iter()
            .map(|login| login.to_ascii_lowercase())
            .collect();
        let mut channels = Vec::new();
        for edge in edges {
            let Some(node) = edge.get("node") else {
                continue;
            };
            let login = node
                .pointer("/broadcaster/login")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if login.is_empty() {
                continue;
            }
            if !allow_lower.is_empty()
                && !allow_lower.contains(&login.to_ascii_lowercase())
            {
                continue;
            }
            let channel_id = node
                .pointer("/broadcaster/id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let display_name = node
                .pointer("/broadcaster/displayName")
                .and_then(Value::as_str)
                .unwrap_or(login.as_str())
                .to_string();
            let resolved_game = node
                .pointer("/game/name")
                .and_then(Value::as_str)
                .unwrap_or(game_name)
                .to_string();
            let broadcast_id = node
                .get("id")
                .and_then(Value::as_str)
                .map(|text| text.to_string());
            let viewer_count = node
                .get("viewersCount")
                .or_else(|| node.get("viewer_count"))
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let is_live = node
                .get("isLive")
                .or_else(|| node.get("is_live"))
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let drops_enabled = node
                .get("dropsEnabled")
                .or_else(|| node.get("drops_enabled"))
                .and_then(Value::as_bool)
                .unwrap_or(true);
            if !is_live || !drops_enabled {
                continue;
            }
            channels.push(TwitchChannel {
                channel_id,
                login,
                display_name,
                game_name: resolved_game,
                broadcast_id,
                viewer_count,
                is_live,
                drops_enabled,
            });
        }
        channels.sort_by(|left, right| right.viewer_count.cmp(&left.viewer_count));
        Ok(channels)
    }

    /// 从频道页提取并校验 Spade 上报地址（仅允许 http/https）。
    pub async fn resolve_spade_url(&self, channel_login: &str) -> Result<String, TwitchError> {
        let login = channel_login.trim();
        if login.is_empty()
            || login.contains('/')
            || login.contains('?')
            || login.contains('#')
            || login.contains("..")
        {
            return Err(TwitchError::Parse);
        }
        let url = format!("{}/{}", self.web_base_url.trim_end_matches('/'), login);
        let request = self.apply_headers(self.http.get(url));
        let response = request.send().await.map_err(|_| TwitchError::Network)?;
        let status = response.status();
        if status.as_u16() == 401 {
            return Err(TwitchError::Unauthorized);
        }
        if !status.is_success() {
            return Err(TwitchError::UnexpectedStatus(status.as_u16()));
        }
        let html = response.text().await.map_err(|_| TwitchError::Parse)?;
        let raw = extract_spade_url(&html).ok_or(TwitchError::SpadeUrlNotFound)?;
        validate_spade_url(&raw)
    }

    /// 发送 Base64 编码的无视频流 `minute-watched` Spade 心跳。
    pub async fn send_spade_heartbeat(
        &self,
        spade_url: &str,
        input: &SpadeHeartbeatInput,
    ) -> Result<(), TwitchError> {
        let url = validate_spade_url(spade_url)?;
        let payload = json!({
            "event": "minute-watched",
            "properties": {
                "channel_id": input.channel_id,
                "broadcast_id": input.broadcast_id,
                "user_id": input.user_id,
                "game": input.game_name,
                "channel": input.channel_login,
            }
        });
        let encoded = base64::engine::general_purpose::STANDARD
            .encode(payload.to_string().as_bytes());
        let request = self
            .http
            .post(&url)
            .form(&[("data", encoded)]);
        let response = self
            .apply_headers(request)
            .send()
            .await
            .map_err(|_| TwitchError::Network)?;
        let status = response.status();
        if status.as_u16() == 401 {
            return Err(TwitchError::Unauthorized);
        }
        if !status.is_success() {
            return Err(TwitchError::UnexpectedStatus(status.as_u16()));
        }
        Ok(())
    }

    /// 调用 `DropsPage_ClaimDropRewards` 领取指定掉宝实例。
    pub async fn claim_drop(&self, drop_instance_id: &str) -> Result<(), TwitchError> {
        let query = "mutation DropsPage_ClaimDropRewards($input: ClaimDropRewardsInput!) { claimDropRewards(input: $input) { status } }";
        let body = json!({
            "operationName": "DropsPage_ClaimDropRewards",
            "variables": { "input": { "dropInstanceID": drop_instance_id } },
            "query": query,
        });
        let _ = self.post_gql(body).await?;
        Ok(())
    }
}

fn parse_timestamp_value(value: &Value) -> Option<i64> {
    if let Some(number) = value.as_i64() {
        return Some(number);
    }
    value
        .as_str()
        .and_then(|text| text.parse::<jiff::Timestamp>().ok())
        .map(|timestamp| timestamp.as_second())
}

fn parse_allow_channels(item: &Value) -> Vec<String> {
    let mut channels = Vec::new();
    let values = item
        .pointer("/allow/channels")
        .and_then(Value::as_array)
        .or_else(|| item.get("allow_channels").and_then(Value::as_array));
    if let Some(values) = values {
        for channel in values {
            let login = channel
                .get("login")
                .and_then(Value::as_str)
                .or_else(|| channel.as_str());
            if let Some(login) = login.filter(|text| !text.is_empty()) {
                channels.push(login.to_string());
            }
        }
    }
    channels
}

fn extract_spade_url(html: &str) -> Option<String> {
    let mut remaining = html;
    while let Some(index) = remaining.find("spade_url") {
        let after_key = &remaining[index + "spade_url".len()..];
        let mut cursor = after_key.trim_start();
        if let Some(rest) = cursor
            .strip_prefix('"')
            .or_else(|| cursor.strip_prefix('\''))
        {
            cursor = rest.trim_start();
        }
        if let Some(rest) = cursor
            .strip_prefix(':')
            .or_else(|| cursor.strip_prefix('='))
        {
            let value_part = rest.trim_start();
            if let Some(quote) = value_part.chars().next() {
                if quote == '"' || quote == '\'' {
                    let rest_value = &value_part[quote.len_utf8()..];
                    if let Some(end) = rest_value.find(quote) {
                        let value = &rest_value[..end];
                        if value.starts_with("http://")
                            || value.starts_with("https://")
                            || value.starts_with("\\/")
                        {
                            return Some(value.to_string());
                        }
                    }
                }
            }
        }
        remaining = &remaining[index + "spade_url".len()..];
    }
    None
}

fn validate_spade_url(raw: &str) -> Result<String, TwitchError> {
    let cleaned = raw.replace("\\/", "/");
    let parsed = Url::parse(&cleaned).map_err(|_| TwitchError::UnsafeSpadeUrl)?;
    match parsed.scheme() {
        "http" | "https" => Ok(parsed.to_string()),
        _ => Err(TwitchError::UnsafeSpadeUrl),
    }
}
