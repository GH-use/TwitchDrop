//! 多账号异步掉宝调度引擎：内存热态、优先级队列、频道择优、无流心跳与自动领奖。
//! 说明：高频心跳与日志仅驻留 `DashMap` 与环形缓冲，仅领奖与审计写 SQLite。

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use secrecy::SecretString;
use serde::Serialize;
use thiserror::Error;
use tokio::sync::{broadcast, watch, Notify, Semaphore};
use tokio::task::JoinHandle;

use crate::auth;
use crate::browser_client::{BrowserClient, BrowserClientError};
use crate::crypto::{CryptoBox, CryptoError};
use crate::db::{Account, AccountCredentialsUpdate, Database, DbError, NewAuditLog};
use crate::twitch::{
    CampaignInfo, SpadeHeartbeatInput, TwitchClient, TwitchError,
};

/// 调度器配置项。
#[derive(Debug, Clone)]
pub struct MinerOptions {
    pub gql_url: Option<String>,
    pub web_base_url: Option<String>,
    pub heartbeat_interval: Duration,
    pub idle_retry_interval: Duration,
    pub integrity_refresh_ahead_secs: i64,
}

impl Default for MinerOptions {
    fn default() -> Self {
        Self {
            gql_url: None,
            web_base_url: None,
            heartbeat_interval: Duration::from_secs(60),
            idle_retry_interval: Duration::from_secs(60),
            integrity_refresh_ahead_secs: 300,
        }
    }
}

/// 调度器错误：不携带任何凭据明文。
#[derive(Debug, Error)]
pub enum MinerError {
    #[error("数据库错误：{0}")]
    Db(#[from] DbError),
    #[error("Twitch 请求失败：{0}")]
    Twitch(#[from] TwitchError),
    #[error("凭据加解密失败：{0}")]
    Crypto(#[from] CryptoError),
    #[error("浏览器侧车请求失败：{0}")]
    Browser(#[from] BrowserClientError),
    #[error("账号不存在")]
    AccountNotFound,
    #[error("账号尚未完成登录授权")]
    NeedsAuth,
}

/// 单账号实时热态。
#[derive(Debug, Clone, Serialize)]
pub struct AccountRuntimeState {
    pub account_id: i64,
    pub state: String,
    pub active_campaign: Option<String>,
    pub active_game: Option<String>,
    pub active_drop: Option<String>,
    pub current_minutes: i64,
    pub required_minutes: i64,
    pub active_channel: Option<String>,
    pub spade_url_cached: Option<String>,
    pub heartbeat_count: u64,
    pub last_heartbeat_at: Option<i64>,
    pub last_error: Option<String>,
    pub recent_logs: VecDeque<String>,
}

impl AccountRuntimeState {
    pub fn new(account_id: i64) -> Self {
        Self {
            account_id,
            state: "idle".to_string(),
            active_campaign: None,
            active_game: None,
            active_drop: None,
            current_minutes: 0,
            required_minutes: 0,
            active_channel: None,
            spade_url_cached: None,
            heartbeat_count: 0,
            last_heartbeat_at: None,
            last_error: None,
            recent_logs: VecDeque::new(),
        }
    }

    pub fn push_log(&mut self, message: impl Into<String>) {
        let timestamp = auth::now_secs();
        self.recent_logs.push_back(format!("[{timestamp}] {}", message.into()));
        while self.recent_logs.len() > 50 {
            self.recent_logs.pop_front();
        }
    }
}

/// SSE 增量事件。
#[derive(Debug, Clone, Serialize)]
pub struct MinerEvent {
    pub account_id: i64,
    pub event: String,
    pub state: AccountRuntimeState,
    pub timestamp: i64,
}

struct AccountTaskControl {
    stop_tx: watch::Sender<bool>,
    refresh: Arc<Notify>,
}

struct AccountTaskEntry {
    control: AccountTaskControl,
    handle: Mutex<Option<JoinHandle<()>>>,
}

/// 多账号掉宝调度管理器（可克隆，内部共享热态与任务表）。
#[derive(Clone)]
pub struct MinerManager {
    db: Database,
    crypto: Arc<CryptoBox>,
    browser_client: BrowserClient,
    options: MinerOptions,
    states: Arc<DashMap<i64, AccountRuntimeState>>,
    tasks: Arc<DashMap<i64, AccountTaskEntry>>,
    events: Arc<DashMap<i64, broadcast::Sender<MinerEvent>>>,
    refresh_gate: Arc<Semaphore>,
    shutdown_tx: Arc<watch::Sender<bool>>,
}

impl MinerManager {
    pub fn new(
        db: Database,
        crypto: Arc<CryptoBox>,
        browser_client: BrowserClient,
        options: MinerOptions,
    ) -> Self {
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            db,
            crypto,
            browser_client,
            options,
            states: Arc::new(DashMap::new()),
            tasks: Arc::new(DashMap::new()),
            events: Arc::new(DashMap::new()),
            refresh_gate: Arc::new(Semaphore::new(1)),
            shutdown_tx: Arc::new(shutdown_tx),
        }
    }

    fn ensure_event_channel(&self, account_id: i64) {
        self.events
            .entry(account_id)
            .or_insert_with(|| broadcast::channel(128).0);
    }

    /// 订阅指定账号的 SSE 增量事件。
    pub fn subscribe_events(&self, account_id: i64) -> broadcast::Receiver<MinerEvent> {
        let sender = self
            .events
            .entry(account_id)
            .or_insert_with(|| broadcast::channel(128).0);
        sender.subscribe()
    }

    /// 订阅全局停机信号。
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    /// 获取账号实时热态（不存在时初始化为 idle）。
    pub fn get_status(&self, account_id: i64) -> AccountRuntimeState {
        if let Some(state) = self.states.get(&account_id) {
            return state.clone();
        }
        let initial = AccountRuntimeState::new(account_id);
        self.states.insert(account_id, initial.clone());
        initial
    }

    fn set_state<F>(&self, account_id: i64, mutate: F)
    where
        F: FnOnce(&mut AccountRuntimeState),
    {
        let mut entry = self
            .states
            .entry(account_id)
            .or_insert_with(|| AccountRuntimeState::new(account_id));
        mutate(&mut entry);
    }

    fn publish(&self, account_id: i64, event: &str) {
        let state = self.get_status(account_id);
        if let Some(sender) = self.events.get(&account_id) {
            let payload = MinerEvent {
                account_id,
                event: event.to_string(),
                state,
                timestamp: auth::now_secs(),
            };
            let _ = sender.send(payload);
        }
    }

    /// 启动指定账号的调度协程（已在运行时幂等返回）。
    pub async fn start_account(&self, account_id: i64) -> Result<(), MinerError> {
        if self.tasks.contains_key(&account_id) {
            return Ok(());
        }
        if self.db.get_account(account_id).await?.is_none() {
            return Err(MinerError::AccountNotFound);
        }
        self.ensure_event_channel(account_id);
        self.set_state(account_id, |state| {
            state.state = "running".to_string();
            state.last_error = None;
            state.push_log("启动账号调度");
        });
        self.publish(account_id, "status");

        let (stop_tx, mut stop_rx) = watch::channel(false);
        let refresh = Arc::new(Notify::new());
        let manager = self.clone();
        let refresh_loop = refresh.clone();
        let handle = tokio::spawn(async move {
            manager
                .run_account_loop(account_id, &mut stop_rx, refresh_loop)
                .await;
        });
        let entry = AccountTaskEntry {
            control: AccountTaskControl { stop_tx, refresh },
            handle: Mutex::new(Some(handle)),
        };
        match self.tasks.entry(account_id) {
            Entry::Occupied(_) => {
                if let Some(handle) = entry.handle.lock().ok().and_then(|mut guard| guard.take()) {
                    handle.abort();
                }
            }
            Entry::Vacant(vacant) => {
                vacant.insert(entry);
            }
        }
        Ok(())
    }

    /// 停止指定账号调度协程。
    pub async fn stop_account(&self, account_id: i64) -> Result<(), MinerError> {
        if let Some((_, task)) = self.tasks.remove(&account_id) {
            let _ = task.control.stop_tx.send(true);
            let handle = task.handle.lock().ok().and_then(|mut guard| guard.take());
            if let Some(handle) = handle {
                let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
            }
        }
        self.set_state(account_id, |state| {
            state.state = "stopped".to_string();
            state.push_log("调度已停止");
        });
        self.publish(account_id, "status");
        Ok(())
    }

    /// 立即唤醒指定账号进入下一轮刷新。
    pub fn trigger_refresh(&self, account_id: i64) -> Result<(), MinerError> {
        if let Some(task) = self.tasks.get(&account_id) {
            task.control.refresh.notify_one();
        } else {
            self.set_state(account_id, |state| {
                state.push_log("收到刷新请求但当前未运行");
            });
            self.publish(account_id, "status");
        }
        Ok(())
    }

    /// 启动全部已启用账号。
    pub async fn start_enabled_accounts(&self) -> Result<(), MinerError> {
        let accounts = self.db.list_accounts().await?;
        for account in accounts {
            if account.enabled {
                if let Err(err) = self.start_account(account.id).await {
                    tracing::warn!(account_id = account.id, error = %err, "启动账号调度失败");
                }
            }
        }
        Ok(())
    }

    /// 发送全局停机信号并等待全部账号协程退出。
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send_replace(true);
        let ids: Vec<i64> = self.tasks.iter().map(|entry| *entry.key()).collect();
        for account_id in ids {
            if let Some((_, task)) = self.tasks.remove(&account_id) {
                let _ = task.control.stop_tx.send(true);
                let handle = task.handle.lock().ok().and_then(|mut guard| guard.take());
                if let Some(handle) = handle {
                    let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
                }
                self.set_state(account_id, |state| {
                    state.state = "stopped".to_string();
                    state.push_log("调度已停止");
                });
                self.publish(account_id, "status");
            }
        }
    }

    async fn run_account_loop(
        &self,
        account_id: i64,
        stop_rx: &mut watch::Receiver<bool>,
        refresh: Arc<Notify>,
    ) {
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        loop {
            if *shutdown_rx.borrow() || *stop_rx.borrow() {
                break;
            }
            let wait = match self.run_cycle(account_id).await {
                Ok(duration) => duration,
                Err(MinerError::NeedsAuth) => {
                    self.set_state(account_id, |state| {
                        state.state = "needs_auth".to_string();
                        state.last_error = Some("账号授权缺失或失效".to_string());
                        state.push_log("需要重新登录授权");
                    });
                    self.publish(account_id, "status");
                    self.options.idle_retry_interval
                }
                Err(err) => {
                    let message = format!("调度异常：{err}");
                    self.set_state(account_id, |state| {
                        state.state = "backoff".to_string();
                        state.last_error = Some(message.clone());
                        state.push_log(message);
                    });
                    self.publish(account_id, "status");
                    self.options.idle_retry_interval
                }
            };
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = refresh.notified() => {}
            }
        }
        self.set_state(account_id, |state| {
            state.state = "stopped".to_string();
            state.push_log("调度已停止");
        });
        self.publish(account_id, "status");
    }

    async fn run_cycle(&self, account_id: i64) -> Result<Duration, MinerError> {
        let account = self.reload_account(account_id).await?;
        if account.auth_token_enc.is_none() {
            return Err(MinerError::NeedsAuth);
        }
        let account = self.ensure_integrity_if_needed(account).await?;
        let mut client = self.build_client(&account)?;
        let mut campaigns = self
            .fetch_campaigns_with_retry(account_id, &account, &mut client)
            .await?;

        let mut claim_targets = Vec::new();
        for (campaign_index, campaign) in campaigns.iter().enumerate() {
            for (drop_index, drop) in campaign.drops.iter().enumerate() {
                if !drop.is_claimed
                    && drop.current_minutes >= drop.required_minutes
                    && drop.drop_instance_id.is_some()
                {
                    claim_targets.push((campaign_index, drop_index));
                }
            }
        }
        for (campaign_index, drop_index) in claim_targets {
            let campaign_id = campaigns[campaign_index].campaign_id.clone();
            let game_name = campaigns[campaign_index].game_name.clone();
            let benefit_id = campaigns[campaign_index].drops[drop_index].benefit_id.clone();
            let drop_name = campaigns[campaign_index].drops[drop_index].drop_name.clone();
            let instance_id = campaigns[campaign_index].drops[drop_index]
                .drop_instance_id
                .clone()
                .unwrap_or_default();
            let claim_result = client.claim_drop(&instance_id).await;
            let claim_ok = match claim_result {
                Ok(()) => true,
                Err(err) if err.needs_integrity_refresh() => {
                    if account.cookies_enc.is_none() {
                        return Err(MinerError::NeedsAuth);
                    }
                    self.refresh_integrity_for_account(account_id).await?;
                    let refreshed = self.reload_account(account_id).await?;
                    client = self.build_client(&refreshed)?;
                    client.claim_drop(&instance_id).await.is_ok()
                }
                Err(err) => {
                    tracing::warn!(error = %err, "领奖请求失败");
                    false
                }
            };
            if claim_ok {
                let first = self
                    .db
                    .record_drop_claim(
                        account_id,
                        &campaign_id,
                        &benefit_id,
                        Some(&game_name),
                        Some(&drop_name),
                        auth::now_secs(),
                    )
                    .await?;
                campaigns[campaign_index].drops[drop_index].is_claimed = true;
                if first {
                    let now_claim = auth::now_secs();
                    self.db
                        .insert_audit_log(
                            NewAuditLog {
                                session_id: None,
                                operator_label: Some("miner".to_string()),
                                action: "drop.claimed".to_string(),
                                target_id: Some(account_id.to_string()),
                                detail: Some(format!(
                                    "campaign={campaign_id} benefit={benefit_id} drop={drop_name}"
                                )),
                            },
                            now_claim,
                        )
                        .await?;
                    self.set_state(account_id, |state| {
                        state.push_log(format!("自动领奖：{drop_name}"));
                    });
                    self.publish(account_id, "drop.claimed");
                }
            }
        }

        let now = auth::now_secs();
        let priority = parse_priority_games(account.priority_games_json.as_deref());
        let Some(campaign) = pick_campaign(&campaigns, &priority, now) else {
            self.set_state(account_id, |state| {
                state.state = "idle".to_string();
                state.active_campaign = None;
                state.active_game = None;
                state.active_drop = None;
                state.active_channel = None;
                state.spade_url_cached = None;
                state.current_minutes = 0;
                state.required_minutes = 0;
                state.last_error = None;
                state.push_log("暂无可用掉宝活动");
            });
            self.publish(account_id, "status");
            return Ok(self.options.idle_retry_interval);
        };
        let Some(drop) = campaign.drops.iter().find(|drop| !drop.is_claimed) else {
            self.set_state(account_id, |state| {
                state.state = "idle".to_string();
                state.last_error = None;
                state.push_log("当前活动掉宝已全部完成");
            });
            self.publish(account_id, "status");
            return Ok(self.options.idle_retry_interval);
        };

        let channels = match client
            .fetch_live_drop_channels(&campaign.game_name, &campaign.allow_channels)
            .await
        {
            Ok(channels) => channels,
            Err(err) if err.needs_integrity_refresh() => {
                if account.cookies_enc.is_none() {
                    return Err(MinerError::NeedsAuth);
                }
                self.refresh_integrity_for_account(account_id).await?;
                let refreshed = self.reload_account(account_id).await?;
                client = self.build_client(&refreshed)?;
                client
                    .fetch_live_drop_channels(&campaign.game_name, &campaign.allow_channels)
                    .await?
            }
            Err(err) => return Err(MinerError::Twitch(err)),
        };
        let Some(channel) = channels
            .into_iter()
            .find(|channel| channel.is_live && channel.drops_enabled)
        else {
            self.set_state(account_id, |state| {
                state.state = "idle".to_string();
                state.active_channel = None;
                state.spade_url_cached = None;
                state.last_error = None;
                state.push_log("暂无可用的开播掉宝频道");
            });
            self.publish(account_id, "status");
            return Ok(self.options.idle_retry_interval);
        };

        let snapshot = self.get_status(account_id);
        let same_channel = snapshot.active_channel.as_deref() == Some(channel.login.as_str());
        let spade_url = match snapshot.spade_url_cached.clone().filter(|_| same_channel) {
            Some(cached) => cached,
            None => client.resolve_spade_url(&channel.login).await?,
        };

        self.set_state(account_id, |state| {
            state.state = "running".to_string();
            state.active_campaign = Some(campaign.campaign_id.clone());
            state.active_game = Some(campaign.game_name.clone());
            state.active_drop = Some(drop.drop_name.clone());
            state.current_minutes = drop.current_minutes;
            state.required_minutes = drop.required_minutes;
            state.active_channel = Some(channel.login.clone());
            state.spade_url_cached = Some(spade_url.clone());
            state.last_error = None;
            if !same_channel {
                state.push_log(format!("选择频道：{}", channel.login));
            }
        });
        self.publish(account_id, "status");

        let input = SpadeHeartbeatInput {
            channel_id: channel.channel_id.clone(),
            broadcast_id: channel.broadcast_id.clone().unwrap_or_default(),
            user_id: account.twitch_user_id.clone().unwrap_or_default(),
            game_name: campaign.game_name.clone(),
            channel_login: channel.login.clone(),
        };
        match client.send_spade_heartbeat(&spade_url, &input).await {
            Ok(()) => {
                self.record_heartbeat(account_id, &channel.login);
                Ok(self.options.heartbeat_interval)
            }
            Err(err) if err.needs_integrity_refresh() => {
                if account.cookies_enc.is_none() {
                    return Err(MinerError::NeedsAuth);
                }
                self.refresh_integrity_for_account(account_id).await?;
                let refreshed = self.reload_account(account_id).await?;
                client = self.build_client(&refreshed)?;
                client.send_spade_heartbeat(&spade_url, &input).await?;
                self.record_heartbeat(account_id, &channel.login);
                Ok(self.options.heartbeat_interval)
            }
            Err(err) => Err(MinerError::Twitch(err)),
        }
    }

    fn record_heartbeat(&self, account_id: i64, channel_login: &str) {
        let now = auth::now_secs();
        self.set_state(account_id, |state| {
            state.heartbeat_count += 1;
            state.last_heartbeat_at = Some(now);
            state.last_error = None;
            state.push_log(format!("心跳成功：{channel_login}"));
        });
        self.publish(account_id, "heartbeat");
    }

    async fn reload_account(&self, account_id: i64) -> Result<Account, MinerError> {
        self.db
            .get_account(account_id)
            .await?
            .ok_or(MinerError::AccountNotFound)
    }

    fn decrypt_optional(&self, encrypted: Option<&str>) -> Result<Option<String>, MinerError> {
        match encrypted {
            None => Ok(None),
            Some(value) => Ok(Some(self.crypto.decrypt_str(value)?.to_string())),
        }
    }

    fn build_client(&self, account: &Account) -> Result<TwitchClient, MinerError> {
        let Some(auth_enc) = account.auth_token_enc.as_deref() else {
            return Err(MinerError::NeedsAuth);
        };
        let auth_token = SecretString::from(self.crypto.decrypt_str(auth_enc)?.to_string());
        let integrity = match account.integrity_token_enc.as_deref() {
            Some(value) => Some(SecretString::from(
                self.crypto.decrypt_str(value)?.to_string(),
            )),
            None => None,
        };
        let proxy = self.decrypt_optional(account.proxy_url_enc.as_deref())?;
        TwitchClient::new(
            self.options.gql_url.clone(),
            self.options.web_base_url.clone(),
            auth_token,
            integrity,
            proxy.as_deref(),
        )
        .map_err(MinerError::from)
    }

    async fn ensure_integrity_if_needed(&self, account: Account) -> Result<Account, MinerError> {
        let now = auth::now_secs();
        let ahead = self.options.integrity_refresh_ahead_secs;
        let needs_refresh = account.integrity_token_enc.is_none()
            || account
                .integrity_expires_at
                .map(|expires| expires <= now + ahead)
                .unwrap_or(true);
        if needs_refresh && account.cookies_enc.is_some() {
            self.refresh_integrity_for_account(account.id).await?;
            return self.reload_account(account.id).await;
        }
        Ok(account)
    }

    async fn refresh_integrity_for_account(&self, account_id: i64) -> Result<(), MinerError> {
        let account = self.reload_account(account_id).await?;
        let cookies = self
            .decrypt_optional(account.cookies_enc.as_deref())?
            .ok_or(MinerError::NeedsAuth)?;
        let proxy = self.decrypt_optional(account.proxy_url_enc.as_deref())?;
        let _permit = self
            .refresh_gate
            .acquire()
            .await
            .map_err(|_| MinerError::NeedsAuth)?;
        let result = self
            .browser_client
            .refresh_integrity(proxy.as_deref().unwrap_or(""), &cookies, None)
            .await?;
        let integrity_enc = result
            .client_integrity
            .as_deref()
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(|text| self.crypto.encrypt_str(text))
            .transpose()?;
        let cookies_enc = result
            .cookies_json
            .as_deref()
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(|text| self.crypto.encrypt_str(text))
            .transpose()?;
        let now = auth::now_secs();
        self.db
            .update_account_credentials(
                account_id,
                AccountCredentialsUpdate {
                    integrity_token_enc: integrity_enc,
                    integrity_expires_at: result.integrity_expires_at,
                    cookies_enc,
                    ..Default::default()
                },
                now,
            )
            .await?;
        self.db
            .insert_audit_log(
                NewAuditLog {
                    session_id: None,
                    operator_label: Some("miner".to_string()),
                    action: "account.integrity.refreshed".to_string(),
                    target_id: Some(account_id.to_string()),
                    detail: Some("source=worker".to_string()),
                },
                now,
            )
            .await?;
        self.set_state(account_id, |state| {
            state.push_log("Integrity 静默续期成功");
        });
        Ok(())
    }

    async fn fetch_campaigns_with_retry(
        &self,
        account_id: i64,
        account: &Account,
        client: &mut TwitchClient,
    ) -> Result<Vec<CampaignInfo>, MinerError> {
        match client.fetch_campaigns_and_inventory().await {
            Ok(campaigns) => Ok(campaigns),
            Err(err) if err.needs_integrity_refresh() => {
                if account.cookies_enc.is_none() {
                    return Err(MinerError::NeedsAuth);
                }
                self.refresh_integrity_for_account(account_id).await?;
                let refreshed = self.reload_account(account_id).await?;
                *client = self.build_client(&refreshed)?;
                match client.fetch_campaigns_and_inventory().await {
                    Ok(campaigns) => Ok(campaigns),
                    Err(err) if err.needs_integrity_refresh() => Err(MinerError::NeedsAuth),
                    Err(err) => Err(MinerError::Twitch(err)),
                }
            }
            Err(err) => Err(MinerError::Twitch(err)),
        }
    }
}

fn parse_priority_games(raw: Option<&str>) -> Vec<String> {
    raw.and_then(|text| serde_json::from_str::<Vec<String>>(text).ok())
        .unwrap_or_default()
        .into_iter()
        .map(|game| game.trim().to_string())
        .filter(|game| !game.is_empty())
        .collect()
}

fn pick_campaign<'a>(
    campaigns: &'a [CampaignInfo],
    priority: &[String],
    now: i64,
) -> Option<&'a CampaignInfo> {
    let active = |campaign: &&CampaignInfo| {
        campaign.ends_at.map(|ends| ends > now).unwrap_or(true)
            && campaign.drops.iter().any(|drop| !drop.is_claimed)
    };
    for game in priority {
        if let Some(found) = campaigns
            .iter()
            .find(|campaign| active(campaign) && campaign.game_name.eq_ignore_ascii_case(game))
        {
            return Some(found);
        }
    }
    campaigns.iter().find(active)
}
