//! 单号状态、启停控制、SSE 实时事件流与领奖记录查询路由（全程脱敏）。

use std::convert::Infallible;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::stream;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use super::{AdminSession, ApiError, AppState};
use crate::auth;
use crate::db::{Account, DropClaimRecord, NewAuditLog};
use crate::miner::{AccountRuntimeState, MinerError, MinerEvent};

#[derive(Debug, Serialize)]
pub struct AccountSummary {
    id: i64,
    twitch_user_id: Option<String>,
    login: String,
    display_name: Option<String>,
    enabled: bool,
    has_proxy: bool,
    has_auth_token: bool,
    has_integrity_token: bool,
    integrity_expires_at: Option<i64>,
    priority_games: Vec<String>,
    version: i64,
    created_at: i64,
    updated_at: i64,
}

#[derive(Debug, Serialize)]
pub struct AccountStatusResponse {
    account: AccountSummary,
    runtime: AccountRuntimeState,
    recent_claims: Vec<DropClaimRecord>,
}

#[derive(Debug, Serialize)]
pub struct AccountActionResponse {
    ok: bool,
    account_id: i64,
    action: String,
    runtime: AccountRuntimeState,
}

#[derive(Debug, Deserialize)]
pub struct ClaimsQuery {
    pub account_id: Option<i64>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct ClaimsResponse {
    items: Vec<DropClaimRecord>,
    limit: i64,
    offset: i64,
}

fn parse_priority_games(raw: Option<&str>) -> Vec<String> {
    raw.and_then(|text| serde_json::from_str::<Vec<String>>(text).ok())
        .unwrap_or_default()
}

fn build_account_summary(account: &Account) -> AccountSummary {
    AccountSummary {
        id: account.id,
        twitch_user_id: account.twitch_user_id.clone(),
        login: account.login.clone(),
        display_name: account.display_name.clone(),
        enabled: account.enabled,
        has_proxy: account.proxy_url_enc.is_some(),
        has_auth_token: account.auth_token_enc.is_some(),
        has_integrity_token: account.integrity_token_enc.is_some(),
        integrity_expires_at: account.integrity_expires_at,
        priority_games: parse_priority_games(account.priority_games_json.as_deref()),
        version: account.version,
        created_at: account.created_at,
        updated_at: account.updated_at,
    }
}

fn map_miner_error(err: MinerError) -> ApiError {
    match err {
        MinerError::AccountNotFound => ApiError::NotFound("账号不存在".to_string()),
        other => {
            tracing::warn!(error = %other, "调度控制失败");
            ApiError::Internal
        }
    }
}

/// 获取脱敏账号概要、实时热态与最近领奖记录。
pub async fn account_status(
    State(state): State<AppState>,
    _session: AdminSession,
    Path(id): Path<i64>,
) -> Result<Json<AccountStatusResponse>, ApiError> {
    let account = state
        .db
        .get_account(id)
        .await?
        .ok_or_else(|| ApiError::NotFound("账号不存在".to_string()))?;
    let runtime = state.miner.get_status(id);
    let recent_claims = state.db.list_drop_claims(Some(id), 10, 0).await?;
    Ok(Json(AccountStatusResponse {
        account: build_account_summary(&account),
        runtime,
        recent_claims,
    }))
}

/// 执行启停或强制刷新操作并记录审计日志。
pub async fn account_action(
    State(state): State<AppState>,
    session: AdminSession,
    Path((id, action)): Path<(i64, String)>,
) -> Result<Json<AccountActionResponse>, ApiError> {
    if state.db.get_account(id).await?.is_none() {
        return Err(ApiError::NotFound("账号不存在".to_string()));
    }
    match action.as_str() {
        "start" => state.miner.start_account(id).await.map_err(map_miner_error)?,
        "stop" => state.miner.stop_account(id).await.map_err(map_miner_error)?,
        "refresh" => state.miner.trigger_refresh(id).map_err(map_miner_error)?,
        _ => {
            return Err(ApiError::BadRequest(
                "未知操作，仅支持 start/stop/refresh".to_string(),
            ));
        }
    }
    let now = auth::now_secs();
    state
        .db
        .insert_audit_log(
            NewAuditLog {
                session_id: Some(session.id.clone()),
                operator_label: Some(session.operator_label.clone()),
                action: format!("account.action.{action}"),
                target_id: Some(id.to_string()),
                detail: None,
            },
            now,
        )
        .await?;
    Ok(Json(AccountActionResponse {
        ok: true,
        account_id: id,
        action,
        runtime: state.miner.get_status(id),
    }))
}

/// SSE 实时流：首帧推送 `snapshot`，随后转发增量事件并在停机时断开。
pub async fn account_events(
    State(state): State<AppState>,
    _session: AdminSession,
    Path(id): Path<i64>,
) -> Result<Response, ApiError> {
    if state.db.get_account(id).await?.is_none() {
        return Err(ApiError::NotFound("账号不存在".to_string()));
    }
    let snapshot = state.miner.get_status(id);
    let receiver = state.miner.subscribe_events(id);
    let shutdown = state.miner.subscribe_shutdown();
    let first_event = MinerEvent {
        account_id: id,
        event: "snapshot".to_string(),
        state: snapshot,
        timestamp: auth::now_secs(),
    };
    let event_stream = stream::unfold(
        (receiver, Some(first_event), shutdown),
        |(mut receiver, mut first, mut shutdown)| async move {
            if let Some(event) = first.take() {
                let name = event.event.clone();
                let payload = serde_json::to_string(&event).unwrap_or_else(|_| "{}".to_string());
                let sse_event = Event::default().event(name).data(payload);
                return Some((
                    Ok::<Event, Infallible>(sse_event),
                    (receiver, first, shutdown),
                ));
            }
            loop {
                tokio::select! {
                    result = receiver.recv() => {
                        match result {
                            Ok(event) => {
                                let name = event.event.clone();
                                let payload = serde_json::to_string(&event)
                                    .unwrap_or_else(|_| "{}".to_string());
                                let sse_event = Event::default().event(name).data(payload);
                                return Some((
                                    Ok::<Event, Infallible>(sse_event),
                                    (receiver, None, shutdown),
                                ));
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => return None,
                        }
                    }
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            return None;
                        }
                    }
                }
            }
        },
    );
    let sse = Sse::new(event_stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    );
    Ok(sse.into_response())
}

/// 分页查询领奖历史，支持按账号过滤。
pub async fn list_drop_claims(
    State(state): State<AppState>,
    _session: AdminSession,
    Query(query): Query<ClaimsQuery>,
) -> Result<Json<ClaimsResponse>, ApiError> {
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);
    let items = state
        .db
        .list_drop_claims(query.account_id, limit, offset)
        .await?;
    Ok(Json(ClaimsResponse {
        items,
        limit,
        offset,
    }))
}
