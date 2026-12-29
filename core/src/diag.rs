//! 一键无敏紧凑诊断：生成脱敏后的服务概览、账号热态、摘要与内存日志文本。
//! 安全铁律：本模块绝不输出任何令牌、Cookie、代理明文密码、主密钥或管理员口令。

use axum::extract::State;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::auth;
use crate::web::account_routes::mask_proxy_url;
use crate::web::{AdminSession, ApiError, AppState};

/// 领奖摘要最多输出条数。
const RECENT_CLAIMS_LIMIT: i64 = 10;
/// 审计摘要最多输出条数。
const RECENT_AUDIT_LIMIT: i64 = 10;
/// 单账号内存日志最多输出条数。
const RECENT_LOGS_PER_ACCOUNT: usize = 5;
/// 单个文本单元最大字符数。
const CELL_MAX_CHARS: usize = 96;

fn sanitize_cell(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|ch| {
            if ch.is_control() || ch == '|' {
                ' '
            } else {
                ch
            }
        })
        .take(CELL_MAX_CHARS)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "-".to_string()
    } else {
        trimmed.to_string()
    }
}

fn option_cell(value: Option<&str>) -> String {
    value.map(sanitize_cell).unwrap_or_else(|| "-".to_string())
}

/// 生成一键无敏紧凑诊断纯文本。
pub async fn build_sanitized_diagnostics(state: &AppState) -> Result<String, ApiError> {
    let now = auth::now_secs();
    let accounts = state.db.list_accounts().await?;
    let active_sessions = state.db.list_active_admin_sessions(now).await?;
    let claims = state
        .db
        .list_drop_claims(None, RECENT_CLAIMS_LIMIT, 0)
        .await?;
    let audits = state.db.list_audit_logs(RECENT_AUDIT_LIMIT, 0).await?;

    let mut runtimes = Vec::with_capacity(accounts.len());
    let mut running_accounts = 0usize;
    for account in &accounts {
        let runtime = state.miner.get_status(account.id);
        if runtime.state == "running" {
            running_accounts += 1;
        }
        runtimes.push(runtime);
    }

    let mut out = String::new();
    out.push_str(&format!(
        "TwitchDrop 无敏诊断 | 版本={}\n",
        env!("CARGO_PKG_VERSION")
    ));
    out.push_str("图例：auth=授权令牌 integrity=Integrity 状态 hb=心跳次数 err=最近错误；分栏符为 |\n");
    let base_path_display = if state.base_path.is_empty() {
        "(根路径)"
    } else {
        state.base_path.as_str()
    };
    out.push_str(&format!(
        "[服务概览] base_path={} | trust_proxy_headers={} | 活跃管理员会话={} | 调度运行中账号={}\n",
        sanitize_cell(base_path_display),
        state.trust_proxy_headers,
        active_sessions.len(),
        running_accounts
    ));

    out.push_str("[账号热态与凭据健康]\n");
    out.push_str("id|login|enabled|proxy_masked|auth|integrity|state|game|channel|hb|last_err\n");
    if accounts.is_empty() {
        out.push_str("(暂无账号)\n");
    } else {
        for (account, runtime) in accounts.iter().zip(runtimes.iter()) {
            let proxy_masked = account
                .proxy_url_enc
                .as_deref()
                .and_then(|encrypted| state.crypto.decrypt_str(encrypted).ok())
                .and_then(|plain| mask_proxy_url(plain.as_str()))
                .unwrap_or_else(|| "none".to_string());
            let auth_flag = if account.auth_token_enc.is_some() {
                "ok"
            } else {
                "missing"
            };
            let integrity_flag = match (account.integrity_token_enc.is_some(), account.integrity_expires_at) {
                (false, _) => "missing",
                (true, Some(expires_at)) if expires_at <= now => "expired",
                (true, _) => "ok",
            };
            out.push_str(&format!(
                "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                account.id,
                sanitize_cell(&account.login),
                account.enabled,
                sanitize_cell(&proxy_masked),
                auth_flag,
                integrity_flag,
                sanitize_cell(&runtime.state),
                option_cell(runtime.active_game.as_deref()),
                option_cell(runtime.active_channel.as_deref()),
                runtime.heartbeat_count,
                option_cell(runtime.last_error.as_deref())
            ));
        }
    }

    out.push_str("[最近 10 条领奖摘要]\n");
    out.push_str("id|account_id|campaign|benefit|game|drop|claimed_at\n");
    if claims.is_empty() {
        out.push_str("(暂无领奖记录)\n");
    } else {
        for claim in &claims {
            out.push_str(&format!(
                "{}|{}|{}|{}|{}|{}|{}\n",
                claim.id,
                claim.account_id,
                sanitize_cell(&claim.campaign_id),
                sanitize_cell(&claim.benefit_id),
                option_cell(claim.game_name.as_deref()),
                option_cell(claim.drop_name.as_deref()),
                claim.claimed_at
            ));
        }
    }

    out.push_str("[最近 10 条审计摘要]\n");
    out.push_str("id|operator|action|target|detail|created_at\n");
    if audits.is_empty() {
        out.push_str("(暂无审计日志)\n");
    } else {
        for entry in &audits {
            out.push_str(&format!(
                "{}|{}|{}|{}|{}|{}\n",
                entry.id,
                option_cell(entry.operator_label.as_deref()),
                sanitize_cell(&entry.action),
                option_cell(entry.target_id.as_deref()),
                option_cell(entry.detail.as_deref()),
                entry.created_at
            ));
        }
    }

    out.push_str("[各账号最近 5 条内存日志]\n");
    if accounts.is_empty() {
        out.push_str("(暂无账号日志)\n");
    } else {
        for (account, runtime) in accounts.iter().zip(runtimes.iter()) {
            out.push_str(&format!("# 账号 {} ({})\n", account.id, sanitize_cell(&account.login)));
            let skip = runtime
                .recent_logs
                .len()
                .saturating_sub(RECENT_LOGS_PER_ACCOUNT);
            let logs: Vec<String> = runtime
                .recent_logs
                .iter()
                .skip(skip)
                .map(|line| sanitize_cell(line))
                .collect();
            if logs.is_empty() {
                out.push_str("(暂无日志)\n");
            } else {
                for line in logs {
                    out.push_str(&format!("- {line}\n"));
                }
            }
        }
    }

    Ok(out)
}

/// `GET /api/v1/diagnostics`：返回纯文本无敏诊断，受管理员会话保护。
pub async fn diagnostics(
    State(state): State<AppState>,
    _session: AdminSession,
) -> Result<Response, ApiError> {
    let text = build_sanitized_diagnostics(&state).await?;
    let mut response = (StatusCode::OK, text).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    Ok(response)
}
