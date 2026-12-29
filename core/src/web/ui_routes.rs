//! 内嵌零构建 Web 管理后台：编译期内嵌 HTML/JS/CSS、静态资源白名单与单号路径隔离视图。

use axum::extract::{Path, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use super::{AdminSession, ApiError, AppState};

const INDEX_HTML: &str = include_str!("../../assets/index.html");
const APP_JS: &str = include_str!("../../assets/app.js");
const APP_CSS: &str = include_str!("../../assets/app.css");

const BASE_PATH_PLACEHOLDER: &str = "__TWITCHDROP_BASE_PATH__";
const ACCOUNT_ID_PLACEHOLDER: &str = "__TWITCHDROP_ACCOUNT_ID__";

fn html_response(body: String) -> Response {
    let mut response = (StatusCode::OK, body).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

fn text_asset(body: &'static str, content_type: &'static str) -> Response {
    let mut response = (StatusCode::OK, body).into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

fn render_index(state: &AppState, account_id: Option<i64>) -> String {
    let base_path = state.base_path.replace('"', "");
    let account_id_text = account_id
        .map(|id| id.to_string())
        .unwrap_or_default();
    INDEX_HTML
        .replace(BASE_PATH_PLACEHOLDER, &base_path)
        .replace(ACCOUNT_ID_PLACEHOLDER, &account_id_text)
}

/// `GET /admin`：返回内嵌单页管理后台壳，实际数据接口受管理员会话保护。
pub async fn admin_index(State(state): State<AppState>) -> Response {
    html_response(render_index(&state, None))
}

/// `GET /admin/assets/{file}`：仅白名单放行内嵌 JS/CSS，其余一律 404。
pub async fn admin_asset(Path(file): Path<String>) -> Response {
    match file.as_str() {
        "app.js" => text_asset(APP_JS, "application/javascript; charset=utf-8"),
        "app.css" => text_asset(APP_CSS, "text/css; charset=utf-8"),
        _ => (StatusCode::NOT_FOUND, "未找到静态资源").into_response(),
    }
}

/// `GET /accounts/{id}`：受管理员会话保护的单号路径隔离视图。
pub async fn account_view(
    State(state): State<AppState>,
    _session: AdminSession,
    Path(id): Path<i64>,
) -> Result<Response, ApiError> {
    let exists = state.db.get_account(id).await?.is_some();
    if !exists {
        return Err(ApiError::NotFound("账号不存在".to_string()));
    }
    Ok(html_response(render_index(&state, Some(id))))
}
