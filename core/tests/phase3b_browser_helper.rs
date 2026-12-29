//! Phase 3B 行为级集成测试：浏览器交互登录反代、`auth-token` 导入与一次性 Helper 上报。
//! 说明：全部使用本地 127.0.0.1:0 Mock 侧车与真实监听，零公网依赖，测试结束优雅停机。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use axum::extract::ws::{Message as AxumWsMessage, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use dashmap::DashMap;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue as WsHeaderValue;
use tokio_tungstenite::tungstenite::Message as WsMessage;

use twitchdrop_core::auth::{bootstrap_admin_password, now_secs};
use twitchdrop_core::config::Config;
use twitchdrop_core::crypto::{hash_token, CryptoBox};
use twitchdrop_core::db::{AccountCredentialsUpdate, Database};
use twitchdrop_core::web::{build_router, AppState};

const ADMIN_PASSWORD: &str = "Pass-Admin-Phase3B";
const INTERNAL_SECRET: &str = "phase3b-internal-secret";

#[derive(Clone)]
struct MockSessionValue {
    status: String,
    auth_token: Option<String>,
    client_integrity: Option<String>,
    integrity_expires_at: Option<i64>,
    cookies_json: Option<String>,
    twitch_user_id: Option<String>,
    login: Option<String>,
}

struct MockWorkerState {
    internal_secret: String,
    sessions: DashMap<String, MockSessionValue>,
    created_counter: AtomicUsize,
    novnc_auth_ok: AtomicUsize,
    ws_auth_ok: AtomicUsize,
    refresh_calls: AtomicUsize,
    refresh_fail: AtomicBool,
}

impl MockWorkerState {
    fn new() -> Self {
        Self {
            internal_secret: INTERNAL_SECRET.to_string(),
            sessions: DashMap::new(),
            created_counter: AtomicUsize::new(0),
            novnc_auth_ok: AtomicUsize::new(0),
            ws_auth_ok: AtomicUsize::new(0),
            refresh_calls: AtomicUsize::new(0),
            refresh_fail: AtomicBool::new(false),
        }
    }

    fn token_ok(&self, headers: &HeaderMap) -> bool {
        headers
            .get("x-twitchdrop-internal-token")
            .and_then(|value| value.to_str().ok())
            .map(|value| value == self.internal_secret)
            .unwrap_or(false)
    }
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(key, _)| *key == lower)
            .map(|(_, value)| value.as_str())
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body).expect("响应体应为合法 JSON")
    }
}

struct TestServer {
    addr: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
    handle: Option<JoinHandle<()>>,
}

impl TestServer {
    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.await;
        }
    }
}

async fn spawn_router(router: Router) -> TestServer {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("绑定随机端口失败");
    let addr = listener.local_addr().expect("读取监听地址失败");
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = rx.await;
        })
        .await;
    });
    TestServer {
        addr,
        shutdown: Some(tx),
        handle: Some(handle),
    }
}

async fn spawn_mock_worker(state: Arc<MockWorkerState>) -> TestServer {
    let router = Router::new()
        .route("/internal/health", get(mock_health))
        .route("/internal/sessions/interactive", post(mock_create_interactive))
        .route("/internal/sessions/{sid}/status", get(mock_session_status))
        .route("/internal/sessions/{sid}", delete(mock_delete_session))
        .route("/internal/integrity/refresh", post(mock_refresh_integrity))
        .route("/novnc/{sid}/vnc.html", get(mock_novnc_http))
        .route("/novnc/{sid}/websockify", get(mock_novnc_ws))
        .with_state(state);
    spawn_router(router).await
}

async fn mock_health() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

async fn mock_create_interactive(
    State(state): State<Arc<MockWorkerState>>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    if !state.token_ok(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let account_id = payload["account_id"].as_str().unwrap_or("").to_string();
    let index = state.created_counter.fetch_add(1, Ordering::SeqCst) + 1;
    let session_id = format!("mock-session-{index}");
    state.sessions.insert(
        session_id.clone(),
        MockSessionValue {
            status: "pending".to_string(),
            auth_token: None,
            client_integrity: None,
            integrity_expires_at: None,
            cookies_json: None,
            twitch_user_id: None,
            login: None,
        },
    );
    let body = json!({
        "session_id": session_id,
        "novnc_ws_path": format!("/novnc/{session_id}/websockify"),
        "expires_at": now_secs() + 300,
        "account_id": account_id,
    });
    (StatusCode::CREATED, Json(body)).into_response()
}

async fn mock_session_status(
    State(state): State<Arc<MockWorkerState>>,
    headers: HeaderMap,
    Path(sid): Path<String>,
) -> Response {
    if !state.token_ok(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(session) = state.sessions.get(&sid) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let body = json!({
        "status": session.status.clone(),
        "auth_token": session.auth_token.clone(),
        "client_integrity": session.client_integrity.clone(),
        "integrity_expires_at": session.integrity_expires_at,
        "kp_uidz_ssn": Value::Null,
        "cookies_json": session.cookies_json.clone(),
        "twitch_user_id": session.twitch_user_id.clone(),
        "login": session.login.clone(),
    });
    Json(body).into_response()
}

async fn mock_delete_session(
    State(state): State<Arc<MockWorkerState>>,
    headers: HeaderMap,
    Path(sid): Path<String>,
) -> Response {
    if !state.token_ok(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if state.sessions.remove(&sid).is_some() {
        Json(json!({ "ok": true })).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn mock_refresh_integrity(
    State(state): State<Arc<MockWorkerState>>,
    headers: HeaderMap,
) -> Response {
    if !state.token_ok(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    state.refresh_calls.fetch_add(1, Ordering::SeqCst);
    if state.refresh_fail.load(Ordering::SeqCst) {
        return (StatusCode::BAD_GATEWAY, Json(json!({ "error": "refresh_failed" }))).into_response();
    }
    Json(json!({
        "client_integrity": "refreshed-integrity",
        "integrity_expires_at": 1900000001_i64,
        "kp_uidz_ssn": "refreshed-ssn",
        "cookies_json": "[{\"name\":\"auth-token\",\"value\":\"refreshed-cookie\"}]",
    }))
    .into_response()
}

async fn mock_novnc_http(
    State(state): State<Arc<MockWorkerState>>,
    headers: HeaderMap,
    Path(sid): Path<String>,
) -> Response {
    if !state.token_ok(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if !state.sessions.contains_key(&sid) {
        return StatusCode::NOT_FOUND.into_response();
    }
    state.novnc_auth_ok.fetch_add(1, Ordering::SeqCst);
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
        "novnc-http-ok",
    )
        .into_response()
}

async fn mock_novnc_ws(
    State(state): State<Arc<MockWorkerState>>,
    headers: HeaderMap,
    Path(sid): Path<String>,
    ws: WebSocketUpgrade,
) -> Response {
    if !state.token_ok(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if !state.sessions.contains_key(&sid) {
        return StatusCode::NOT_FOUND.into_response();
    }
    state.ws_auth_ok.fetch_add(1, Ordering::SeqCst);
    ws.on_upgrade(move |socket| async move {
        let (mut sender, mut receiver) = socket.split();
        while let Some(item) = receiver.next().await {
            match item {
                Ok(AxumWsMessage::Text(text)) => {
                    let reply = format!("echo:{text}");
                    if sender.send(AxumWsMessage::Text(reply.into())).await.is_err() {
                        break;
                    }
                }
                Ok(AxumWsMessage::Close(_)) | Err(_) => break,
                _ => {}
            }
        }
    })
}

struct CoreHarness {
    _dir: TempDir,
    db: Database,
    config: Config,
    server: TestServer,
    addr: SocketAddr,
}

impl CoreHarness {
    async fn shutdown(self) {
        self.server.shutdown().await;
    }
}

fn build_config(env: &[(&str, &str)]) -> Config {
    let mut map: HashMap<String, String> = HashMap::new();
    map.insert("TWITCHDROP_MASTER_KEY".to_string(), "7c".repeat(32));
    map.insert(
        "TWITCHDROP_ADMIN_PASSWORD".to_string(),
        ADMIN_PASSWORD.to_string(),
    );
    for (key, value) in env {
        map.insert((*key).to_string(), (*value).to_string());
    }
    Config::from_source(|key| map.get(key).cloned()).expect("测试配置必须合法")
}

async fn start_core(worker_url: &str) -> CoreHarness {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let db = Database::open(dir.path().join("twitchdrop-phase3b.db"))
        .await
        .expect("测试数据库应可初始化");
    let config = build_config(&[
        ("TWITCHDROP_BROWSER_WORKER_URL", worker_url),
        ("TWITCHDROP_INTERNAL_SECRET", INTERNAL_SECRET),
    ]);
    bootstrap_admin_password(&db, &config)
        .await
        .expect("管理员口令引导应成功");
    let state = AppState::from_config(db.clone(), &config);
    let app = build_router(state);
    let server = spawn_router(app).await;
    let addr = server.addr;
    CoreHarness {
        _dir: dir,
        db,
        config,
        server,
        addr,
    }
}

async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> HttpResponse {
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("连接测试服务失败");
    let mut raw = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (name, value) in headers {
        raw.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(body) = body {
        raw.push_str("Content-Type: application/json\r\n");
        raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    raw.push_str("\r\n");
    if let Some(body) = body {
        raw.push_str(body);
    }
    stream
        .write_all(raw.as_bytes())
        .await
        .expect("写入请求失败");
    let mut buffer = Vec::new();
    stream.read_to_end(&mut buffer).await.expect("读取响应失败");
    let text = String::from_utf8_lossy(&buffer).into_owned();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    let mut response_headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            response_headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    HttpResponse {
        status,
        headers: response_headers,
        body: body_part.to_string(),
    }
}

fn session_cookie(response: &HttpResponse) -> String {
    let raw = response
        .header("set-cookie")
        .expect("响应必须携带 Set-Cookie");
    raw.split(';').next().unwrap_or(raw).trim().to_string()
}

async fn login_cookie(addr: SocketAddr) -> String {
    let body = json!({ "password": ADMIN_PASSWORD }).to_string();
    let response = http_request(addr, "POST", "/api/v1/auth/login", &[], Some(&body)).await;
    assert_eq!(
        response.status, 200,
        "登录应成功，响应体：{}",
        response.body
    );
    session_cookie(&response)
}

async fn create_account(addr: SocketAddr, cookie: &str, login: &str) -> i64 {
    let body = json!({
        "login": login,
        "display_name": "Phase3B",
        "enabled": true,
        "proxy_url": "socks5://user:pass@proxy.example.test:1080",
    })
    .to_string();
    let response = http_request(
        addr,
        "POST",
        "/api/v1/accounts",
        &[("Cookie", cookie)],
        Some(&body),
    )
    .await;
    assert_eq!(
        response.status, 201,
        "创建账号应成功，响应体：{}",
        response.body
    );
    response.json()["id"].as_i64().expect("响应必须包含账号 ID")
}

fn crypto_from_config(config: &Config) -> CryptoBox {
    CryptoBox::from_zeroizing(config.master_key.clone())
}

async fn unused_local_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("绑定临时端口失败");
    listener.local_addr().expect("读取临时端口失败").port()
}

#[tokio::test]
async fn browser_login_proxy_and_completion() {
    let worker_state = Arc::new(MockWorkerState::new());
    let worker = spawn_mock_worker(worker_state.clone()).await;
    let worker_url = format!("http://{}", worker.addr);
    let core = start_core(&worker_url).await;
    let cookie = login_cookie(core.addr).await;
    let account_id = create_account(core.addr, &cookie, "phase3b_browser").await;

    let start = http_request(
        core.addr,
        "POST",
        &format!("/api/v1/accounts/{account_id}/login/browser"),
        &[("Cookie", cookie.as_str())],
        None,
    )
    .await;
    assert_eq!(start.status, 200, "启动交互登录应成功：{}", start.body);
    let start_json = start.json();
    let session_id = start_json["session_id"]
        .as_str()
        .expect("必须返回 session_id")
        .to_string();
    assert_eq!(
        start_json["entry_path"].as_str(),
        Some(format!("/admin/browser-sessions/{session_id}/vnc.html").as_str())
    );
    assert!(start_json["expires_at"].as_i64().unwrap_or(0) > now_secs());

    let entry_path = format!("/admin/browser-sessions/{session_id}/vnc.html");
    let denied = http_request(core.addr, "GET", &entry_path, &[], None).await;
    assert_eq!(denied.status, 401, "无管理员 Cookie 必须被拒绝");
    let proxied = http_request(
        core.addr,
        "GET",
        &entry_path,
        &[("Cookie", cookie.as_str())],
        None,
    )
    .await;
    assert_eq!(proxied.status, 200, "HTTP 反代应成功：{}", proxied.body);
    assert_eq!(proxied.body, "novnc-http-ok");
    assert_eq!(worker_state.novnc_auth_ok.load(Ordering::SeqCst), 1);

    let ws_path = format!("/admin/browser-sessions/{session_id}/websockify");
    let ws_url = format!("ws://{}{ws_path}", core.addr);
    let unauth_ws = connect_async(ws_url.as_str()).await;
    assert!(unauth_ws.is_err(), "无管理员 Cookie 的 WebSocket 必须被拒绝");

    let mut request = ws_url
        .as_str()
        .into_client_request()
        .expect("构造 WebSocket 请求失败");
    request.headers_mut().insert(
        "cookie",
        WsHeaderValue::from_str(&cookie).expect("Cookie 头格式非法"),
    );
    let (mut socket, _) = connect_async(request).await.expect("WebSocket 连接应成功");
    socket
        .send(WsMessage::Text("hello-ws".into()))
        .await
        .expect("发送 WebSocket 消息失败");
    let reply = socket
        .next()
        .await
        .expect("应收到 WebSocket 响应")
        .expect("WebSocket 响应应合法");
    assert_eq!(reply.to_text().expect("响应应为文本"), "echo:hello-ws");
    let _ = socket.close(None).await;
    assert_eq!(worker_state.ws_auth_ok.load(Ordering::SeqCst), 1);

    {
        let mut session = worker_state
            .sessions
            .get_mut(&session_id)
            .expect("Mock 会话应存在");
        session.status = "completed".to_string();
        session.auth_token = Some("auth-secret-123".to_string());
        session.client_integrity = Some("integrity-secret-456".to_string());
        session.integrity_expires_at = Some(1_900_000_000);
        session.cookies_json = Some("[{\"name\":\"auth-token\",\"value\":\"secret-cookie\"}]".to_string());
        session.twitch_user_id = Some("987654321".to_string());
        session.login = Some("phase3b_twitch".to_string());
    }

    let status = http_request(
        core.addr,
        "GET",
        &format!("/api/v1/browser-sessions/{session_id}"),
        &[("Cookie", cookie.as_str())],
        None,
    )
    .await;
    assert_eq!(status.status, 200, "查询会话状态应成功：{}", status.body);
    let status_json = status.json();
    assert_eq!(status_json["status"], "completed");
    assert_eq!(status_json["synced"], true);
    assert_eq!(status_json["has_auth_token"], true);
    assert_eq!(status_json["has_integrity_token"], true);
    assert!(!status.body.contains("auth-secret-123"));
    assert!(!status.body.contains("integrity-secret-456"));
    assert!(!status.body.contains("secret-cookie"));
    assert!(!worker_state.sessions.contains_key(&session_id));

    let account = core
        .db
        .get_account(account_id)
        .await
        .expect("查询账号失败")
        .expect("账号应存在");
    let crypto = crypto_from_config(&core.config);
    let auth_enc = account.auth_token_enc.as_deref().expect("应保存 auth_token 密文");
    assert!(auth_enc.starts_with("v1:"));
    assert_eq!(
        crypto.decrypt_str(auth_enc).unwrap().as_str(),
        "auth-secret-123"
    );
    let integrity_enc = account
        .integrity_token_enc
        .as_deref()
        .expect("应保存 integrity 密文");
    assert!(integrity_enc.starts_with("v1:"));
    assert_eq!(
        crypto.decrypt_str(integrity_enc).unwrap().as_str(),
        "integrity-secret-456"
    );
    assert_eq!(account.integrity_expires_at, Some(1_900_000_000));
    assert_eq!(account.login, "phase3b_twitch");
    assert_eq!(account.twitch_user_id.as_deref(), Some("987654321"));

    let audits = core.db.list_audit_logs(200, 0).await.unwrap();
    assert!(audits
        .iter()
        .any(|entry| entry.action == "account.login.browser.completed"));
    for entry in audits {
        if let Some(detail) = entry.detail {
            assert!(!detail.contains("auth-secret-123"));
            assert!(!detail.contains("integrity-secret-456"));
            assert!(!detail.contains("secret-cookie"));
        }
    }

    core.shutdown().await;
    worker.shutdown().await;
}

#[tokio::test]
async fn auth_token_import_refreshes_and_degrades_when_worker_offline() {
    let worker_state = Arc::new(MockWorkerState::new());
    let worker = spawn_mock_worker(worker_state.clone()).await;
    let worker_url = format!("http://{}", worker.addr);
    let core = start_core(&worker_url).await;
    let cookie = login_cookie(core.addr).await;
    let account_id = create_account(core.addr, &cookie, "phase3b_token").await;

    let crypto = crypto_from_config(&core.config);
    let cookies_enc = crypto
        .encrypt_str("[{\"name\":\"auth-token\",\"value\":\"seed-cookie\"}]")
        .unwrap();
    core.db
        .update_account_credentials(
            account_id,
            AccountCredentialsUpdate {
                cookies_enc: Some(cookies_enc),
                ..Default::default()
            },
            now_secs(),
        )
        .await
        .unwrap();

    let import_body = json!({ "auth_token": "token-import-secret" }).to_string();
    let imported = http_request(
        core.addr,
        "POST",
        &format!("/api/v1/accounts/{account_id}/login/token"),
        &[("Cookie", cookie.as_str())],
        Some(&import_body),
    )
    .await;
    assert_eq!(imported.status, 200, "导入 token 应成功：{}", imported.body);
    let imported_json = imported.json();
    assert_eq!(imported_json["has_auth_token"], true);
    assert_eq!(imported_json["integrity_status"], "refreshed");
    assert!(!imported.body.contains("token-import-secret"));
    assert!(!imported.body.contains("refreshed-integrity"));
    assert_eq!(worker_state.refresh_calls.load(Ordering::SeqCst), 1);

    let account = core.db.get_account(account_id).await.unwrap().unwrap();
    let auth_enc = account.auth_token_enc.as_deref().unwrap();
    assert!(auth_enc.starts_with("v1:"));
    assert_eq!(
        crypto.decrypt_str(auth_enc).unwrap().as_str(),
        "token-import-secret"
    );
    let integrity_enc = account.integrity_token_enc.as_deref().unwrap();
    assert!(integrity_enc.starts_with("v1:"));
    assert_eq!(
        crypto.decrypt_str(integrity_enc).unwrap().as_str(),
        "refreshed-integrity"
    );
    assert_eq!(account.integrity_expires_at, Some(1_900_000_001));
    core.shutdown().await;
    worker.shutdown().await;

    let offline_port = unused_local_port().await;
    let offline_url = format!("http://127.0.0.1:{offline_port}");
    let offline_core = start_core(&offline_url).await;
    let offline_cookie = login_cookie(offline_core.addr).await;
    let offline_account_id = create_account(
        offline_core.addr,
        &offline_cookie,
        "phase3b_offline",
    )
    .await;
    let offline_crypto = crypto_from_config(&offline_core.config);
    let offline_cookies_enc = offline_crypto
        .encrypt_str("[{\"name\":\"auth-token\",\"value\":\"offline-cookie\"}]")
        .unwrap();
    offline_core
        .db
        .update_account_credentials(
            offline_account_id,
            AccountCredentialsUpdate {
                cookies_enc: Some(offline_cookies_enc),
                ..Default::default()
            },
            now_secs(),
        )
        .await
        .unwrap();
    let offline_body = json!({ "auth_token": "offline-token-secret" }).to_string();
    let degraded = http_request(
        offline_core.addr,
        "POST",
        &format!("/api/v1/accounts/{offline_account_id}/login/token"),
        &[("Cookie", offline_cookie.as_str())],
        Some(&offline_body),
    )
    .await;
    assert_eq!(
        degraded.status, 200,
        "Worker 离线时仍应保存 token 并降级：{}",
        degraded.body
    );
    let degraded_json = degraded.json();
    assert_eq!(degraded_json["has_auth_token"], true);
    assert_eq!(degraded_json["integrity_status"], "pending_refresh_failed");
    assert!(!degraded.body.contains("offline-token-secret"));
    let offline_account = offline_core
        .db
        .get_account(offline_account_id)
        .await
        .unwrap()
        .unwrap();
    let offline_auth_enc = offline_account.auth_token_enc.as_deref().unwrap();
    assert!(offline_auth_enc.starts_with("v1:"));
    assert_eq!(
        offline_crypto.decrypt_str(offline_auth_enc).unwrap().as_str(),
        "offline-token-secret"
    );
    offline_core.shutdown().await;
}

#[tokio::test]
async fn helper_report_one_time_and_audit_sanitized() {
    let worker_state = Arc::new(MockWorkerState::new());
    let worker = spawn_mock_worker(worker_state.clone()).await;
    let worker_url = format!("http://{}", worker.addr);
    let core = start_core(&worker_url).await;
    let cookie = login_cookie(core.addr).await;
    let account_id = create_account(core.addr, &cookie, "phase3b_helper").await;

    let issued = http_request(
        core.addr,
        "POST",
        &format!("/api/v1/accounts/{account_id}/login/helper-token"),
        &[("Cookie", cookie.as_str())],
        None,
    )
    .await;
    assert_eq!(issued.status, 200, "签发 Helper 口令应成功：{}", issued.body);
    let issued_json = issued.json();
    let helper_token = issued_json["token"]
        .as_str()
        .expect("必须返回一次性口令")
        .to_string();
    assert_eq!(issued_json["report_url"], "/api/v1/helper/report");
    assert!(issued_json["expires_at"].as_i64().unwrap_or(0) > now_secs());

    let stored_hash: String =
        sqlx::query_scalar("SELECT nonce_hash FROM helper_nonces WHERE account_id = ?")
            .bind(account_id)
            .fetch_one(core.db.read_pool())
            .await
            .expect("应能查询口令摘要");
    assert_eq!(stored_hash, hash_token(&helper_token));
    assert_ne!(stored_hash, helper_token);

    let report_body = json!({
        "helper_token": helper_token,
        "auth_token": "helper-auth-secret",
        "client_integrity": "helper-integrity-secret",
        "integrity_expires_at": 1_900_000_100_i64,
        "cookies_json": "[{\"name\":\"auth-token\",\"value\":\"helper-cookie-secret\"}]",
        "twitch_user_id": "11223344",
        "login": "phase3b_helper_twitch",
    })
    .to_string();
    let report = http_request(
        core.addr,
        "POST",
        "/api/v1/helper/report",
        &[],
        Some(&report_body),
    )
    .await;
    assert_eq!(report.status, 200, "Helper 上报应成功：{}", report.body);
    assert!(!report.body.contains("helper-auth-secret"));
    assert_eq!(report.json()["account_id"], account_id);

    let crypto = crypto_from_config(&core.config);
    let account = core.db.get_account(account_id).await.unwrap().unwrap();
    let auth_enc = account.auth_token_enc.as_deref().unwrap();
    assert!(auth_enc.starts_with("v1:"));
    assert_eq!(
        crypto.decrypt_str(auth_enc).unwrap().as_str(),
        "helper-auth-secret"
    );
    let integrity_enc = account.integrity_token_enc.as_deref().unwrap();
    assert!(integrity_enc.starts_with("v1:"));
    assert_eq!(
        crypto.decrypt_str(integrity_enc).unwrap().as_str(),
        "helper-integrity-secret"
    );
    assert_eq!(account.login, "phase3b_helper_twitch");

    let replay = http_request(
        core.addr,
        "POST",
        "/api/v1/helper/report",
        &[],
        Some(&report_body),
    )
    .await;
    assert_eq!(replay.status, 401, "重复使用同一口令必须返回 401");

    let wrong_body = json!({
        "helper_token": "definitely-wrong-token",
        "auth_token": "should-not-save",
    })
    .to_string();
    let wrong = http_request(
        core.addr,
        "POST",
        "/api/v1/helper/report",
        &[],
        Some(&wrong_body),
    )
    .await;
    assert_eq!(wrong.status, 401, "错误口令必须返回 401");

    core.db
        .create_helper_nonce(&hash_token("expired-token"), account_id, now_secs() - 10)
        .await
        .unwrap();
    let expired_body = json!({
        "helper_token": "expired-token",
        "auth_token": "should-not-save-expired",
    })
    .to_string();
    let expired = http_request(
        core.addr,
        "POST",
        "/api/v1/helper/report",
        &[],
        Some(&expired_body),
    )
    .await;
    assert_eq!(expired.status, 401, "过期口令必须返回 401");

    let second_issued = http_request(
        core.addr,
        "POST",
        &format!("/api/v1/accounts/{account_id}/login/helper-token"),
        &[("Cookie", cookie.as_str())],
        None,
    )
    .await;
    let second_token = second_issued.json()["token"]
        .as_str()
        .expect("第二次口令应返回")
        .to_string();
    let header_body = json!({
        "auth_token": "helper-header-secret",
    })
    .to_string();
    let header_report = http_request(
        core.addr,
        "POST",
        "/api/v1/helper/report",
        &[("X-TwitchDrop-Helper-Token", second_token.as_str())],
        Some(&header_body),
    )
    .await;
    assert_eq!(
        header_report.status, 200,
        "请求头口令上报应成功：{}",
        header_report.body
    );

    let audits = core.db.list_audit_logs(200, 0).await.unwrap();
    let actions: Vec<&str> = audits.iter().map(|entry| entry.action.as_str()).collect();
    assert!(actions.contains(&"account.login.helper_token"));
    assert!(actions.contains(&"account.login.helper_report"));
    for entry in audits {
        if let Some(detail) = entry.detail {
            assert!(!detail.contains("helper-auth-secret"));
            assert!(!detail.contains("helper-integrity-secret"));
            assert!(!detail.contains("helper-cookie-secret"));
            assert!(!detail.contains("helper-header-secret"));
            assert!(!detail.contains(&helper_token));
            assert!(!detail.contains(&second_token));
        }
        if let Some(label) = entry.operator_label {
            assert!(!label.contains(&helper_token));
            assert!(!label.contains("helper-auth-secret"));
        }
    }

    let audit_api = http_request(
        core.addr,
        "GET",
        "/api/v1/audit-logs?limit=200",
        &[("Cookie", cookie.as_str())],
        None,
    )
    .await;
    assert_eq!(audit_api.status, 200);
    assert!(!audit_api.body.contains("helper-auth-secret"));
    assert!(!audit_api.body.contains("helper-integrity-secret"));
    assert!(!audit_api.body.contains("helper-cookie-secret"));
    assert!(!audit_api.body.contains(&helper_token));

    core.shutdown().await;
    worker.shutdown().await;
}
