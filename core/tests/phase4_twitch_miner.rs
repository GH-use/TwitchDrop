//! Phase 4 行为级集成测试：Twitch GQL/Spade 调度、频道切换、自动领奖、Integrity 续期与 SSE。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use bytes::Bytes;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use twitchdrop_core::auth::{bootstrap_admin_password, now_secs};
use twitchdrop_core::config::Config;
use twitchdrop_core::crypto::CryptoBox;
use twitchdrop_core::db::{AccountCredentialsUpdate, Database};
use twitchdrop_core::miner::{MinerManager, MinerOptions};
use twitchdrop_core::web::{build_router, AppState};

const ADMIN_PASSWORD: &str = "Pass-Admin-Phase4";
const INTERNAL_SECRET: &str = "phase4-internal-secret";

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

async fn spawn_router_on_listener(listener: TcpListener, router: Router) -> TestServer {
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

async fn spawn_router(router: Router) -> TestServer {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("绑定随机端口失败");
    spawn_router_on_listener(listener, router).await
}

struct MockWorkerState {
    internal_secret: String,
    refresh_calls: AtomicUsize,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
}

impl MockWorkerState {
    fn new() -> Self {
        Self {
            internal_secret: INTERNAL_SECRET.to_string(),
            refresh_calls: AtomicUsize::new(0),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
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

async fn spawn_mock_worker(state: Arc<MockWorkerState>) -> TestServer {
    let router = Router::new()
        .route("/internal/health", get(mock_worker_health))
        .route("/internal/integrity/refresh", post(mock_worker_refresh))
        .with_state(state);
    spawn_router(router).await
}

async fn mock_worker_health() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

async fn mock_worker_refresh(
    State(state): State<Arc<MockWorkerState>>,
    headers: HeaderMap,
) -> Response {
    if !state.token_ok(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    state.refresh_calls.fetch_add(1, Ordering::SeqCst);
    let current = state.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
    let mut max = state.max_in_flight.load(Ordering::SeqCst);
    while current > max {
        match state.max_in_flight.compare_exchange(
            max,
            current,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => break,
            Err(observed) => max = observed,
        }
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    state.in_flight.fetch_sub(1, Ordering::SeqCst);
    Json(json!({
        "client_integrity": "refreshed-integrity-phase4",
        "integrity_expires_at": now_secs() + 3600,
        "kp_uidz_ssn": "refreshed-ssn-phase4",
        "cookies_json": "[{\"name\":\"auth-token\",\"value\":\"refreshed-cookie-phase4\"}]",
    }))
    .into_response()
}

struct MockTwitchState {
    base_url: String,
    alpha_primary_live: AtomicBool,
    drop_ready: AtomicBool,
    claimed: AtomicBool,
    integrity_failed_once: AtomicBool,
    gql_calls: AtomicUsize,
    claim_calls: AtomicUsize,
    spade_payloads: Mutex<Vec<Value>>,
    video_requests: AtomicUsize,
}

impl MockTwitchState {
    fn new(base_url: String) -> Self {
        Self {
            base_url,
            alpha_primary_live: AtomicBool::new(true),
            drop_ready: AtomicBool::new(false),
            claimed: AtomicBool::new(false),
            integrity_failed_once: AtomicBool::new(true),
            gql_calls: AtomicUsize::new(0),
            claim_calls: AtomicUsize::new(0),
            spade_payloads: Mutex::new(Vec::new()),
            video_requests: AtomicUsize::new(0),
        }
    }
}

async fn spawn_mock_twitch() -> (TestServer, Arc<MockTwitchState>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("绑定 Mock Twitch 端口失败");
    let addr = listener.local_addr().expect("读取 Mock Twitch 地址失败");
    let state = Arc::new(MockTwitchState::new(format!("http://{}", addr)));
    let router = Router::new()
        .route("/gql", post(mock_gql))
        .route("/spade", post(mock_spade))
        .route("/{login}", get(mock_channel_page))
        .fallback(mock_fallback)
        .with_state(state.clone());
    let server = spawn_router_on_listener(listener, router).await;
    (server, state)
}

fn channel_edge(
    channel_id: &str,
    broadcast_id: &str,
    login: &str,
    display_name: &str,
    viewers: i64,
    game: &str,
) -> Value {
    json!({
        "node": {
            "id": broadcast_id,
            "broadcaster": {
                "id": channel_id,
                "login": login,
                "displayName": display_name,
            },
            "viewersCount": viewers,
            "game": { "name": game },
            "dropsEnabled": true,
        }
    })
}

async fn mock_gql(
    State(state): State<Arc<MockTwitchState>>,
    Json(payload): Json<Value>,
) -> Response {
    state.gql_calls.fetch_add(1, Ordering::SeqCst);
    if state.integrity_failed_once.swap(false, Ordering::SeqCst) {
        return Json(json!({
            "errors": [{ "message": "Failed Integrity Check" }]
        }))
        .into_response();
    }
    let operation = payload
        .get("operationName")
        .and_then(Value::as_str)
        .unwrap_or_default();
    match operation {
        "TwitchDrop_CampaignsAndInventory" => {
            let current = if state.drop_ready.load(Ordering::SeqCst) {
                1
            } else {
                0
            };
            let claimed = state.claimed.load(Ordering::SeqCst);
            Json(json!({
                "data": {
                    "currentUser": {
                        "dropCampaigns": [
                            {
                                "id": "campaign-alpha",
                                "name": "Alpha Campaign",
                                "game": { "name": "Game Alpha" },
                                "endsAt": "2099-01-01T00:00:00Z",
                                "allow": { "channels": [
                                    { "login": "alpha_primary" },
                                    { "login": "alpha_backup" }
                                ] },
                                "timeBasedDrops": [{
                                    "id": "drop-alpha-1",
                                    "name": "Alpha Drop",
                                    "requiredMinutesWatched": 1,
                                    "benefitEdges": [{ "benefit": {
                                        "id": "benefit-alpha-1",
                                        "name": "Alpha Reward"
                                    } }],
                                    "self": {
                                        "currentMinutesWatched": current,
                                        "isClaimed": claimed,
                                        "dropInstanceID": "instance-alpha-1"
                                    }
                                }]
                            },
                            {
                                "id": "campaign-beta",
                                "name": "Beta Campaign",
                                "game": { "name": "Game Beta" },
                                "endsAt": "2099-01-01T00:00:00Z",
                                "allow": { "channels": [{ "login": "beta_main" }] },
                                "timeBasedDrops": [{
                                    "id": "drop-beta-1",
                                    "name": "Beta Drop",
                                    "requiredMinutesWatched": 5,
                                    "benefitEdges": [{ "benefit": {
                                        "id": "benefit-beta-1",
                                        "name": "Beta Reward"
                                    } }],
                                    "self": {
                                        "currentMinutesWatched": 0,
                                        "isClaimed": false,
                                        "dropInstanceID": "instance-beta-1"
                                    }
                                }]
                            }
                        ]
                    }
                }
            }))
            .into_response()
        }
        "TwitchDrop_LiveDropChannels" => {
            let game_name = payload
                .pointer("/variables/gameName")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let edges = match game_name {
                "Game Alpha" => {
                    let mut nodes = Vec::new();
                    if state.alpha_primary_live.load(Ordering::SeqCst) {
                        nodes.push(channel_edge(
                            "chan-alpha-1",
                            "broadcast-alpha-1",
                            "alpha_primary",
                            "Alpha Primary",
                            150,
                            "Game Alpha",
                        ));
                    }
                    nodes.push(channel_edge(
                        "chan-alpha-2",
                        "broadcast-alpha-2",
                        "alpha_backup",
                        "Alpha Backup",
                        80,
                        "Game Alpha",
                    ));
                    nodes
                }
                "Game Beta" => vec![channel_edge(
                    "chan-beta-1",
                    "broadcast-beta-1",
                    "beta_main",
                    "Beta Main",
                    500,
                    "Game Beta",
                )],
                _ => Vec::new(),
            };
            Json(json!({
                "data": {
                    "game": {
                        "streams": { "edges": edges }
                    }
                }
            }))
            .into_response()
        }
        "DropsPage_ClaimDropRewards" => {
            state.claim_calls.fetch_add(1, Ordering::SeqCst);
            state.claimed.store(true, Ordering::SeqCst);
            Json(json!({
                "data": { "claimDropRewards": { "status": "SUCCESS" } }
            }))
            .into_response()
        }
        _ => (StatusCode::BAD_REQUEST, Json(json!({ "error": "unknown_operation" }))).into_response(),
    }
}

async fn mock_spade(
    State(state): State<Arc<MockTwitchState>>,
    body: Bytes,
) -> Response {
    let text = String::from_utf8_lossy(&body);
    let mut data = None;
    for (key, value) in url::form_urlencoded::parse(text.as_bytes()) {
        if key == "data" {
            data = Some(value.to_string());
        }
    }
    let Some(encoded) = data else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let decoded = base64::engine::general_purpose::STANDARD.decode(encoded);
    let Some(bytes) = decoded.ok() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(payload) = serde_json::from_slice::<Value>(&bytes).ok() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    state.spade_payloads.lock().unwrap().push(payload);
    StatusCode::OK.into_response()
}

async fn mock_channel_page(
    State(state): State<Arc<MockTwitchState>>,
    Path(login): Path<String>,
) -> Response {
    if !login.starts_with("alpha") && !login.starts_with("beta") {
        return StatusCode::NOT_FOUND.into_response();
    }
    let html = format!(
        "<html><script>window.__twitch = {{\"spade_url\":\"{}/spade\"}};</script></html>",
        state.base_url
    );
    (
        [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
        html,
    )
        .into_response()
}

async fn mock_fallback(State(state): State<Arc<MockTwitchState>>) -> Response {
    state.video_requests.fetch_add(1, Ordering::SeqCst);
    StatusCode::NOT_FOUND.into_response()
}

struct CoreHarness {
    _dir: TempDir,
    db: Database,
    config: Config,
    miner: MinerManager,
    server: TestServer,
    addr: SocketAddr,
}

impl CoreHarness {
    async fn shutdown(self) {
        self.miner.shutdown().await;
        self.server.shutdown().await;
    }
}

fn build_config(worker_url: &str) -> Config {
    let mut map: HashMap<String, String> = HashMap::new();
    map.insert("TWITCHDROP_MASTER_KEY".to_string(), "7c".repeat(32));
    map.insert(
        "TWITCHDROP_ADMIN_PASSWORD".to_string(),
        ADMIN_PASSWORD.to_string(),
    );
    map.insert(
        "TWITCHDROP_BROWSER_WORKER_URL".to_string(),
        worker_url.to_string(),
    );
    map.insert(
        "TWITCHDROP_INTERNAL_SECRET".to_string(),
        INTERNAL_SECRET.to_string(),
    );
    Config::from_source(|key| map.get(key).cloned()).expect("测试配置必须合法")
}

async fn start_core(worker_url: &str, gql_url: &str, web_base_url: &str) -> CoreHarness {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let db = Database::open(dir.path().join("twitchdrop-phase4.db"))
        .await
        .expect("测试数据库应可初始化");
    let config = build_config(worker_url);
    bootstrap_admin_password(&db, &config)
        .await
        .expect("管理员口令引导应成功");
    let options = MinerOptions {
        gql_url: Some(gql_url.to_string()),
        web_base_url: Some(web_base_url.to_string()),
        heartbeat_interval: Duration::from_millis(60),
        idle_retry_interval: Duration::from_millis(40),
        integrity_refresh_ahead_secs: 300,
    };
    let state = AppState::from_config_with_miner_options(db.clone(), &config, options);
    let miner = state.miner.clone();
    let app = build_router(state);
    let server = spawn_router(app).await;
    let addr = server.addr;
    CoreHarness {
        _dir: dir,
        db,
        config,
        miner,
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
    assert_eq!(response.status, 200, "登录应成功：{}", response.body);
    session_cookie(&response)
}

async fn create_account(addr: SocketAddr, cookie: &str) -> i64 {
    let body = json!({
        "login": "phase4_miner_account",
        "display_name": "Phase4",
        "enabled": false,
        "priority_games": ["Game Alpha", "Game Beta"],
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
    assert_eq!(response.status, 201, "创建账号应成功：{}", response.body);
    response.json()["id"].as_i64().expect("必须返回账号 ID")
}

async fn seed_credentials(core: &CoreHarness, account_id: i64) {
    let crypto = CryptoBox::from_zeroizing(core.config.master_key.clone());
    let auth_enc = crypto.encrypt_str("token-phase4-secret").unwrap();
    let integrity_enc = crypto.encrypt_str("stale-integrity-phase4").unwrap();
    let cookies_enc = crypto
        .encrypt_str("[{\"name\":\"auth-token\",\"value\":\"cookie-phase4-secret\"}]")
        .unwrap();
    core.db
        .update_account_credentials(
            account_id,
            AccountCredentialsUpdate {
                auth_token_enc: Some(auth_enc),
                integrity_token_enc: Some(integrity_enc),
                integrity_expires_at: Some(now_secs() + 3600),
                cookies_enc: Some(cookies_enc),
                twitch_user_id: Some("user-phase4-1".to_string()),
                ..Default::default()
            },
            now_secs(),
        )
        .await
        .expect("应能写入测试凭据");
}

async fn wait_for_status<F>(
    addr: SocketAddr,
    cookie: &str,
    account_id: i64,
    predicate: F,
    label: &str,
) -> Value
where
    F: Fn(&Value) -> bool,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    loop {
        let response = http_request(
            addr,
            "GET",
            &format!("/accounts/{account_id}/status"),
            &[("Cookie", cookie)],
            None,
        )
        .await;
        if response.status == 200 {
            let json = response.json();
            if predicate(&json) {
                return json;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("等待超时：{label}，最后响应：{}", response.body);
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn wait_for_claim(
    addr: SocketAddr,
    cookie: &str,
    account_id: i64,
) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    loop {
        let response = http_request(
            addr,
            "GET",
            &format!("/api/v1/drops/claims?account_id={account_id}"),
            &[("Cookie", cookie)],
            None,
        )
        .await;
        if response.status == 200 {
            let json = response.json();
            if json["items"].as_array().map(|items| !items.is_empty()).unwrap_or(false) {
                return json;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("等待领奖记录超时，最后响应：{}", response.body);
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn phase4_miner_priority_switch_claim_refresh_actions_and_sse() {
    let worker_state = Arc::new(MockWorkerState::new());
    let worker = spawn_mock_worker(worker_state.clone()).await;
    let worker_url = format!("http://{}", worker.addr);
    let (twitch_server, twitch_state) = spawn_mock_twitch().await;
    let gql_url = format!("http://{}/gql", twitch_server.addr);
    let web_base_url = format!("http://{}", twitch_server.addr);
    let core = start_core(&worker_url, &gql_url, &web_base_url).await;
    let cookie = login_cookie(core.addr).await;
    let account_id = create_account(core.addr, &cookie).await;
    seed_credentials(&core, account_id).await;

    let start = http_request(
        core.addr,
        "POST",
        &format!("/accounts/{account_id}/actions/start"),
        &[("Cookie", cookie.as_str())],
        None,
    )
    .await;
    assert_eq!(start.status, 200, "启动调度应成功：{}", start.body);

    let first_status = wait_for_status(
        core.addr,
        &cookie,
        account_id,
        |json| {
            json["runtime"]["active_game"].as_str() == Some("Game Alpha")
                && json["runtime"]["heartbeat_count"].as_u64().unwrap_or(0) >= 1
        },
        "首次心跳",
    )
    .await;
    assert_eq!(first_status["runtime"]["active_channel"], "alpha_primary");
    assert_eq!(first_status["runtime"]["active_campaign"], "campaign-alpha");
    let first_status_text = first_status.to_string();
    assert!(!first_status_text.contains("token-phase4-secret"));
    assert!(!first_status_text.contains("refreshed-integrity-phase4"));

    let payloads = twitch_state.spade_payloads.lock().unwrap().clone();
    let primary_payload = payloads
        .iter()
        .find(|payload| payload.pointer("/properties/channel_id").and_then(Value::as_str) == Some("chan-alpha-1"))
        .expect("应发出主频道 Spade 心跳");
    assert_eq!(primary_payload["event"], "minute-watched");
    assert_eq!(primary_payload["properties"]["game"], "Game Alpha");
    assert!(payloads
        .iter()
        .all(|payload| payload["event"] == "minute-watched"));

    assert!(worker_state.refresh_calls.load(Ordering::SeqCst) >= 1);
    assert_eq!(worker_state.max_in_flight.load(Ordering::SeqCst), 1);
    let crypto = CryptoBox::from_zeroizing(core.config.master_key.clone());
    let refreshed_account = core
        .db
        .get_account(account_id)
        .await
        .unwrap()
        .expect("账号应存在");
    let refreshed_enc = refreshed_account
        .integrity_token_enc
        .as_deref()
        .expect("应写回新 Integrity 密文");
    assert!(refreshed_enc.starts_with("v1:"));
    assert_eq!(
        crypto.decrypt_str(refreshed_enc).unwrap().as_str(),
        "refreshed-integrity-phase4"
    );

    twitch_state
        .alpha_primary_live
        .store(false, Ordering::SeqCst);
    let switched_status = wait_for_status(
        core.addr,
        &cookie,
        account_id,
        |json| {
            json["runtime"]["active_channel"].as_str() == Some("alpha_backup")
                && json["runtime"]["heartbeat_count"].as_u64().unwrap_or(0) >= 2
        },
        "频道自动切换",
    )
    .await;
    assert_eq!(switched_status["runtime"]["active_game"], "Game Alpha");
    let payloads_after_switch = twitch_state.spade_payloads.lock().unwrap().clone();
    assert!(payloads_after_switch
        .iter()
        .any(|payload| payload.pointer("/properties/channel_id").and_then(Value::as_str)
            == Some("chan-alpha-2")));

    twitch_state.drop_ready.store(true, Ordering::SeqCst);
    let claims_json = wait_for_claim(core.addr, &cookie, account_id).await;
    let claim = &claims_json["items"][0];
    assert_eq!(claim["campaign_id"], "campaign-alpha");
    assert_eq!(claim["benefit_id"], "benefit-alpha-1");
    assert_eq!(claim["game_name"], "Game Alpha");
    assert_eq!(claim["drop_name"], "Alpha Drop");
    assert!(twitch_state.claim_calls.load(Ordering::SeqCst) >= 1);
    let duplicate = core
        .db
        .record_drop_claim(
            account_id,
            "campaign-alpha",
            "benefit-alpha-1",
            Some("Game Alpha"),
            Some("Alpha Drop"),
            now_secs(),
        )
        .await
        .expect("重复领奖应幂等返回");
    assert!(!duplicate, "重复写入 drop_claims 必须返回 false");

    let mut sse_stream = tokio::net::TcpStream::connect(core.addr)
        .await
        .expect("连接 SSE 失败");
    let sse_request = format!(
        "GET /accounts/{account_id}/events HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nAccept: text/event-stream\r\nConnection: keep-alive\r\n\r\n",
        core.addr, cookie
    );
    sse_stream
        .write_all(sse_request.as_bytes())
        .await
        .expect("写入 SSE 请求失败");
    let mut sse_buffer = Vec::new();
    let sse_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if tokio::time::Instant::now() >= sse_deadline {
            break;
        }
        let mut chunk = [0u8; 4096];
        match tokio::time::timeout(Duration::from_millis(200), sse_stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(size)) => {
                sse_buffer.extend_from_slice(&chunk[..size]);
                let text = String::from_utf8_lossy(&sse_buffer);
                if text.contains("event: snapshot")
                    && (text.contains("event: heartbeat") || text.contains("event: status"))
                {
                    break;
                }
            }
            Ok(Err(_)) => break,
            Err(_) => {}
        }
    }
    let sse_text = String::from_utf8_lossy(&sse_buffer).into_owned();
    assert!(
        sse_text.contains("event: snapshot"),
        "SSE 缺首帧 snapshot：{sse_text}"
    );
    assert!(
        sse_text.contains("event: heartbeat") || sse_text.contains("event: status"),
        "SSE 缺后续增量事件：{sse_text}"
    );
    assert!(!sse_text.contains("token-phase4-secret"));
    assert!(!sse_text.contains("refreshed-integrity-phase4"));
    drop(sse_stream);

    let unknown = http_request(
        core.addr,
        "POST",
        &format!("/accounts/{account_id}/actions/unknown"),
        &[("Cookie", cookie.as_str())],
        None,
    )
    .await;
    assert_eq!(unknown.status, 400, "未知 action 必须返回 400");

    let stop = http_request(
        core.addr,
        "POST",
        &format!("/accounts/{account_id}/actions/stop"),
        &[("Cookie", cookie.as_str())],
        None,
    )
    .await;
    assert_eq!(stop.status, 200, "停止操作应成功：{}", stop.body);
    let stopped = wait_for_status(
        core.addr,
        &cookie,
        account_id,
        |json| json["runtime"]["state"].as_str() == Some("stopped"),
        "停止状态",
    )
    .await;
    assert_eq!(stopped["runtime"]["state"], "stopped");

    let restart = http_request(
        core.addr,
        "POST",
        &format!("/accounts/{account_id}/actions/start"),
        &[("Cookie", cookie.as_str())],
        None,
    )
    .await;
    assert_eq!(restart.status, 200, "重新启动应成功：{}", restart.body);
    let heartbeat_before_restart = stopped["runtime"]["heartbeat_count"].as_u64().unwrap_or(0);
    let restarted = wait_for_status(
        core.addr,
        &cookie,
        account_id,
        |json| {
            json["runtime"]["state"].as_str() == Some("running")
                && json["runtime"]["heartbeat_count"].as_u64().unwrap_or(0)
                    > heartbeat_before_restart
        },
        "重启后心跳",
    )
    .await;
    assert_eq!(restarted["runtime"]["state"], "running");

    let refresh = http_request(
        core.addr,
        "POST",
        &format!("/accounts/{account_id}/actions/refresh"),
        &[("Cookie", cookie.as_str())],
        None,
    )
    .await;
    assert_eq!(refresh.status, 200, "强制刷新操作应成功：{}", refresh.body);

    let audits = core.db.list_audit_logs(200, 0).await.unwrap();
    assert!(audits.iter().any(|entry| entry.action == "drop.claimed"));
    for entry in audits {
        if let Some(detail) = entry.detail {
            assert!(!detail.contains("token-phase4-secret"));
            assert!(!detail.contains("refreshed-integrity-phase4"));
            assert!(!detail.contains("cookie-phase4-secret"));
        }
    }

    assert_eq!(
        twitch_state.video_requests.load(Ordering::SeqCst),
        0,
        "无视频流模式不得请求任何视频资源"
    );
    core.shutdown().await;
    twitch_server.shutdown().await;
    worker.shutdown().await;
}
