//! Phase 5 行为级集成测试：内嵌管理后台静态路由、单号视图保护与无敏诊断。
//! 说明：同时启动空 BASE_PATH 与 `/ops` 两套本地 127.0.0.1:0 服务，零公网依赖并在结束前优雅停机。

use std::collections::HashMap;
use std::net::SocketAddr;

use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use twitchdrop_core::auth::{bootstrap_admin_password, now_secs};
use twitchdrop_core::config::Config;
use twitchdrop_core::crypto::CryptoBox;
use twitchdrop_core::db::{AccountCredentialsUpdate, Database, NewAuditLog};
use twitchdrop_core::web::{build_router, AppState};

const ADMIN_PASSWORD: &str = "Pass-Admin-Phase5";
const INTERNAL_SECRET: &str = "phase5-internal-secret";
const AUTH_TOKEN_SECRET: &str = "AUTH-TOKEN-SECRET-PHASE5-XYZ";
const INTEGRITY_SECRET: &str = "INTEGRITY-TOKEN-SECRET-PHASE5-XYZ";
const COOKIE_SECRET: &str = "COOKIE-SECRET-PHASE5-XYZ";
const PROXY_PASSWORD: &str = "PROXYPASS-PHASE5-XYZ";

fn master_key_hex() -> String {
    "7c".repeat(32)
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

async fn spawn_router(router: axum::Router) -> TestServer {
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

async fn start_core(base_path: &str) -> CoreHarness {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let db = Database::open(dir.path().join("twitchdrop-phase5.db"))
        .await
        .expect("测试数据库应可初始化");
    let mut map: HashMap<String, String> = HashMap::new();
    map.insert("TWITCHDROP_MASTER_KEY".to_string(), master_key_hex());
    map.insert(
        "TWITCHDROP_ADMIN_PASSWORD".to_string(),
        ADMIN_PASSWORD.to_string(),
    );
    map.insert(
        "TWITCHDROP_BROWSER_WORKER_URL".to_string(),
        "http://127.0.0.1:1".to_string(),
    );
    map.insert(
        "TWITCHDROP_INTERNAL_SECRET".to_string(),
        INTERNAL_SECRET.to_string(),
    );
    if !base_path.is_empty() {
        map.insert("TWITCHDROP_BASE_PATH".to_string(), base_path.to_string());
    }
    let config = Config::from_source(|key| map.get(key).cloned()).expect("测试配置必须合法");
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

async fn login_cookie(addr: SocketAddr, base_path: &str) -> String {
    let body = json!({ "password": ADMIN_PASSWORD }).to_string();
    let path = format!("{base_path}/api/v1/auth/login");
    let response = http_request(addr, "POST", &path, &[], Some(&body)).await;
    assert_eq!(
        response.status, 200,
        "登录应成功，响应体：{}",
        response.body
    );
    let raw_cookie = response
        .header("set-cookie")
        .expect("响应必须携带 Set-Cookie");
    raw_cookie
        .split(';')
        .next()
        .unwrap_or(raw_cookie)
        .trim()
        .to_string()
}

async fn create_account_with_proxy(addr: SocketAddr, base_path: &str, cookie: &str, login: &str) -> i64 {
    let proxy_url = format!("http://phase5user:{PROXY_PASSWORD}@proxy.example.test:8080");
    let body = json!({
        "login": login,
        "display_name": "Phase5",
        "enabled": true,
        "proxy_url": proxy_url,
    })
    .to_string();
    let path = format!("{base_path}/api/v1/accounts");
    let response = http_request(
        addr,
        "POST",
        &path,
        &[("Cookie", cookie)],
        Some(&body),
    )
    .await;
    assert_eq!(
        response.status, 201,
        "创建账号应成功，响应体：{}",
        response.body
    );
    assert!(
        !response.body.contains(PROXY_PASSWORD),
        "账号接口响应不得回传代理明文密码"
    );
    response.json()["id"].as_i64().expect("响应必须包含账号 ID")
}

#[tokio::test]
async fn admin_ui_routes_respect_base_path_and_account_view_auth() {
    for base_path in ["", "/ops"] {
        let core = start_core(base_path).await;

        let admin_path = format!("{base_path}/admin");
        let admin = http_request(core.addr, "GET", &admin_path, &[], None).await;
        assert_eq!(admin.status, 200, "管理后台首页应返回 200");
        assert!(
            admin
                .header("content-type")
                .unwrap_or("")
                .starts_with("text/html"),
            "管理后台首页 Content-Type 应为 HTML"
        );
        let expected_meta = format!("<meta name=\"td-base-path\" content=\"{base_path}\">");
        assert!(
            admin.body.contains(&expected_meta),
            "首页必须注入精确的 td-base-path：期望 {expected_meta}"
        );

        let js_path = format!("{base_path}/admin/assets/app.js");
        let js = http_request(core.addr, "GET", &js_path, &[], None).await;
        assert_eq!(js.status, 200, "app.js 应返回 200");
        assert_eq!(
            js.header("content-type"),
            Some("application/javascript; charset=utf-8"),
            "app.js Content-Type 必须精确匹配"
        );

        let css_path = format!("{base_path}/admin/assets/app.css");
        let css = http_request(core.addr, "GET", &css_path, &[], None).await;
        assert_eq!(css.status, 200, "app.css 应返回 200");
        assert_eq!(
            css.header("content-type"),
            Some("text/css; charset=utf-8"),
            "app.css Content-Type 必须精确匹配"
        );

        let secret_path = format!("{base_path}/admin/assets/secret.txt");
        let secret = http_request(core.addr, "GET", &secret_path, &[], None).await;
        assert_eq!(secret.status, 404, "非白名单静态资源必须返回 404");

        let traversal_path = format!("{base_path}/admin/assets/%2e%2e%2fsecret.txt");
        let traversal = http_request(core.addr, "GET", &traversal_path, &[], None).await;
        assert_eq!(traversal.status, 404, "静态资源路径穿越必须返回 404");

        let cookie = login_cookie(core.addr, base_path).await;
        let account_id = create_account_with_proxy(core.addr, base_path, &cookie, "phase5_ui").await;

        let account_path = format!("{base_path}/accounts/{account_id}");
        let no_cookie = http_request(core.addr, "GET", &account_path, &[], None).await;
        assert_eq!(no_cookie.status, 401, "未登录访问单号视图必须返回 401");

        let with_cookie = http_request(
            core.addr,
            "GET",
            &account_path,
            &[("Cookie", cookie.as_str())],
            None,
        )
        .await;
        assert_eq!(with_cookie.status, 200, "已登录访问有效账号应返回 200");
        let expected_account_meta =
            format!("<meta name=\"td-account-id\" content=\"{account_id}\">");
        assert!(
            with_cookie.body.contains(&expected_account_meta),
            "单号视图必须注入 td-account-id：期望 {expected_account_meta}"
        );

        let missing_path = format!("{base_path}/accounts/99999999");
        let missing = http_request(
            core.addr,
            "GET",
            &missing_path,
            &[("Cookie", cookie.as_str())],
            None,
        )
        .await;
        assert_eq!(missing.status, 404, "不存在的账号视图必须返回 404");

        core.shutdown().await;
    }
}

#[tokio::test]
async fn diagnostics_requires_session_and_never_leaks_secrets() {
    for base_path in ["", "/ops"] {
        let core = start_core(base_path).await;
        let cookie = login_cookie(core.addr, base_path).await;
        let account_id =
            create_account_with_proxy(core.addr, base_path, &cookie, "phase5_diag").await;

        let crypto = CryptoBox::from_zeroizing(core.config.master_key.clone());
        let now = now_secs();
        core.db
            .update_account_credentials(
                account_id,
                AccountCredentialsUpdate {
                    auth_token_enc: Some(
                        crypto.encrypt_str(AUTH_TOKEN_SECRET).expect("加密 auth_token 失败"),
                    ),
                    integrity_token_enc: Some(
                        crypto
                            .encrypt_str(INTEGRITY_SECRET)
                            .expect("加密 integrity_token 失败"),
                    ),
                    integrity_expires_at: Some(now + 3600),
                    cookies_enc: Some(
                        crypto
                            .encrypt_str(&format!(
                                "[{{\"name\":\"auth-token\",\"value\":\"{COOKIE_SECRET}\"}}]"
                            ))
                            .expect("加密 cookies 失败"),
                    ),
                    twitch_user_id: Some("123456".to_string()),
                    login: None,
                },
                now,
            )
            .await
            .expect("写入测试凭据失败");
        core.db
            .record_drop_claim(
                account_id,
                "phase5-campaign",
                "phase5-benefit",
                Some("Phase5Game"),
                Some("Phase5Drop"),
                now,
            )
            .await
            .expect("写入领奖记录失败");
        core.db
            .insert_audit_log(
                NewAuditLog {
                    session_id: None,
                    operator_label: Some("phase5-tester".to_string()),
                    action: "phase5.probe".to_string(),
                    target_id: Some(account_id.to_string()),
                    detail: Some("phase5-audit-detail".to_string()),
                },
                now,
            )
            .await
            .expect("写入审计日志失败");

        let diag_path = format!("{base_path}/api/v1/diagnostics");
        let no_cookie = http_request(core.addr, "GET", &diag_path, &[], None).await;
        assert_eq!(no_cookie.status, 401, "未登录访问诊断必须返回 401");

        let response = http_request(
            core.addr,
            "GET",
            &diag_path,
            &[("Cookie", cookie.as_str())],
            None,
        )
        .await;
        assert_eq!(
            response.status, 200,
            "已登录访问诊断应返回 200，响应体：{}",
            response.body
        );
        assert!(
            response
                .header("content-type")
                .unwrap_or("")
                .starts_with("text/plain"),
            "诊断响应 Content-Type 应为 text/plain"
        );

        let body = &response.body;
        assert!(body.contains("TwitchDrop 无敏诊断"), "应包含诊断标题");
        assert!(body.contains("账号热态与凭据健康"), "应包含账号健康总表");
        assert!(
            body.contains("http://***@proxy.example.test:8080"),
            "应包含脱敏代理地址，实际响应：{body}"
        );
        assert!(body.contains("phase5_diag"), "应包含账号 login");
        assert!(
            body.contains("|ok|ok|"),
            "应包含 auth/integrity 健康标记，实际响应：{body}"
        );
        assert!(body.contains("Phase5Drop"), "应包含最近领奖摘要");
        assert!(body.contains("phase5.probe"), "应包含最近审计摘要");
        assert!(
            !core.config.base_path.is_empty() || body.contains("(根路径)"),
            "根路径模式应显示规范化 base_path"
        );
        assert!(
            core.config.base_path.is_empty() || body.contains("base_path=/ops"),
            "子路径模式应显示 base_path=/ops"
        );

        let master_key = master_key_hex();
        let forbidden = [
            AUTH_TOKEN_SECRET,
            INTEGRITY_SECRET,
            COOKIE_SECRET,
            PROXY_PASSWORD,
            master_key.as_str(),
            ADMIN_PASSWORD,
            INTERNAL_SECRET,
            "v1:",
        ];
        for secret in forbidden {
            assert!(
                !body.contains(secret),
                "诊断响应严禁包含敏感值或密文标记：{secret}"
            );
        }

        core.shutdown().await;
    }
}
