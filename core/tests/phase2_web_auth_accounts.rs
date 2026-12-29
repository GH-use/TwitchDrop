//! Phase 2 行为级集成测试：单端口路由、管理员鉴权会话与账号加密 CRUD。
//! 说明：全部使用本地临时 SQLite 与 127.0.0.1:0 真实监听，零公网依赖。

use std::collections::HashMap;
use std::net::SocketAddr;

use axum::serve;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use twitchdrop_core::auth::{bootstrap_admin_password, AuthError, BootstrapOutcome};
use twitchdrop_core::config::Config;
use twitchdrop_core::db::Database;
use twitchdrop_core::web::{build_router, AppState};

const CF_HEADER: &str = "Cf-Access-Authenticated-User-Email";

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

fn build_config(env: &[(&str, &str)], admin_password: Option<&str>) -> Config {
    let mut map: HashMap<String, String> = HashMap::new();
    map.insert("TWITCHDROP_MASTER_KEY".to_string(), "7c".repeat(32));
    if let Some(password) = admin_password {
        map.insert(
            "TWITCHDROP_ADMIN_PASSWORD".to_string(),
            password.to_string(),
        );
    }
    for (key, value) in env {
        map.insert((*key).to_string(), (*value).to_string());
    }
    Config::from_source(|key| map.get(key).cloned()).expect("测试配置必须合法")
}

async fn open_db(tempdir: &TempDir) -> Database {
    Database::open(tempdir.path().join("twitchdrop-test.db"))
        .await
        .expect("测试数据库应可初始化")
}

async fn spawn_app(db: Database, config: &Config) -> SocketAddr {
    let state = AppState::from_config(db, config);
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("绑定随机端口失败");
    let addr = listener.local_addr().expect("读取监听地址失败");
    tokio::spawn(async move {
        let _ = serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    addr
}

async fn start_ready_server(
    env: &[(&str, &str)],
    admin_password: Option<&str>,
) -> (TempDir, Database, Config, SocketAddr) {
    let tempdir = tempfile::tempdir().expect("创建临时目录失败");
    let db = open_db(&tempdir).await;
    let config = build_config(env, admin_password);
    bootstrap_admin_password(&db, &config)
        .await
        .expect("管理员口令引导应成功");
    let addr = spawn_app(db.clone(), &config).await;
    (tempdir, db, config, addr)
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
    stream.write_all(raw.as_bytes()).await.expect("写入请求失败");
    let mut buffer = Vec::new();
    stream
        .read_to_end(&mut buffer)
        .await
        .expect("读取响应失败");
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

async fn login(
    addr: SocketAddr,
    password: &str,
    label: Option<&str>,
    headers: &[(&str, &str)],
) -> HttpResponse {
    let mut payload = json!({ "password": password });
    if let Some(label) = label {
        payload["operator_label"] = Value::String(label.to_string());
    }
    let body = payload.to_string();
    http_request(
        addr,
        "POST",
        "/api/v1/auth/login",
        headers,
        Some(&body),
    )
    .await
}

fn session_cookie(response: &HttpResponse) -> String {
    let raw = response
        .header("set-cookie")
        .expect("响应必须携带 Set-Cookie");
    raw.split(';')
        .next()
        .unwrap_or(raw)
        .trim()
        .to_string()
}

async fn login_cookie(addr: SocketAddr, password: &str, label: Option<&str>) -> String {
    let response = login(addr, password, label, &[]).await;
    assert_eq!(
        response.status, 200,
        "登录应成功，响应体：{}",
        response.body
    );
    session_cookie(&response)
}

#[tokio::test]
async fn base_path_routing_and_healthz() {
    let (_root_dir, _db, _config, addr) =
        start_ready_server(&[], Some("Pass-Admin-001")).await;
    let health = http_request(addr, "GET", "/healthz", &[], None).await;
    assert_eq!(health.status, 200);
    assert_eq!(health.json()["status"], "ok");
    let wrong_path = http_request(addr, "GET", "/admin/healthz", &[], None).await;
    assert_eq!(wrong_path.status, 404);

    let (_admin_dir, _db2, _config2, admin_addr) = start_ready_server(
        &[("TWITCHDROP_BASE_PATH", "/admin")],
        Some("Pass-Admin-001"),
    )
    .await;
    let scoped_health = http_request(admin_addr, "GET", "/admin/healthz", &[], None).await;
    assert_eq!(scoped_health.status, 200);
    assert_eq!(scoped_health.json()["status"], "ok");
    let root_health = http_request(admin_addr, "GET", "/healthz", &[], None).await;
    assert_eq!(root_health.status, 404);
    let root_login = login(admin_addr, "Pass-Admin-001", None, &[]).await;
    assert_eq!(root_login.status, 404);
}

#[tokio::test]
async fn admin_password_bootstrap_and_reset() {
    let tempdir = tempfile::tempdir().expect("创建临时目录失败");
    let db = open_db(&tempdir).await;

    let missing_config = build_config(&[], None);
    let missing = bootstrap_admin_password(&db, &missing_config).await;
    assert!(matches!(missing, Err(AuthError::MissingAdminPassword)));

    let initial_config = build_config(&[], Some("Pass-One-123"));
    let outcome = bootstrap_admin_password(&db, &initial_config)
        .await
        .expect("首次引导应成功");
    assert_eq!(outcome, BootstrapOutcome::Initialized);
    let hash_after_init = db
        .get_admin_config()
        .await
        .unwrap()
        .unwrap()
        .password_hash;

    let ignored_config = build_config(&[], Some("Ignored-Password-456"));
    let outcome = bootstrap_admin_password(&db, &ignored_config)
        .await
        .expect("二次引导应成功");
    assert_eq!(outcome, BootstrapOutcome::Unchanged);
    assert_eq!(
        db.get_admin_config().await.unwrap().unwrap().password_hash,
        hash_after_init
    );

    let addr = spawn_app(db.clone(), &ignored_config).await;
    let denied = login(addr, "Ignored-Password-456", None, &[]).await;
    assert_eq!(denied.status, 401);
    let first_login = login(addr, "Pass-One-123", None, &[]).await;
    assert_eq!(first_login.status, 200);
    let old_cookie = session_cookie(&first_login);
    let before_reset = http_request(
        addr,
        "GET",
        "/api/v1/accounts",
        &[("Cookie", old_cookie.as_str())],
        None,
    )
    .await;
    assert_eq!(before_reset.status, 200);

    let reset_config = build_config(
        &[("TWITCHDROP_RESET_ADMIN_PASSWORD", "1")],
        Some("Pass-Two-789"),
    );
    let outcome = bootstrap_admin_password(&db, &reset_config)
        .await
        .expect("重置口令应成功");
    assert_eq!(outcome, BootstrapOutcome::Reset);
    let new_hash = db
        .get_admin_config()
        .await
        .unwrap()
        .unwrap()
        .password_hash;
    assert_ne!(new_hash, hash_after_init);

    let addr_after_reset = spawn_app(db.clone(), &reset_config).await;
    let stale_cookie = http_request(
        addr_after_reset,
        "GET",
        "/api/v1/accounts",
        &[("Cookie", old_cookie.as_str())],
        None,
    )
    .await;
    assert_eq!(stale_cookie.status, 401);
    let old_denied = login(addr_after_reset, "Pass-One-123", None, &[]).await;
    assert_eq!(old_denied.status, 401);
    let new_login = login(addr_after_reset, "Pass-Two-789", None, &[]).await;
    assert_eq!(new_login.status, 200);
}

#[tokio::test]
async fn login_rate_limit_and_proxy_ip_trust() {
    let (_dir_a, _db_a, _cfg_a, addr_untrusted) =
        start_ready_server(&[], Some("Pass-Admin-001")).await;
    for attempt in 0..5 {
        let spoof = format!("203.0.113.{attempt}");
        let response = login(
            addr_untrusted,
            "definitely-wrong",
            None,
            &[("CF-Connecting-IP", spoof.as_str())],
        )
        .await;
        assert_eq!(
            response.status,
            401,
            "第 {} 次错误口令应返回 401",
            attempt + 1
        );
    }
    let blocked = login(
        addr_untrusted,
        "definitely-wrong",
        None,
        &[("CF-Connecting-IP", "203.0.113.99")],
    )
    .await;
    assert_eq!(blocked.status, 429);
    let retry_after = blocked
        .header("retry-after")
        .expect("429 响应必须携带 Retry-After");
    let retry_secs: u64 = retry_after.parse().expect("Retry-After 应为秒数");
    assert!(retry_secs >= 1 && retry_secs <= 900);

    let (_dir_b, _db_b, _cfg_b, addr_trusted) = start_ready_server(
        &[("TWITCHDROP_TRUST_PROXY_HEADERS", "true")],
        Some("Pass-Admin-001"),
    )
    .await;
    for _ in 0..5 {
        let response = login(
            addr_trusted,
            "definitely-wrong",
            None,
            &[("CF-Connecting-IP", "198.51.100.7")],
        )
        .await;
        assert_eq!(response.status, 401);
    }
    let blocked_trusted = login(
        addr_trusted,
        "definitely-wrong",
        None,
        &[("CF-Connecting-IP", "198.51.100.7")],
    )
    .await;
    assert_eq!(blocked_trusted.status, 429);
    let other_ip = login(
        addr_trusted,
        "definitely-wrong",
        None,
        &[("CF-Connecting-IP", "198.51.100.8")],
    )
    .await;
    assert_eq!(other_ip.status, 401);

    for _ in 0..4 {
        let response = login(
            addr_trusted,
            "definitely-wrong",
            None,
            &[("CF-Connecting-IP", "198.51.100.9")],
        )
        .await;
        assert_eq!(response.status, 401);
    }
    let success = login(
        addr_trusted,
        "Pass-Admin-001",
        None,
        &[("CF-Connecting-IP", "198.51.100.9")],
    )
    .await;
    assert_eq!(success.status, 200);
    for _ in 0..4 {
        let response = login(
            addr_trusted,
            "definitely-wrong",
            None,
            &[("CF-Connecting-IP", "198.51.100.9")],
        )
        .await;
        assert_eq!(response.status, 401);
    }
}

#[tokio::test]
async fn concurrent_sessions_operator_labels_and_revocation() {
    let (_dir, _db, _cfg, addr) = start_ready_server(
        &[("TWITCHDROP_CF_ACCESS_HEADER", CF_HEADER)],
        Some("Pass-Admin-001"),
    )
    .await;

    let first = login(addr, "Pass-Admin-001", Some("alice"), &[]).await;
    assert_eq!(first.status, 200);
    assert_eq!(first.json()["operator_label"], "alice");
    let cookie_first = session_cookie(&first);

    let second = login(
        addr,
        "Pass-Admin-001",
        Some("ignored-label"),
        &[(CF_HEADER, "ops@example.test")],
    )
    .await;
    assert_eq!(second.status, 200);
    assert_eq!(second.json()["operator_label"], "ops@example.test");
    let cookie_second = session_cookie(&second);

    let third = login(addr, "Pass-Admin-001", None, &[]).await;
    assert_eq!(third.status, 200);
    assert_eq!(third.json()["operator_label"], "admin");
    let cookie_third = session_cookie(&third);

    for cookie in [&cookie_first, &cookie_second, &cookie_third] {
        let response = http_request(
            addr,
            "GET",
            "/api/v1/accounts",
            &[("Cookie", cookie.as_str())],
            None,
        )
        .await;
        assert_eq!(response.status, 200, "并发会话不得互踢");
    }

    let sessions = http_request(
        addr,
        "GET",
        "/api/v1/auth/sessions",
        &[("Cookie", cookie_first.as_str())],
        None,
    )
    .await;
    assert_eq!(sessions.status, 200);
    assert!(!sessions.body.contains("token_hash"));
    let session_json = sessions.json();
    let entries = session_json["sessions"]
        .as_array()
        .expect("sessions 必须为数组");
    assert_eq!(entries.len(), 3);
    let current_count = entries
        .iter()
        .filter(|entry| entry["is_current"] == true)
        .count();
    assert_eq!(current_count, 1);
    let second_id = second.json()["session_id"]
        .as_str()
        .expect("登录响应必须包含 session_id")
        .to_string();
    let matched = entries.iter().any(|entry| {
        entry["id"].as_str() == Some(second_id.as_str())
            && entry["operator_label"].as_str() == Some("ops@example.test")
    });
    assert!(matched, "会话列表必须包含对应会话与操作者标记");

    let kick = http_request(
        addr,
        "DELETE",
        &format!("/api/v1/auth/sessions/{second_id}"),
        &[("Cookie", cookie_first.as_str())],
        None,
    )
    .await;
    assert_eq!(kick.status, 200);
    let kicked = http_request(
        addr,
        "GET",
        "/api/v1/accounts",
        &[("Cookie", cookie_second.as_str())],
        None,
    )
    .await;
    assert_eq!(kicked.status, 401);
    let still_first = http_request(
        addr,
        "GET",
        "/api/v1/accounts",
        &[("Cookie", cookie_first.as_str())],
        None,
    )
    .await;
    assert_eq!(still_first.status, 200);

    let missing = http_request(
        addr,
        "DELETE",
        "/api/v1/auth/sessions/no-such-session",
        &[("Cookie", cookie_first.as_str())],
        None,
    )
    .await;
    assert_eq!(missing.status, 404);

    let logout = http_request(
        addr,
        "POST",
        "/api/v1/auth/logout",
        &[("Cookie", cookie_third.as_str())],
        None,
    )
    .await;
    assert_eq!(logout.status, 200);
    let after_logout = http_request(
        addr,
        "GET",
        "/api/v1/accounts",
        &[("Cookie", cookie_third.as_str())],
        None,
    )
    .await;
    assert_eq!(after_logout.status, 401);
}

#[tokio::test]
async fn account_crud_proxy_encryption_and_optimistic_lock() {
    let (_dir, db, _cfg, addr) = start_ready_server(&[], Some("Pass-Admin-001")).await;
    let cookie = login_cookie(addr, "Pass-Admin-001", None).await;
    let auth_header = [("Cookie", cookie.as_str())];

    let create_body = json!({
        "login": "alpha",
        "display_name": "Alpha",
        "enabled": true,
        "twitch_user_id": "4242",
        "proxy_url": "socks5://user1:SuperSecretPw@proxy.example.test:1080",
        "priority_games": ["Game A", "Game B"],
    })
    .to_string();
    let created = http_request(
        addr,
        "POST",
        "/api/v1/accounts",
        &auth_header,
        Some(&create_body),
    )
    .await;
    assert_eq!(created.status, 201);
    assert!(!created.body.contains("SuperSecretPw"));
    assert!(!created.body.contains("user1"));
    assert!(!created.body.contains("proxy_url"));
    let created_json = created.json();
    let account_id = created_json["id"]
        .as_i64()
        .expect("创建响应必须包含数字 id");
    assert_eq!(created_json["has_proxy"], true);
    assert_eq!(
        created_json["proxy_masked"],
        "socks5://***@proxy.example.test:1080"
    );
    assert_eq!(created_json["version"], 1);
    assert_eq!(created_json["priority_games"], json!(["Game A", "Game B"]));

    let stored = db
        .get_account(account_id)
        .await
        .unwrap()
        .expect("账号应已落库");
    let stored_proxy_enc = stored.proxy_url_enc.clone().expect("代理密文必须存在");
    assert!(stored_proxy_enc.starts_with("v1:"));
    assert!(!stored_proxy_enc.contains("SuperSecretPw"));

    let listed = http_request(addr, "GET", "/api/v1/accounts", &auth_header, None).await;
    assert_eq!(listed.status, 200);
    assert!(!listed.body.contains("SuperSecretPw"));
    assert_eq!(listed.json()["accounts"].as_array().unwrap().len(), 1);

    let duplicate = http_request(
        addr,
        "POST",
        "/api/v1/accounts",
        &auth_header,
        Some(&create_body),
    )
    .await;
    assert_eq!(duplicate.status, 409);

    let update_keep_body = json!({
        "version": 1,
        "login": "alpha",
        "display_name": "Alpha 2",
        "enabled": false,
        "twitch_user_id": "4242",
        "priority_games": ["Game B"],
    })
    .to_string();
    let updated_keep = http_request(
        addr,
        "PUT",
        &format!("/api/v1/accounts/{account_id}"),
        &auth_header,
        Some(&update_keep_body),
    )
    .await;
    assert_eq!(updated_keep.status, 200);
    let updated_keep_json = updated_keep.json();
    assert_eq!(updated_keep_json["version"], 2);
    assert_eq!(updated_keep_json["has_proxy"], true);
    assert_eq!(
        updated_keep_json["proxy_masked"],
        "socks5://***@proxy.example.test:1080"
    );
    assert_eq!(updated_keep_json["priority_games"], json!(["Game B"]));
    let after_keep = db.get_account(account_id).await.unwrap().unwrap();
    assert_eq!(
        after_keep.proxy_url_enc.as_deref(),
        Some(stored_proxy_enc.as_str())
    );

    let stale_body = json!({
        "version": 1,
        "login": "alpha",
        "display_name": "Stale",
        "enabled": true,
    })
    .to_string();
    let stale = http_request(
        addr,
        "PUT",
        &format!("/api/v1/accounts/{account_id}"),
        &auth_header,
        Some(&stale_body),
    )
    .await;
    assert_eq!(stale.status, 409);

    let clear_proxy_body = json!({
        "version": 2,
        "login": "alpha",
        "display_name": "Alpha 3",
        "enabled": true,
        "proxy_url": "",
    })
    .to_string();
    let cleared = http_request(
        addr,
        "PUT",
        &format!("/api/v1/accounts/{account_id}"),
        &auth_header,
        Some(&clear_proxy_body),
    )
    .await;
    assert_eq!(cleared.status, 200);
    let cleared_json = cleared.json();
    assert_eq!(cleared_json["version"], 3);
    assert_eq!(cleared_json["has_proxy"], false);
    assert!(cleared_json["proxy_masked"].is_null());
    assert_eq!(
        db.get_account(account_id)
            .await
            .unwrap()
            .unwrap()
            .proxy_url_enc,
        None
    );

    let invalid_proxy_body = json!({
        "version": 3,
        "login": "alpha",
        "display_name": "Alpha 3",
        "enabled": true,
        "proxy_url": "ftp://proxy.example.test:21",
    })
    .to_string();
    let invalid_proxy = http_request(
        addr,
        "PUT",
        &format!("/api/v1/accounts/{account_id}"),
        &auth_header,
        Some(&invalid_proxy_body),
    )
    .await;
    assert_eq!(invalid_proxy.status, 400);

    let new_proxy_body = json!({
        "version": 3,
        "login": "alpha",
        "display_name": "Alpha 4",
        "enabled": true,
        "proxy_url": "http://proxy2.example.test:8080",
    })
    .to_string();
    let new_proxy = http_request(
        addr,
        "PUT",
        &format!("/api/v1/accounts/{account_id}"),
        &auth_header,
        Some(&new_proxy_body),
    )
    .await;
    assert_eq!(new_proxy.status, 200);
    let new_proxy_json = new_proxy.json();
    assert_eq!(new_proxy_json["version"], 4);
    assert_eq!(
        new_proxy_json["proxy_masked"],
        "http://proxy2.example.test:8080"
    );
    let new_proxy_enc = db
        .get_account(account_id)
        .await
        .unwrap()
        .unwrap()
        .proxy_url_enc
        .unwrap();
    assert!(new_proxy_enc.starts_with("v1:"));
    assert_ne!(new_proxy_enc, stored_proxy_enc);

    let audit = http_request(
        addr,
        "GET",
        "/api/v1/audit-logs?limit=999&offset=-5",
        &auth_header,
        None,
    )
    .await;
    assert_eq!(audit.status, 200);
    assert!(!audit.body.contains("SuperSecretPw"));
    let audit_json = audit.json();
    assert_eq!(audit_json["limit"], 200);
    assert_eq!(audit_json["offset"], 0);
    assert!(audit_json["total"].as_i64().unwrap() >= 5);
    let actions: Vec<String> = audit_json["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["action"].as_str().map(|text| text.to_string()))
        .collect();
    assert!(actions.iter().any(|action| action == "account.create"));
    assert!(actions.iter().any(|action| action == "account.update"));
    assert!(actions.iter().any(|action| action == "auth.login"));

    let missing_version = http_request(
        addr,
        "DELETE",
        &format!("/api/v1/accounts/{account_id}"),
        &auth_header,
        None,
    )
    .await;
    assert_eq!(missing_version.status, 400);
    let stale_delete = http_request(
        addr,
        "DELETE",
        &format!("/api/v1/accounts/{account_id}?version=1"),
        &auth_header,
        None,
    )
    .await;
    assert_eq!(stale_delete.status, 409);
    let deleted = http_request(
        addr,
        "DELETE",
        &format!("/api/v1/accounts/{account_id}?version=4"),
        &auth_header,
        None,
    )
    .await;
    assert_eq!(deleted.status, 200);
    let gone = http_request(
        addr,
        "GET",
        &format!("/api/v1/accounts/{account_id}"),
        &auth_header,
        None,
    )
    .await;
    assert_eq!(gone.status, 404);
    let delete_again = http_request(
        addr,
        "DELETE",
        &format!("/api/v1/accounts/{account_id}?version=4"),
        &auth_header,
        None,
    )
    .await;
    assert_eq!(delete_again.status, 404);
}
