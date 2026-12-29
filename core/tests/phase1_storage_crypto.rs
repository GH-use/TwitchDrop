//! Phase 1 行为级集成测试：配置校验、密码学原语与 SQLite 读写分离并发层。
//! 说明：全部使用本地 tempfile 临时目录，零公网依赖。

use std::collections::HashMap;
use std::sync::Arc;

use base64::Engine;
use secrecy::ExposeSecret;

use twitchdrop_core::config::{
    decode_master_key, normalize_base_path, Config, ConfigError, MASTER_KEY_LEN,
};
use twitchdrop_core::crypto::{
    constant_time_eq, generate_random_token, hash_password, hash_token, verify_password, CryptoBox,
    CryptoError,
};
use twitchdrop_core::db::{AccountUpdate, Database, DbError, NewAccount, NewAuditLog};

fn build_env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect()
}

#[test]
fn config_base_path_and_master_key_validation() {
    assert_eq!(normalize_base_path("").unwrap(), "");
    assert_eq!(normalize_base_path("/").unwrap(), "");
    assert_eq!(normalize_base_path("admin/").unwrap(), "/admin");
    assert_eq!(normalize_base_path("/admin/").unwrap(), "/admin");
    assert_eq!(normalize_base_path("/ops/drop/").unwrap(), "/ops/drop");
    assert_eq!(normalize_base_path("ops_1-b").unwrap(), "/ops_1-b");
    assert!(normalize_base_path("bad path").is_err());
    assert!(normalize_base_path("/a//b").is_err());
    assert!(normalize_base_path("../etc").is_err());

    let key_bytes: [u8; MASTER_KEY_LEN] = [0xAB; MASTER_KEY_LEN];
    let hex_key = hex::encode(key_bytes);
    let base64_key = base64::engine::general_purpose::STANDARD.encode(key_bytes);

    let hex_decoded = decode_master_key(&hex_key).unwrap();
    assert_eq!(&hex_decoded[..], &key_bytes[..]);
    let base64_decoded = decode_master_key(&base64_key).unwrap();
    assert_eq!(&base64_decoded[..], &key_bytes[..]);

    assert_eq!(
        decode_master_key("abcd"),
        Err(ConfigError::InvalidMasterKey)
    );
    let short_hex = hex::encode([0x11u8; 16]);
    assert_eq!(
        decode_master_key(&short_hex),
        Err(ConfigError::InvalidMasterKey)
    );
    let short_base64 = base64::engine::general_purpose::STANDARD.encode([0x22u8; 16]);
    assert_eq!(
        decode_master_key(&short_base64),
        Err(ConfigError::InvalidMasterKey)
    );

    let admin_password = "Test-Admin-Password-9f3c";
    let internal_secret = "internal-shared-secret-value";
    let env = build_env(&[
        ("TWITCHDROP_MASTER_KEY", &hex_key),
        ("TWITCHDROP_BASE_PATH", "admin/"),
        ("TWITCHDROP_ADMIN_PASSWORD", admin_password),
        ("TWITCHDROP_TRUST_PROXY_HEADERS", "true"),
        (
            "TWITCHDROP_CF_ACCESS_HEADER",
            "Cf-Access-Authenticated-User-Email",
        ),
        ("TWITCHDROP_INTERNAL_SECRET", internal_secret),
        (
            "TWITCHDROP_BROWSER_WORKER_URL",
            "http://twitchdrop-browser:9090",
        ),
    ]);
    let cfg = Config::from_source(|key| env.get(key).cloned()).unwrap();
    assert_eq!(cfg.base_path, "/admin");
    assert_eq!(&cfg.master_key[..], &key_bytes[..]);
    assert!(cfg.trust_proxy_headers);
    assert_eq!(
        cfg.cf_access_header.as_deref(),
        Some("Cf-Access-Authenticated-User-Email")
    );
    assert_eq!(
        cfg.admin_password
            .as_ref()
            .map(|value| value.expose_secret()),
        Some(admin_password)
    );
    assert_eq!(
        cfg.internal_secret
            .as_ref()
            .map(|value| value.expose_secret()),
        Some(internal_secret)
    );
    assert_eq!(cfg.bind.to_string(), "0.0.0.0:8080");

    let debug_text = format!("{:?}", cfg);
    assert!(!debug_text.contains(&hex_key));
    assert!(!debug_text.contains(&base64_key));
    assert!(!debug_text.contains(admin_password));
    assert!(!debug_text.contains(internal_secret));

    let missing = Config::from_source(|_key: &str| None::<String>);
    assert_eq!(
        missing.err(),
        Some(ConfigError::MissingRequired("TWITCHDROP_MASTER_KEY"))
    );

    let bad_bool_env = build_env(&[
        ("TWITCHDROP_MASTER_KEY", &base64_key),
        ("TWITCHDROP_TRUST_PROXY_HEADERS", "maybe"),
    ]);
    let bad_bool = Config::from_source(|key| bad_bool_env.get(key).cloned());
    assert!(matches!(
        bad_bool.err(),
        Some(ConfigError::InvalidBool { .. })
    ));
}

#[test]
fn crypto_aes_gcm_argon2_and_constant_time() {
    let cipher = CryptoBox::new([0x5Au8; 32]);
    let plaintext = "twitchdrop-secret-token-001";

    let ciphertext_a = cipher.encrypt_str(plaintext).unwrap();
    assert!(ciphertext_a.starts_with("v1:"));
    let ciphertext_b = cipher.encrypt_str(plaintext).unwrap();
    assert_ne!(ciphertext_a, ciphertext_b);
    assert_eq!(
        cipher.decrypt_str(&ciphertext_a).unwrap().as_str(),
        plaintext
    );
    assert_eq!(
        cipher.decrypt_str(&ciphertext_b).unwrap().as_str(),
        plaintext
    );

    let mut chars: Vec<char> = ciphertext_a.chars().collect();
    let tamper_index = chars.len() - 8;
    chars[tamper_index] = if chars[tamper_index] == 'A' { 'B' } else { 'A' };
    let tampered: String = chars.into_iter().collect();
    assert_eq!(
        cipher.decrypt_str(&tampered),
        Err(CryptoError::DecryptFailed)
    );

    let wrong_key = CryptoBox::new([0x5Bu8; 32]);
    assert_eq!(
        wrong_key.decrypt_str(&ciphertext_a),
        Err(CryptoError::DecryptFailed)
    );

    let phc = hash_password("correct-horse-battery").unwrap();
    assert!(phc.starts_with("$argon2id$"));
    assert!(verify_password("correct-horse-battery", &phc).unwrap());
    assert!(!verify_password("wrong-password", &phc).unwrap());
    assert_eq!(
        verify_password("x", "not-a-phc-string"),
        Err(CryptoError::InvalidPhc)
    );

    assert!(constant_time_eq(b"twitchdrop", b"twitchdrop"));
    assert!(!constant_time_eq(b"twitchdrop", b"twitchdrop!"));
    assert!(!constant_time_eq(b"twitchdrop", b"Twitchdrop"));

    let digest_a = hash_token("session-token-abc");
    let digest_b = hash_token("session-token-abc");
    assert_eq!(digest_a, digest_b);
    assert_eq!(digest_a.len(), 64);
    assert_eq!(
        digest_a,
        blake3::hash(b"session-token-abc").to_hex().to_string()
    );
    assert_ne!(digest_a, hash_token("session-token-abd"));

    let token_a = generate_random_token().unwrap();
    let token_b = generate_random_token().unwrap();
    assert_eq!(token_a.expose_secret().len(), 43);
    assert_ne!(token_a.expose_secret(), token_b.expose_secret());
}

#[tokio::test]
async fn db_pragmas_and_migration_idempotency() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("twitchdrop.db");
    let db = Database::open(&db_path).await.unwrap();

    let journal_mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(db.read_pool())
        .await
        .unwrap();
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
    let foreign_keys: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(db.read_pool())
        .await
        .unwrap();
    assert_eq!(foreign_keys, 1);
    let busy_timeout: i64 = sqlx::query_scalar("PRAGMA busy_timeout")
        .fetch_one(db.read_pool())
        .await
        .unwrap();
    assert_eq!(busy_timeout, 5000);
    drop(db);

    let reopened = Database::open(&db_path).await.unwrap();
    let table_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN ('admin_config', 'admin_sessions', 'accounts', 'audit_logs', 'drop_claims', 'helper_nonces')",
    )
    .fetch_one(reopened.read_pool())
    .await
    .unwrap();
    assert_eq!(table_count, 6);
}

#[tokio::test]
async fn db_optimistic_lock_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open(dir.path().join("optimistic.db"))
        .await
        .unwrap();

    let created = db
        .create_account(
            NewAccount {
                twitch_user_id: Some("10001".to_string()),
                login: "alpha".to_string(),
                display_name: Some("Alpha".to_string()),
                enabled: true,
            },
            1_700_000_000,
        )
        .await
        .unwrap();
    assert_eq!(created.version, 1);
    assert!(created.enabled);

    let first_update = AccountUpdate {
        expected_version: 1,
        twitch_user_id: created.twitch_user_id.clone(),
        login: created.login.clone(),
        display_name: Some("Alpha-2".to_string()),
        enabled: false,
    };
    let updated = db
        .update_account_optimistic(created.id, first_update, 1_700_000_010)
        .await
        .unwrap();
    assert_eq!(updated.version, 2);
    assert_eq!(updated.display_name.as_deref(), Some("Alpha-2"));
    assert!(!updated.enabled);

    let stale_update = AccountUpdate {
        expected_version: 1,
        twitch_user_id: created.twitch_user_id.clone(),
        login: created.login.clone(),
        display_name: Some("Alpha-3".to_string()),
        enabled: true,
    };
    let conflict = db
        .update_account_optimistic(created.id, stale_update, 1_700_000_020)
        .await;
    assert_eq!(conflict, Err(DbError::VersionConflict));

    let missing_update = AccountUpdate {
        expected_version: 1,
        twitch_user_id: None,
        login: "ghost".to_string(),
        display_name: None,
        enabled: false,
    };
    let missing = db
        .update_account_optimistic(9_999, missing_update, 1_700_000_030)
        .await;
    assert_eq!(missing, Err(DbError::NotFound));

    let target_id = created.id.to_string();
    let log_id = db
        .insert_audit_log(
            NewAuditLog {
                session_id: Some("sess-1".to_string()),
                operator_label: Some("tester".to_string()),
                action: "account.update".to_string(),
                target_id: Some(target_id.clone()),
                detail: Some("version=2".to_string()),
            },
            1_700_000_011,
        )
        .await
        .unwrap();
    assert!(log_id > 0);
    let logs = db.list_audit_logs(10, 0).await.unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].action, "account.update");
    assert_eq!(logs[0].target_id.as_deref(), Some(target_id.as_str()));

    let config = db
        .upsert_admin_password_hash("$argon2id$placeholder-one", 1_700_000_001)
        .await
        .unwrap();
    assert_eq!(config.password_hash, "$argon2id$placeholder-one");
    let config = db
        .upsert_admin_password_hash("$argon2id$placeholder-two", 1_700_000_002)
        .await
        .unwrap();
    assert_eq!(config.updated_at, 1_700_000_002);
    assert_eq!(
        db.get_admin_config().await.unwrap().unwrap().password_hash,
        "$argon2id$placeholder-two"
    );

    db.delete_account(created.id).await.unwrap();
    assert_eq!(db.delete_account(created.id).await, Err(DbError::NotFound));
    assert!(db.get_account(created.id).await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_high_concurrency_reads_and_writes_without_busy() {
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(
        Database::open(dir.path().join("concurrent.db"))
            .await
            .unwrap(),
    );

    let writer_count: usize = 24;
    let reader_count: usize = 24;
    let mut handles = Vec::new();

    for index in 0..writer_count {
        let db = Arc::clone(&db);
        handles.push(tokio::spawn(async move {
            let account = db
                .create_account(
                    NewAccount {
                        twitch_user_id: Some(format!("2000{index:02}")),
                        login: format!("account_{index:02}"),
                        display_name: Some(format!("Account {index:02}")),
                        enabled: true,
                    },
                    1_700_100_000 + index as i64,
                )
                .await?;
            db.insert_audit_log(
                NewAuditLog {
                    session_id: None,
                    operator_label: Some("tester".to_string()),
                    action: "account.create".to_string(),
                    target_id: Some(account.id.to_string()),
                    detail: None,
                },
                1_700_100_100 + index as i64,
            )
            .await?;
            Ok::<(), DbError>(())
        }));
    }

    for _ in 0..reader_count {
        let db = Arc::clone(&db);
        handles.push(tokio::spawn(async move {
            db.list_audit_logs(50, 0).await?;
            db.get_account(1).await?;
            db.count_audit_logs().await?;
            Ok::<(), DbError>(())
        }));
    }

    for handle in handles {
        handle
            .await
            .expect("并发任务不得 panic")
            .expect("并发任务不得出现数据库错误");
    }

    let account_total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM accounts")
        .fetch_one(db.read_pool())
        .await
        .unwrap();
    assert_eq!(account_total as usize, writer_count);
    let audit_total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs")
        .fetch_one(db.read_pool())
        .await
        .unwrap();
    assert_eq!(audit_total as usize, writer_count);
}
