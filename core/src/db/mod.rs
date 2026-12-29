//! SQLite 读写分离并发层：读池多连接、写池严格单连接 + `BEGIN IMMEDIATE` 显式事务。
//! 说明：全部 SQL 均以运行时 `sqlx::query` / `sqlx::query_as` 执行，禁用编译期宏。

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::Duration;

use sqlx::sqlite::SqliteConnectOptions;
use sqlx::sqlite::SqliteJournalMode;
use sqlx::sqlite::SqlitePoolOptions;
use sqlx::sqlite::SqliteRow;
use sqlx::sqlite::SqliteSynchronous;
use serde::Serialize;
use sqlx::{FromRow, Row, SqliteConnection, SqlitePool};
use thiserror::Error;

/// 读连接池最大连接数。
pub const READ_POOL_MAX_CONNECTIONS: u32 = 8;
/// 写连接池最大连接数（严格单连接）。
pub const WRITE_POOL_MAX_CONNECTIONS: u32 = 1;
/// 获取连接的最大等待时间（秒）。
pub const ACQUIRE_TIMEOUT_SECS: u64 = 10;
/// `busy_timeout` 毫秒数。
pub const BUSY_TIMEOUT_MILLIS: u64 = 5000;

/// 存储层错误。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DbError {
    #[error("数据库驱动错误：{0}")]
    Sqlx(String),
    #[error("记录不存在")]
    NotFound,
    #[error("乐观锁版本冲突")]
    VersionConflict,
    #[error("数据库迁移失败：{0}")]
    Migrate(String),
    #[error("数据库目录 I/O 错误：{0}")]
    Io(String),
}

impl From<sqlx::Error> for DbError {
    fn from(err: sqlx::Error) -> Self {
        DbError::Sqlx(err.to_string())
    }
}

type WriteFuture<'c, T> = Pin<Box<dyn Future<Output = Result<T, DbError>> + Send + 'c>>;

/// 管理员配置（单行记录）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminConfig {
    pub password_hash: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl<'r> FromRow<'r, SqliteRow> for AdminConfig {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            password_hash: row.try_get("password_hash")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }
}

/// 账号记录（敏感列均为密文）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub id: i64,
    pub twitch_user_id: Option<String>,
    pub login: String,
    pub display_name: Option<String>,
    pub enabled: bool,
    pub proxy_url_enc: Option<String>,
    pub auth_token_enc: Option<String>,
    pub integrity_token_enc: Option<String>,
    pub integrity_expires_at: Option<i64>,
    pub cookies_enc: Option<String>,
    pub priority_games_json: Option<String>,
    pub version: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

impl<'r> FromRow<'r, SqliteRow> for Account {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        let enabled_raw: i64 = row.try_get("enabled")?;
        Ok(Self {
            id: row.try_get("id")?,
            twitch_user_id: row.try_get("twitch_user_id")?,
            login: row.try_get("login")?,
            display_name: row.try_get("display_name")?,
            enabled: enabled_raw != 0,
            proxy_url_enc: row.try_get("proxy_url_enc")?,
            auth_token_enc: row.try_get("auth_token_enc")?,
            integrity_token_enc: row.try_get("integrity_token_enc")?,
            integrity_expires_at: row.try_get("integrity_expires_at")?,
            cookies_enc: row.try_get("cookies_enc")?,
            priority_games_json: row.try_get("priority_games_json")?,
            version: row.try_get("version")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }
}

/// 新建账号入参。
#[derive(Debug, Clone, Default)]
pub struct NewAccount {
    pub twitch_user_id: Option<String>,
    pub login: String,
    pub display_name: Option<String>,
    pub enabled: bool,
}

/// 乐观锁更新入参：`expected_version` 必须与库内当前版本一致。
#[derive(Debug, Clone)]
pub struct AccountUpdate {
    pub expected_version: i64,
    pub twitch_user_id: Option<String>,
    pub login: String,
    pub display_name: Option<String>,
    pub enabled: bool,
}

/// 审计日志条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditLogEntry {
    pub id: i64,
    pub session_id: Option<String>,
    pub operator_label: Option<String>,
    pub action: String,
    pub target_id: Option<String>,
    pub detail: Option<String>,
    pub created_at: i64,
}

impl<'r> FromRow<'r, SqliteRow> for AuditLogEntry {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            session_id: row.try_get("session_id")?,
            operator_label: row.try_get("operator_label")?,
            action: row.try_get("action")?,
            target_id: row.try_get("target_id")?,
            detail: row.try_get("detail")?,
            created_at: row.try_get("created_at")?,
        })
    }
}

/// 写入审计日志入参。
#[derive(Debug, Clone)]
pub struct NewAuditLog {
    pub session_id: Option<String>,
    pub operator_label: Option<String>,
    pub action: String,
    pub target_id: Option<String>,
    pub detail: Option<String>,
}

/// 读写分离双连接池封装。
#[derive(Clone)]
pub struct Database {
    read_pool: SqlitePool,
    write_pool: SqlitePool,
    path: PathBuf,
}

fn connect_options(path: &Path) -> SqliteConnectOptions {
    SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MILLIS))
        .foreign_keys(true)
}

async fn fetch_account_by_id(
    conn: &mut SqliteConnection,
    id: i64,
) -> Result<Option<Account>, DbError> {
    let account = sqlx::query_as::<_, Account>(
        "SELECT id, twitch_user_id, login, display_name, enabled, proxy_url_enc, auth_token_enc, integrity_token_enc, integrity_expires_at, cookies_enc, priority_games_json, version, created_at, updated_at FROM accounts WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(account)
}

impl Database {
    /// 打开（必要时创建）数据库文件，初始化双连接池并执行迁移。
    pub async fn open(path: impl AsRef<Path>) -> Result<Self, DbError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|err| DbError::Io(err.to_string()))?;
            }
        }
        let read_pool = SqlitePoolOptions::new()
            .max_connections(READ_POOL_MAX_CONNECTIONS)
            .acquire_timeout(Duration::from_secs(ACQUIRE_TIMEOUT_SECS))
            .connect_with(connect_options(&path))
            .await?;
        let write_pool = SqlitePoolOptions::new()
            .max_connections(WRITE_POOL_MAX_CONNECTIONS)
            .acquire_timeout(Duration::from_secs(ACQUIRE_TIMEOUT_SECS))
            .connect_with(connect_options(&path))
            .await?;
        let database = Self {
            read_pool,
            write_pool,
            path,
        };
        database.run_migrations().await?;
        Ok(database)
    }

    /// 在写池上执行全部迁入脚本（重复执行幂等）。
    pub async fn run_migrations(&self) -> Result<(), DbError> {
        sqlx::migrate!("./migrations")
            .run(&self.write_pool)
            .await
            .map_err(|err| DbError::Migrate(err.to_string()))
    }

    /// 只读连接池访问器（供只读查询与诊断）。
    pub fn read_pool(&self) -> &SqlitePool {
        &self.read_pool
    }

    /// 写入连接池访问器。
    pub fn write_pool(&self) -> &SqlitePool {
        &self.write_pool
    }

    /// 数据库文件路径。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 在写池单连接上显式开启 `BEGIN IMMEDIATE` 事务：成功提交、失败回滚。
    pub async fn with_write_tx<T, F>(&self, action: F) -> Result<T, DbError>
    where
        T: Send + 'static,
        F: for<'c> FnOnce(&'c mut SqliteConnection) -> WriteFuture<'c, T>,
    {
        let mut conn = self.write_pool.acquire().await?;
        sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;
        let outcome = match action(&mut *conn).await {
            Ok(value) => match sqlx::query("COMMIT").execute(&mut *conn).await {
                Ok(_) => Ok(value),
                Err(err) => {
                    let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                    Err(DbError::from(err))
                }
            },
            Err(err) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                Err(err)
            }
        };
        drop(conn);
        outcome
    }

    /// 读取管理员配置（尚未初始化时返回 `None`）。
    pub async fn get_admin_config(&self) -> Result<Option<AdminConfig>, DbError> {
        let config = sqlx::query_as::<_, AdminConfig>(
            "SELECT password_hash, created_at, updated_at FROM admin_config WHERE id = 1",
        )
        .fetch_optional(&self.read_pool)
        .await?;
        Ok(config)
    }

    /// 写入或更新管理员口令哈希（单行 upsert，保留首次 `created_at`）。
    pub async fn upsert_admin_password_hash(
        &self,
        password_hash: &str,
        now: i64,
    ) -> Result<AdminConfig, DbError> {
        let password_hash = password_hash.to_string();
        self.with_write_tx(move |conn| {
            Box::pin(async move {
                sqlx::query(
                    "INSERT INTO admin_config (id, password_hash, created_at, updated_at) VALUES (1, ?, ?, ?) \
                     ON CONFLICT(id) DO UPDATE SET password_hash = excluded.password_hash, updated_at = excluded.updated_at",
                )
                .bind(&password_hash)
                .bind(now)
                .bind(now)
                .execute(&mut *conn)
                .await?;
                let config = sqlx::query_as::<_, AdminConfig>(
                    "SELECT password_hash, created_at, updated_at FROM admin_config WHERE id = 1",
                )
                .fetch_one(&mut *conn)
                .await?;
                Ok(config)
            })
        })
        .await
    }

    /// 创建账号（初始版本号固定为 1）。
    pub async fn create_account(
        &self,
        new_account: NewAccount,
        now: i64,
    ) -> Result<Account, DbError> {
        self.with_write_tx(move |conn| {
            Box::pin(async move {
                let result = sqlx::query(
                    "INSERT INTO accounts (twitch_user_id, login, display_name, enabled, version, created_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, ?)",
                )
                .bind(new_account.twitch_user_id.as_deref())
                .bind(&new_account.login)
                .bind(new_account.display_name.as_deref())
                .bind(i64::from(new_account.enabled))
                .bind(now)
                .bind(now)
                .execute(&mut *conn)
                .await?;
                let id = result.last_insert_rowid();
                fetch_account_by_id(&mut *conn, id)
                    .await?
                    .ok_or(DbError::NotFound)
            })
        })
        .await
    }

    /// 按 ID 读取账号（走只读连接池）。
    pub async fn get_account(&self, id: i64) -> Result<Option<Account>, DbError> {
        let account = sqlx::query_as::<_, Account>(
            "SELECT id, twitch_user_id, login, display_name, enabled, proxy_url_enc, auth_token_enc, integrity_token_enc, integrity_expires_at, cookies_enc, priority_games_json, version, created_at, updated_at FROM accounts WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(&self.read_pool)
        .await?;
        Ok(account)
    }

    /// 乐观锁更新账号：`rows_affected == 0` 时区分 `NotFound` 与 `VersionConflict`。
    pub async fn update_account_optimistic(
        &self,
        id: i64,
        update: AccountUpdate,
        now: i64,
    ) -> Result<Account, DbError> {
        self.with_write_tx(move |conn| {
            Box::pin(async move {
                let result = sqlx::query(
                    "UPDATE accounts SET twitch_user_id = ?, login = ?, display_name = ?, enabled = ?, version = version + 1, updated_at = ? WHERE id = ? AND version = ?",
                )
                .bind(update.twitch_user_id.as_deref())
                .bind(&update.login)
                .bind(update.display_name.as_deref())
                .bind(i64::from(update.enabled))
                .bind(now)
                .bind(id)
                .bind(update.expected_version)
                .execute(&mut *conn)
                .await?;
                if result.rows_affected() == 0 {
                    let existing =
                        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM accounts WHERE id = ?")
                            .bind(id)
                            .fetch_one(&mut *conn)
                            .await?;
                    if existing == 0 {
                        return Err(DbError::NotFound);
                    }
                    return Err(DbError::VersionConflict);
                }
                fetch_account_by_id(&mut *conn, id)
                    .await?
                    .ok_or(DbError::NotFound)
            })
        })
        .await
    }

    /// 删除账号，记录不存在时返回 `NotFound`。
    pub async fn delete_account(&self, id: i64) -> Result<(), DbError> {
        self.with_write_tx(move |conn| {
            Box::pin(async move {
                let result = sqlx::query("DELETE FROM accounts WHERE id = ?")
                    .bind(id)
                    .execute(&mut *conn)
                    .await?;
                if result.rows_affected() == 0 {
                    return Err(DbError::NotFound);
                }
                Ok(())
            })
        })
        .await
    }

    /// 更新账号登录凭据密文并自增版本号；`None` 字段保持原值。
    pub async fn update_account_credentials(
        &self,
        id: i64,
        update: AccountCredentialsUpdate,
        now: i64,
    ) -> Result<Account, DbError> {
        self.with_write_tx(move |conn| {
            Box::pin(async move {
                let result = sqlx::query(
                    "UPDATE accounts SET auth_token_enc = COALESCE(?, auth_token_enc), integrity_token_enc = COALESCE(?, integrity_token_enc), integrity_expires_at = COALESCE(?, integrity_expires_at), cookies_enc = COALESCE(?, cookies_enc), twitch_user_id = COALESCE(?, twitch_user_id), login = COALESCE(?, login), version = version + 1, updated_at = ? WHERE id = ?",
                )
                .bind(update.auth_token_enc.as_deref())
                .bind(update.integrity_token_enc.as_deref())
                .bind(update.integrity_expires_at)
                .bind(update.cookies_enc.as_deref())
                .bind(update.twitch_user_id.as_deref())
                .bind(update.login.as_deref())
                .bind(now)
                .bind(id)
                .execute(&mut *conn)
                .await?;
                if result.rows_affected() == 0 {
                    return Err(DbError::NotFound);
                }
                fetch_account_by_id(&mut *conn, id)
                    .await?
                    .ok_or(DbError::NotFound)
            })
        })
        .await
    }

    /// 写入一次性 Helper 口令哈希（仅存摘要，不存明文）。
    pub async fn create_helper_nonce(
        &self,
        nonce_hash: &str,
        account_id: i64,
        expires_at: i64,
    ) -> Result<(), DbError> {
        let nonce_hash = nonce_hash.to_string();
        self.with_write_tx(move |conn| {
            Box::pin(async move {
                sqlx::query(
                    "INSERT INTO helper_nonces (nonce_hash, account_id, expires_at, used_at) VALUES (?, ?, ?, NULL)",
                )
                .bind(&nonce_hash)
                .bind(account_id)
                .bind(expires_at)
                .execute(&mut *conn)
                .await?;
                Ok(())
            })
        })
        .await
    }

    /// 原子消费一次性 Helper 口令：仅当未使用且未过期时写入 `used_at` 并返回记录。
    pub async fn consume_helper_nonce(
        &self,
        nonce_hash: &str,
        now: i64,
    ) -> Result<Option<HelperNonceRecord>, DbError> {
        let nonce_hash = nonce_hash.to_string();
        self.with_write_tx(move |conn| {
            Box::pin(async move {
                let result = sqlx::query(
                    "UPDATE helper_nonces SET used_at = ? WHERE nonce_hash = ? AND used_at IS NULL AND expires_at > ?",
                )
                .bind(now)
                .bind(&nonce_hash)
                .bind(now)
                .execute(&mut *conn)
                .await?;
                if result.rows_affected() == 0 {
                    return Ok(None);
                }
                let record = sqlx::query_as::<_, HelperNonceRecord>(
                    "SELECT nonce_hash, account_id, expires_at, used_at FROM helper_nonces WHERE nonce_hash = ?",
                )
                .bind(&nonce_hash)
                .fetch_one(&mut *conn)
                .await?;
                Ok(Some(record))
            })
        })
        .await
    }

    /// 幂等记录掉宝领奖：首次写入返回 `Ok(true)`，重复记录返回 `Ok(false)`。
    pub async fn record_drop_claim(
        &self,
        account_id: i64,
        campaign_id: &str,
        benefit_id: &str,
        game_name: Option<&str>,
        drop_name: Option<&str>,
        now: i64,
    ) -> Result<bool, DbError> {
        let campaign_id = campaign_id.to_string();
        let benefit_id = benefit_id.to_string();
        let game_name = game_name.map(|value| value.to_string());
        let drop_name = drop_name.map(|value| value.to_string());
        self.with_write_tx(move |conn| {
            Box::pin(async move {
                let result = sqlx::query(
                    "INSERT OR IGNORE INTO drop_claims (account_id, campaign_id, benefit_id, game_name, drop_name, claimed_at) VALUES (?, ?, ?, ?, ?, ?)",
                )
                .bind(account_id)
                .bind(&campaign_id)
                .bind(&benefit_id)
                .bind(game_name.as_deref())
                .bind(drop_name.as_deref())
                .bind(now)
                .execute(&mut *conn)
                .await?;
                Ok(result.rows_affected() > 0)
            })
        })
        .await
    }

    /// 分页读取领奖记录（按 ID 倒序），可按账号过滤。
    pub async fn list_drop_claims(
        &self,
        account_id: Option<i64>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<DropClaimRecord>, DbError> {
        let records = match account_id {
            Some(account_id) => {
                sqlx::query_as::<_, DropClaimRecord>(
                    "SELECT id, account_id, campaign_id, benefit_id, game_name, drop_name, claimed_at FROM drop_claims WHERE account_id = ? ORDER BY id DESC LIMIT ? OFFSET ?",
                )
                .bind(account_id)
                .bind(limit)
                .bind(offset)
                .fetch_all(&self.read_pool)
                .await?
            }
            None => {
                sqlx::query_as::<_, DropClaimRecord>(
                    "SELECT id, account_id, campaign_id, benefit_id, game_name, drop_name, claimed_at FROM drop_claims ORDER BY id DESC LIMIT ? OFFSET ?",
                )
                .bind(limit)
                .bind(offset)
                .fetch_all(&self.read_pool)
                .await?
            }
        };
        Ok(records)
    }

    /// 写入一条审计日志并返回自增 ID。
    pub async fn insert_audit_log(&self, entry: NewAuditLog, now: i64) -> Result<i64, DbError> {
        self.with_write_tx(move |conn| {
            Box::pin(async move {
                let result = sqlx::query(
                    "INSERT INTO audit_logs (session_id, operator_label, action, target_id, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                )
                .bind(entry.session_id.as_deref())
                .bind(entry.operator_label.as_deref())
                .bind(&entry.action)
                .bind(entry.target_id.as_deref())
                .bind(entry.detail.as_deref())
                .bind(now)
                .execute(&mut *conn)
                .await?;
                Ok(result.last_insert_rowid())
            })
        })
        .await
    }

    /// 按 ID 倒序分页读取审计日志。
    pub async fn list_audit_logs(
        &self,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<AuditLogEntry>, DbError> {
        let entries = sqlx::query_as::<_, AuditLogEntry>(
            "SELECT id, session_id, operator_label, action, target_id, detail, created_at FROM audit_logs ORDER BY id DESC LIMIT ? OFFSET ?",
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.read_pool)
        .await?;
        Ok(entries)
    }

    /// 统计审计日志总数。
    pub async fn count_audit_logs(&self) -> Result<i64, DbError> {
        let count = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM audit_logs")
            .fetch_one(&self.read_pool)
            .await?;
        Ok(count)
    }

    /// 列出全部账号（按 ID 升序，走只读连接池）。
    pub async fn list_accounts(&self) -> Result<Vec<Account>, DbError> {
        let accounts = sqlx::query_as::<_, Account>(
            "SELECT id, twitch_user_id, login, display_name, enabled, proxy_url_enc, auth_token_enc, integrity_token_enc, integrity_expires_at, cookies_enc, priority_games_json, version, created_at, updated_at FROM accounts ORDER BY id ASC",
        )
        .fetch_all(&self.read_pool)
        .await?;
        Ok(accounts)
    }

    /// 创建账号并写入加密代理与优先级游戏字段（初始版本号固定为 1）。
    pub async fn create_account_with_secrets(
        &self,
        new_account: NewAccount,
        secrets: NewAccountSecrets,
        now: i64,
    ) -> Result<Account, DbError> {
        self.with_write_tx(move |conn| {
            Box::pin(async move {
                let result = sqlx::query(
                    "INSERT INTO accounts (twitch_user_id, login, display_name, enabled, proxy_url_enc, priority_games_json, version, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)",
                )
                .bind(new_account.twitch_user_id.as_deref())
                .bind(&new_account.login)
                .bind(new_account.display_name.as_deref())
                .bind(i64::from(new_account.enabled))
                .bind(secrets.proxy_url_enc.as_deref())
                .bind(secrets.priority_games_json.as_deref())
                .bind(now)
                .bind(now)
                .execute(&mut *conn)
                .await?;
                let id = result.last_insert_rowid();
                fetch_account_by_id(&mut *conn, id)
                    .await?
                    .ok_or(DbError::NotFound)
            })
        })
        .await
    }

    /// 乐观锁更新账号全部可变字段（含加密代理与优先级游戏）。
    pub async fn update_account_full(
        &self,
        id: i64,
        update: AccountUpdateFull,
        now: i64,
    ) -> Result<Account, DbError> {
        self.with_write_tx(move |conn| {
            Box::pin(async move {
                let result = sqlx::query(
                    "UPDATE accounts SET twitch_user_id = ?, login = ?, display_name = ?, enabled = ?, proxy_url_enc = ?, priority_games_json = ?, version = version + 1, updated_at = ? WHERE id = ? AND version = ?",
                )
                .bind(update.twitch_user_id.as_deref())
                .bind(&update.login)
                .bind(update.display_name.as_deref())
                .bind(i64::from(update.enabled))
                .bind(update.proxy_url_enc.as_deref())
                .bind(update.priority_games_json.as_deref())
                .bind(now)
                .bind(id)
                .bind(update.expected_version)
                .execute(&mut *conn)
                .await?;
                if result.rows_affected() == 0 {
                    let existing =
                        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM accounts WHERE id = ?")
                            .bind(id)
                            .fetch_one(&mut *conn)
                            .await?;
                    if existing == 0 {
                        return Err(DbError::NotFound);
                    }
                    return Err(DbError::VersionConflict);
                }
                fetch_account_by_id(&mut *conn, id)
                    .await?
                    .ok_or(DbError::NotFound)
            })
        })
        .await
    }

    /// 带版本号校验的账号删除：`rows_affected == 0` 时区分 `NotFound` 与 `VersionConflict`。
    pub async fn delete_account_versioned(
        &self,
        id: i64,
        expected_version: i64,
    ) -> Result<(), DbError> {
        self.with_write_tx(move |conn| {
            Box::pin(async move {
                let result = sqlx::query("DELETE FROM accounts WHERE id = ? AND version = ?")
                    .bind(id)
                    .bind(expected_version)
                    .execute(&mut *conn)
                    .await?;
                if result.rows_affected() == 0 {
                    let existing =
                        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM accounts WHERE id = ?")
                            .bind(id)
                            .fetch_one(&mut *conn)
                            .await?;
                    if existing == 0 {
                        return Err(DbError::NotFound);
                    }
                    return Err(DbError::VersionConflict);
                }
                Ok(())
            })
        })
        .await
    }

    /// 写入一条管理员会话记录。
    pub async fn create_admin_session(
        &self,
        session: NewAdminSession,
        now: i64,
    ) -> Result<AdminSessionRecord, DbError> {
        self.with_write_tx(move |conn| {
            Box::pin(async move {
                sqlx::query(
                    "INSERT INTO admin_sessions (id, token_hash, operator_label, remote_ip, user_agent, created_at, last_seen_at, expires_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)",
                )
                .bind(&session.id)
                .bind(&session.token_hash)
                .bind(session.operator_label.as_deref())
                .bind(session.remote_ip.as_deref())
                .bind(session.user_agent.as_deref())
                .bind(now)
                .bind(now)
                .bind(session.expires_at)
                .execute(&mut *conn)
                .await?;
                let record = sqlx::query_as::<_, AdminSessionRecord>(
                    "SELECT id, token_hash, operator_label, remote_ip, user_agent, created_at, last_seen_at, expires_at, revoked_at FROM admin_sessions WHERE id = ?",
                )
                .bind(&session.id)
                .fetch_one(&mut *conn)
                .await?;
                Ok(record)
            })
        })
        .await
    }

    /// 按令牌哈希查询仍然有效的管理员会话（未撤销且未过期）。
    pub async fn get_active_admin_session_by_hash(
        &self,
        token_hash: &str,
        now: i64,
    ) -> Result<Option<AdminSessionRecord>, DbError> {
        let record = sqlx::query_as::<_, AdminSessionRecord>(
            "SELECT id, token_hash, operator_label, remote_ip, user_agent, created_at, last_seen_at, expires_at, revoked_at FROM admin_sessions WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ?",
        )
        .bind(token_hash)
        .bind(now)
        .fetch_optional(&self.read_pool)
        .await?;
        Ok(record)
    }

    /// 刷新会话最近活跃时间。
    pub async fn touch_admin_session(&self, id: &str, now: i64) -> Result<(), DbError> {
        let id = id.to_string();
        self.with_write_tx(move |conn| {
            Box::pin(async move {
                sqlx::query(
                    "UPDATE admin_sessions SET last_seen_at = ? WHERE id = ? AND revoked_at IS NULL",
                )
                .bind(now)
                .bind(&id)
                .execute(&mut *conn)
                .await?;
                Ok(())
            })
        })
        .await
    }

    /// 列出全部有效管理员会话（未撤销且未过期）。
    pub async fn list_active_admin_sessions(
        &self,
        now: i64,
    ) -> Result<Vec<AdminSessionRecord>, DbError> {
        let records = sqlx::query_as::<_, AdminSessionRecord>(
            "SELECT id, token_hash, operator_label, remote_ip, user_agent, created_at, last_seen_at, expires_at, revoked_at FROM admin_sessions WHERE revoked_at IS NULL AND expires_at > ? ORDER BY created_at DESC",
        )
        .bind(now)
        .fetch_all(&self.read_pool)
        .await?;
        Ok(records)
    }

    /// 撤销单个管理员会话，会话不存在或已撤销时返回 `false`。
    pub async fn revoke_admin_session(&self, id: &str, now: i64) -> Result<bool, DbError> {
        let id = id.to_string();
        self.with_write_tx(move |conn| {
            Box::pin(async move {
                let result = sqlx::query(
                    "UPDATE admin_sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                )
                .bind(now)
                .bind(&id)
                .execute(&mut *conn)
                .await?;
                Ok(result.rows_affected() > 0)
            })
        })
        .await
    }

    /// 撤销全部未撤销的管理员会话，返回受影响行数。
    pub async fn revoke_all_admin_sessions(&self, now: i64) -> Result<u64, DbError> {
        self.with_write_tx(move |conn| {
            Box::pin(async move {
                let result = sqlx::query(
                    "UPDATE admin_sessions SET revoked_at = ? WHERE revoked_at IS NULL",
                )
                .bind(now)
                .execute(&mut *conn)
                .await?;
                Ok(result.rows_affected())
            })
        })
        .await
    }
}

/// 新建账号时的加密附加字段。
#[derive(Debug, Clone, Default)]
pub struct NewAccountSecrets {
    pub proxy_url_enc: Option<String>,
    pub priority_games_json: Option<String>,
}

/// 账号全字段乐观锁更新入参。
#[derive(Debug, Clone)]
pub struct AccountUpdateFull {
    pub expected_version: i64,
    pub twitch_user_id: Option<String>,
    pub login: String,
    pub display_name: Option<String>,
    pub enabled: bool,
    pub proxy_url_enc: Option<String>,
    pub priority_games_json: Option<String>,
}

/// 管理员会话记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminSessionRecord {
    pub id: String,
    pub token_hash: String,
    pub operator_label: Option<String>,
    pub remote_ip: Option<String>,
    pub user_agent: Option<String>,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
}

impl<'r> FromRow<'r, SqliteRow> for AdminSessionRecord {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            token_hash: row.try_get("token_hash")?,
            operator_label: row.try_get("operator_label")?,
            remote_ip: row.try_get("remote_ip")?,
            user_agent: row.try_get("user_agent")?,
            created_at: row.try_get("created_at")?,
            last_seen_at: row.try_get("last_seen_at")?,
            expires_at: row.try_get("expires_at")?,
            revoked_at: row.try_get("revoked_at")?,
        })
    }
}

/// 账号登录凭据更新入参：全部字段可选，`None` 表示保持原值。
#[derive(Debug, Clone, Default)]
pub struct AccountCredentialsUpdate {
    pub auth_token_enc: Option<String>,
    pub integrity_token_enc: Option<String>,
    pub integrity_expires_at: Option<i64>,
    pub cookies_enc: Option<String>,
    pub twitch_user_id: Option<String>,
    pub login: Option<String>,
}

/// 已消费的一次性 Helper 口令记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperNonceRecord {
    pub nonce_hash: String,
    pub account_id: i64,
    pub expires_at: i64,
    pub used_at: Option<i64>,
}

impl<'r> FromRow<'r, SqliteRow> for HelperNonceRecord {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            nonce_hash: row.try_get("nonce_hash")?,
            account_id: row.try_get("account_id")?,
            expires_at: row.try_get("expires_at")?,
            used_at: row.try_get("used_at")?,
        })
    }
}

/// 掉宝领奖记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DropClaimRecord {
    pub id: i64,
    pub account_id: i64,
    pub campaign_id: String,
    pub benefit_id: String,
    pub game_name: Option<String>,
    pub drop_name: Option<String>,
    pub claimed_at: i64,
}

impl<'r> FromRow<'r, SqliteRow> for DropClaimRecord {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            account_id: row.try_get("account_id")?,
            campaign_id: row.try_get("campaign_id")?,
            benefit_id: row.try_get("benefit_id")?,
            game_name: row.try_get("game_name")?,
            drop_name: row.try_get("drop_name")?,
            claimed_at: row.try_get("claimed_at")?,
        })
    }
}

/// 新建管理员会话入参。
#[derive(Debug, Clone)]
pub struct NewAdminSession {
    pub id: String,
    pub token_hash: String,
    pub operator_label: Option<String>,
    pub remote_ip: Option<String>,
    pub user_agent: Option<String>,
    pub expires_at: i64,
}
