-- TwitchDrop 初始数据库结构（Phase 1）
-- 说明：所有时间字段统一为 Unix 秒级时间戳；敏感字段一律以密文列（*_enc）落盘。

CREATE TABLE IF NOT EXISTS admin_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    password_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_sessions (
    id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    operator_label TEXT,
    remote_ip TEXT,
    user_agent TEXT,
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires_at ON admin_sessions (expires_at);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_last_seen_at ON admin_sessions (last_seen_at);

CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    twitch_user_id TEXT,
    login TEXT NOT NULL,
    display_name TEXT,
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    proxy_url_enc TEXT,
    auth_token_enc TEXT,
    integrity_token_enc TEXT,
    integrity_expires_at INTEGER,
    cookies_enc TEXT,
    priority_games_json TEXT,
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_login_unique ON accounts (login) WHERE login <> '';
CREATE INDEX IF NOT EXISTS idx_accounts_enabled ON accounts (enabled);
CREATE INDEX IF NOT EXISTS idx_accounts_integrity_expires_at ON accounts (integrity_expires_at);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT,
    operator_label TEXT,
    action TEXT NOT NULL,
    target_id TEXT,
    detail TEXT,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs (action);
CREATE INDEX IF NOT EXISTS idx_audit_logs_target_id ON audit_logs (target_id);

CREATE TABLE IF NOT EXISTS drop_claims (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    campaign_id TEXT NOT NULL,
    benefit_id TEXT NOT NULL,
    game_name TEXT,
    drop_name TEXT,
    claimed_at INTEGER NOT NULL,
    UNIQUE (account_id, campaign_id, benefit_id)
);

CREATE INDEX IF NOT EXISTS idx_drop_claims_account_id ON drop_claims (account_id);

CREATE TABLE IF NOT EXISTS helper_nonces (
    nonce_hash TEXT PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_helper_nonces_expires_at ON helper_nonces (expires_at);
CREATE INDEX IF NOT EXISTS idx_helper_nonces_account_id ON helper_nonces (account_id);
