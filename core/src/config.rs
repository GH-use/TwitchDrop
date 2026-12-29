//! 环境变量配置解析与校验。
//! 说明：主密钥、管理员密码与内部共享密钥均封装在安全容器中，Debug 输出一律脱敏。

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;

use base64::Engine;
use secrecy::SecretString;
use thiserror::Error;
use zeroize::Zeroizing;

/// 默认监听地址。
pub const DEFAULT_BIND: &str = "0.0.0.0:8080";
/// 默认数据目录。
pub const DEFAULT_DATA_DIR: &str = "/data";
/// 默认浏览器侧车地址。
pub const DEFAULT_BROWSER_WORKER_URL: &str = "http://twitchdrop-browser:9090";
/// 主密钥原始字节长度。
pub const MASTER_KEY_LEN: usize = 32;

/// 配置解析错误：错误信息中绝不携带任何密钥或密码明文。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConfigError {
    #[error("监听地址格式非法：TWITCHDROP_BIND")]
    InvalidBind,
    #[error("路径前缀包含非法字符：TWITCHDROP_BASE_PATH")]
    InvalidBasePath,
    #[error("主密钥格式非法：TWITCHDROP_MASTER_KEY 需为 64 位 Hex 或 32 字节 Base64")]
    InvalidMasterKey,
    #[error("缺少必填环境变量：{0}")]
    MissingRequired(&'static str),
    #[error("布尔型环境变量 {name} 取值非法：{value}")]
    InvalidBool { name: &'static str, value: String },
}

/// 运行时配置。
pub struct Config {
    pub bind: SocketAddr,
    pub base_path: String,
    pub data_dir: PathBuf,
    pub master_key: Zeroizing<[u8; MASTER_KEY_LEN]>,
    pub admin_password: Option<SecretString>,
    pub reset_admin_password: bool,
    pub trust_proxy_headers: bool,
    pub cf_access_header: Option<String>,
    pub browser_worker_url: String,
    pub internal_secret: Option<SecretString>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("bind", &self.bind)
            .field("base_path", &self.base_path)
            .field("data_dir", &self.data_dir)
            .field("master_key", &"<已脱敏>")
            .field(
                "admin_password",
                &self.admin_password.as_ref().map(|_| "<已脱敏>"),
            )
            .field("reset_admin_password", &self.reset_admin_password)
            .field("trust_proxy_headers", &self.trust_proxy_headers)
            .field("cf_access_header", &self.cf_access_header)
            .field("browser_worker_url", &self.browser_worker_url)
            .field(
                "internal_secret",
                &self.internal_secret.as_ref().map(|_| "<已脱敏>"),
            )
            .finish()
    }
}

impl Config {
    /// 从进程环境变量加载配置。
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_source(|key| std::env::var(key).ok())
    }

    /// 从任意键值来源加载配置（便于单元测试注入）。
    pub fn from_source<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let get = |key: &str| -> Option<String> {
            lookup(key)
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
        };

        let bind_raw = get("TWITCHDROP_BIND").unwrap_or_else(|| DEFAULT_BIND.to_string());
        let bind: SocketAddr = bind_raw.parse().map_err(|_| ConfigError::InvalidBind)?;

        let base_path_raw = get("TWITCHDROP_BASE_PATH").unwrap_or_default();
        let base_path = normalize_base_path(&base_path_raw)?;

        let master_key_raw = Zeroizing::new(
            get("TWITCHDROP_MASTER_KEY")
                .ok_or(ConfigError::MissingRequired("TWITCHDROP_MASTER_KEY"))?,
        );
        let master_key = decode_master_key(master_key_raw.as_str())?;

        let data_dir = PathBuf::from(
            get("TWITCHDROP_DATA_DIR").unwrap_or_else(|| DEFAULT_DATA_DIR.to_string()),
        );
        let admin_password = get("TWITCHDROP_ADMIN_PASSWORD").map(SecretString::from);
        let reset_admin_password = parse_bool(
            "TWITCHDROP_RESET_ADMIN_PASSWORD",
            get("TWITCHDROP_RESET_ADMIN_PASSWORD"),
            false,
        )?;
        let trust_proxy_headers = parse_bool(
            "TWITCHDROP_TRUST_PROXY_HEADERS",
            get("TWITCHDROP_TRUST_PROXY_HEADERS"),
            false,
        )?;
        let cf_access_header = get("TWITCHDROP_CF_ACCESS_HEADER");
        let browser_worker_url = get("TWITCHDROP_BROWSER_WORKER_URL")
            .unwrap_or_else(|| DEFAULT_BROWSER_WORKER_URL.to_string());
        let internal_secret = get("TWITCHDROP_INTERNAL_SECRET").map(SecretString::from);

        Ok(Self {
            bind,
            base_path,
            data_dir,
            master_key,
            admin_password,
            reset_admin_password,
            trust_proxy_headers,
            cf_access_header,
            browser_worker_url,
            internal_secret,
        })
    }
}

/// 规范化路径前缀：空或 `/` 归一为 `""`，`admin/` 与 `/admin/` 归一为 `/admin`。
pub fn normalize_base_path(raw: &str) -> Result<String, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return Ok(String::new());
    }
    let mut segments: Vec<&str> = Vec::new();
    for segment in trimmed.trim_matches('/').split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ConfigError::InvalidBasePath);
        }
        if !segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(ConfigError::InvalidBasePath);
        }
        segments.push(segment);
    }
    if segments.is_empty() {
        return Ok(String::new());
    }
    Ok(format!("/{}", segments.join("/")))
}

/// 解析 32 字节主密钥：支持 64 位 Hex 或 32 字节标准 Base64。
pub fn decode_master_key(raw: &str) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::MissingRequired("TWITCHDROP_MASTER_KEY"));
    }
    let decoded: Vec<u8> =
        if trimmed.len() == MASTER_KEY_LEN * 2 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            hex::decode(trimmed).map_err(|_| ConfigError::InvalidMasterKey)?
        } else {
            base64::engine::general_purpose::STANDARD
                .decode(trimmed)
                .map_err(|_| ConfigError::InvalidMasterKey)?
        };
    let decoded = Zeroizing::new(decoded);
    if decoded.len() != MASTER_KEY_LEN {
        return Err(ConfigError::InvalidMasterKey);
    }
    let mut key = [0u8; MASTER_KEY_LEN];
    key.copy_from_slice(&decoded);
    Ok(Zeroizing::new(key))
}

fn parse_bool(
    name: &'static str,
    raw: Option<String>,
    default: bool,
) -> Result<bool, ConfigError> {
    match raw {
        None => Ok(default),
        Some(value) => match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            _ => Err(ConfigError::InvalidBool { name, value }),
        },
    }
}
