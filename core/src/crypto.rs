//! 凭据加解密、口令哈希、令牌摘要与恒定时间比对。
//! 说明：主密钥封装在 `Zeroizing` 中，离开作用域自动清零；错误信息绝不包含明文。

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::password_hash::rand_core::{OsRng, RngCore};
use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use base64::Engine;
use secrecy::SecretString;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

/// 密文版本前缀。
pub const CIPHERTEXT_PREFIX: &str = "v1:";
/// AES-GCM Nonce 字节数（96-bit）。
pub const NONCE_LEN: usize = 12;
/// 随机令牌原始字节数。
pub const TOKEN_BYTES: usize = 32;

/// 密码学操作错误。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    #[error("密文格式非法：缺少版本前缀或 Base64 解码失败")]
    InvalidFormat,
    #[error("密文长度不足")]
    InvalidLength,
    #[error("密文认证失败：数据可能被篡改或密钥不匹配")]
    DecryptFailed,
    #[error("加密失败")]
    EncryptFailed,
    #[error("口令哈希生成失败")]
    HashFailed,
    #[error("口令哈希格式非法")]
    InvalidPhc,
    #[error("明文不是合法的 UTF-8 字符串")]
    InvalidUtf8,
    #[error("密码学安全随机数生成失败")]
    RandomFailed,
}

/// AES-256-GCM 加解密封装，持有 32 字节主密钥并在析构时清零。
pub struct CryptoBox {
    key: Zeroizing<[u8; 32]>,
}

impl CryptoBox {
    /// 以原始 32 字节主密钥构造。
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            key: Zeroizing::new(key),
        }
    }

    /// 以已封装的主密钥构造。
    pub fn from_zeroizing(key: Zeroizing<[u8; 32]>) -> Self {
        Self { key }
    }

    fn cipher(&self) -> Result<Aes256Gcm, CryptoError> {
        Aes256Gcm::new_from_slice(&self.key[..]).map_err(|_| CryptoError::EncryptFailed)
    }

    /// 加密任意字节串，输出 `v1:<base64(nonce || ciphertext)>`。
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<String, CryptoError> {
        let cipher = self.cipher()?;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext)
            .map_err(|_| CryptoError::EncryptFailed)?;
        let mut blob = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ciphertext);
        Ok(format!(
            "{CIPHERTEXT_PREFIX}{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&blob)
        ))
    }

    /// 解密 `v1:<base64(nonce || ciphertext)>` 密文，认证失败返回明确错误。
    pub fn decrypt(&self, encoded: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let body = encoded
            .strip_prefix(CIPHERTEXT_PREFIX)
            .ok_or(CryptoError::InvalidFormat)?;
        let blob = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| CryptoError::InvalidFormat)?;
        if blob.len() <= NONCE_LEN {
            return Err(CryptoError::InvalidLength);
        }
        let (nonce_bytes, ciphertext) = blob.split_at(NONCE_LEN);
        let cipher = self.cipher().map_err(|_| CryptoError::DecryptFailed)?;
        let nonce = Nonce::from_slice(nonce_bytes);
        let plaintext = cipher
            .decrypt(nonce, ciphertext)
            .map_err(|_| CryptoError::DecryptFailed)?;
        Ok(Zeroizing::new(plaintext))
    }

    /// 加密 UTF-8 字符串。
    pub fn encrypt_str(&self, plaintext: &str) -> Result<String, CryptoError> {
        self.encrypt(plaintext.as_bytes())
    }

    /// 解密为 UTF-8 字符串，结果自动清零。
    pub fn decrypt_str(&self, encoded: &str) -> Result<Zeroizing<String>, CryptoError> {
        let bytes = self.decrypt(encoded)?;
        let text = String::from_utf8(bytes.to_vec()).map_err(|_| CryptoError::InvalidUtf8)?;
        Ok(Zeroizing::new(text))
    }
}

/// 使用 Argon2id 生成口令哈希（PHC 字符串）。
pub fn hash_password(password: &str) -> Result<String, CryptoError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| CryptoError::HashFailed)
}

/// 使用 Argon2id 校验口令；PHC 格式非法返回错误，口令不匹配返回 `Ok(false)`。
pub fn verify_password(password: &str, phc_hash: &str) -> Result<bool, CryptoError> {
    let parsed = PasswordHash::new(phc_hash).map_err(|_| CryptoError::InvalidPhc)?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

/// 计算令牌的 blake3 十六进制摘要（用于 `admin_sessions.token_hash` 与 `helper_nonces.nonce_hash`）。
pub fn hash_token(token: &str) -> String {
    blake3::hash(token.as_bytes()).to_hex().to_string()
}

/// 基于 `subtle::ConstantTimeEq` 的恒定时间字节比较。
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.ct_eq(right).into()
}

/// 生成 32 字节密码学安全随机令牌，输出 URL-safe Base64 无填充字符串。
pub fn generate_random_token() -> Result<SecretString, CryptoError> {
    let mut bytes = [0u8; TOKEN_BYTES];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| CryptoError::RandomFailed)?;
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    Ok(SecretString::from(encoded))
}
