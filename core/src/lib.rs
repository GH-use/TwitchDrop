#![forbid(unsafe_code)]
//! TwitchDrop 主服务核心库：配置解析、凭据加解密与 SQLite 读写分离存储层。

pub mod config;
pub mod crypto;
pub mod db;
