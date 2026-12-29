#![forbid(unsafe_code)]
//! TwitchDrop 主服务核心库：配置解析、凭据加解密、SQLite 读写分离存储层与管理端路由。

pub mod auth;
pub mod browser_client;
pub mod config;
pub mod crypto;
pub mod db;
pub mod diag;
pub mod miner;
pub mod twitch;
pub mod web;
