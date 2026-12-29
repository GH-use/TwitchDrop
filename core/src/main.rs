#![forbid(unsafe_code)]
//! TwitchDrop 主服务入口骨架。
//! 说明：Phase 1 仅初始化日志并加载配置以验证模块编译连通，HTTP 服务在后续阶段接入。

use tracing_subscriber::EnvFilter;

use twitchdrop_core::config::Config;
use twitchdrop_core::crypto::CryptoBox;

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

#[tokio::main]
async fn main() {
    init_tracing();
    match Config::from_env() {
        Ok(config) => {
            tracing::info!(
                bind = %config.bind,
                base_path = %config.base_path,
                data_dir = %config.data_dir.display(),
                "配置加载成功（敏感字段已脱敏）"
            );
            let _crypto = CryptoBox::from_zeroizing(config.master_key.clone());
            tracing::info!(
                "Phase 1 启动骨架就绪：配置与安全模块编译连通，HTTP 服务将在后续阶段接入。"
            );
        }
        Err(err) => {
            tracing::warn!(error = %err, "配置加载失败，请检查 TWITCHDROP_* 环境变量");
        }
    }
}
