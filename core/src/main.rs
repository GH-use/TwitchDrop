#![forbid(unsafe_code)]
//! TwitchDrop 主服务入口：加载配置、初始化加密数据库并启动单端口 HTTP 服务。

use std::net::SocketAddr;

use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use twitchdrop_core::auth::{bootstrap_admin_password, BootstrapOutcome};
use twitchdrop_core::config::Config;
use twitchdrop_core::db::Database;
use twitchdrop_core::web::{build_router, AppState};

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
    if let Err(err) = run().await {
        tracing::error!(error = %err, "服务启动或运行失败");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let config = Config::from_env().map_err(|err| format!("配置加载失败：{err}"))?;
    let db_path = config.data_dir.join("twitchdrop.db");
    let db = Database::open(&db_path)
        .await
        .map_err(|err| format!("数据库初始化失败：{err}"))?;
    let outcome = bootstrap_admin_password(&db, &config)
        .await
        .map_err(|err| format!("管理员口令引导失败：{err}"))?;
    match outcome {
        BootstrapOutcome::Initialized => tracing::info!("已根据环境变量初始化管理员口令哈希"),
        BootstrapOutcome::Reset => {
            tracing::info!("已按 TWITCHDROP_RESET_ADMIN_PASSWORD 重置管理员口令并撤销全部旧会话");
        }
        BootstrapOutcome::Unchanged => tracing::info!("沿用已存在的管理员口令哈希"),
    }
    let bind_addr = config.bind;
    let base_path = config.base_path.clone();
    let state = AppState::from_config(db, &config);
    let miner = state.miner.clone();
    if let Err(err) = miner.start_enabled_accounts().await {
        tracing::warn!(error = %err, "启动已启用账号调度失败");
    }
    let app = build_router(state);
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|err| format!("端口监听失败（{bind_addr}）：{err}"))?;
    tracing::info!(bind = %bind_addr, base_path = %base_path, "twitchdrop-core HTTP 服务已启动");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(|err| format!("HTTP 服务异常退出：{err}"))?;
    miner.shutdown().await;
    tracing::info!("HTTP 服务已优雅停机");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            signal.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("收到停机信号，正在优雅停机");
}
