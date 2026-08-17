use std::{net::SocketAddr, path::PathBuf, sync::Arc};

use anyhow::Result;
use clap::{Parser, Subcommand};
use obop::{
    app::{self, AppState},
    config::Config,
    crypto, db, onebot,
};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "obop", version, about = "OneBot OIDC Provider")]
struct Cli {
    #[arg(short, long, default_value = "config.toml", global = true)]
    config: PathBuf,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    Serve,
    MigrateStatus,
    KeyRotate,
    KeyRetire,
    DbCheck,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .json()
        .init();

    let cli = Cli::parse();
    let config = Config::load(&cli.config)?;

    match cli.command.unwrap_or(Command::Serve) {
        Command::MigrateStatus => {
            let db = db::connect_existing(
                &config.storage.database_path,
                config.storage.busy_timeout_ms,
            )
            .await?;
            db::require_schema_ready(&db).await?;
            println!(
                "数据库迁移已就绪（schema v{}）：{}",
                db::LATEST_SCHEMA_VERSION,
                config.storage.database_path.display()
            );
            Ok(())
        }
        Command::KeyRotate => {
            let db = db::connect_existing(
                &config.storage.database_path,
                config.storage.busy_timeout_ms,
            )
            .await?;
            db::require_schema_ready(&db).await?;
            let safety_window = config
                .oidc
                .access_token_ttl_seconds
                .max(config.oidc.id_token_ttl_seconds)
                .saturating_add(60);
            let kid = crypto::rotate_signing_key(&db, safety_window).await?;
            println!(
                "已创建新的 active 签名密钥：{kid}；旧密钥最早可在 {safety_window} 秒后退休，请重启服务加载新密钥。"
            );
            Ok(())
        }
        Command::KeyRetire => {
            let db = db::connect_existing(
                &config.storage.database_path,
                config.storage.busy_timeout_ms,
            )
            .await?;
            db::require_schema_ready(&db).await?;
            let count = crypto::retire_eligible_signing_keys(&db).await?;
            println!("已退休 {count} 个超过安全窗口的签名密钥；请重启服务刷新 JWKS。");
            Ok(())
        }
        Command::DbCheck => {
            let db = db::connect_existing(
                &config.storage.database_path,
                config.storage.busy_timeout_ms,
            )
            .await?;
            use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
            let result = db
                .query_one(Statement::from_string(
                    DatabaseBackend::Sqlite,
                    "PRAGMA integrity_check".to_owned(),
                ))
                .await?
                .and_then(|row| row.try_get::<String>("", "integrity_check").ok())
                .unwrap_or_default();
            if result != "ok" {
                anyhow::bail!("SQLite integrity_check 失败：{result}");
            }
            println!("SQLite integrity_check: ok");
            Ok(())
        }
        Command::Serve => {
            let db = db::connect_and_migrate(
                &config.storage.database_path,
                config.storage.busy_timeout_ms,
            )
            .await?;
            let keys = crypto::KeyMaterial::load_or_create(&db).await?;
            serve(config, db, keys).await
        }
    }
}

async fn serve(
    config: Config,
    db: sea_orm::DatabaseConnection,
    keys: crypto::KeyMaterial,
) -> Result<()> {
    let bind: SocketAddr = config.server.bind.parse()?;
    let (auth_events, _) = tokio::sync::broadcast::channel(128);
    let state = AppState {
        config: Arc::new(config),
        db,
        keys: Arc::new(keys),
        onebot: onebot::OneBotHub::default(),
        auth_events,
    };
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(%bind, "obop 正在监听");
    axum::serve(listener, app::router(state))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c().await.expect("无法监听 Ctrl-C");
    };
    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("无法监听 SIGTERM")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("收到关闭信号");
}
