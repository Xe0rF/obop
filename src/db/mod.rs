use std::{
    fs::{self, OpenOptions},
    path::Path,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use sea_orm::{
    ConnectOptions, ConnectionTrait, Database, DatabaseBackend, DatabaseConnection, Statement,
    TransactionTrait,
};

pub const LATEST_SCHEMA_VERSION: i64 = 9;

pub async fn connect_and_migrate(path: &Path, busy_timeout_ms: u64) -> Result<DatabaseConnection> {
    ensure_database_file(path)?;
    let db = connect(path, busy_timeout_ms, "rwc").await?;
    migrate(&db).await?;
    Ok(db)
}

pub async fn connect_existing(path: &Path, busy_timeout_ms: u64) -> Result<DatabaseConnection> {
    if !path.is_file() {
        bail!("数据库文件不存在：{}", path.display());
    }
    connect(path, busy_timeout_ms, "rw").await
}

pub async fn require_schema_ready(db: &DatabaseConnection) -> Result<()> {
    let table = db
        .query_one(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'"
                .to_owned(),
        ))
        .await?;
    if table.is_none() {
        bail!("数据库尚未初始化迁移");
    }
    let row = db
        .query_one(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT COUNT(*) AS count, COALESCE(MAX(version), 0) AS version FROM schema_migrations"
                .to_owned(),
        ))
        .await?
        .ok_or_else(|| anyhow::anyhow!("无法读取数据库迁移状态"))?;
    let count: i64 = row.try_get("", "count")?;
    let version: i64 = row.try_get("", "version")?;
    if count != LATEST_SCHEMA_VERSION || version != LATEST_SCHEMA_VERSION {
        bail!("数据库 schema 未就绪：当前最高版本 {version}，需要版本 {LATEST_SCHEMA_VERSION}");
    }
    Ok(())
}

async fn connect(path: &Path, busy_timeout_ms: u64, mode: &str) -> Result<DatabaseConnection> {
    let url = format!("sqlite://{}?mode={mode}", path.display());
    let mut options = ConnectOptions::new(url);
    options
        .max_connections(1)
        .min_connections(1)
        .connect_timeout(Duration::from_secs(5))
        .sqlx_logging(false);
    let db = Database::connect(options)
        .await
        .context("无法连接 SQLite")?;

    for pragma in [
        "PRAGMA foreign_keys = ON",
        "PRAGMA journal_mode = DELETE",
        &format!("PRAGMA busy_timeout = {busy_timeout_ms}"),
        "PRAGMA synchronous = FULL",
    ] {
        db.execute(Statement::from_string(
            DatabaseBackend::Sqlite,
            pragma.to_owned(),
        ))
        .await
        .with_context(|| format!("无法执行 SQLite pragma: {pragma}"))?;
    }
    Ok(db)
}

fn ensure_database_file(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("无法创建数据库目录 {}", parent.display()))?;
    if !path.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(path)
                .with_context(|| format!("无法创建数据库文件 {}", path.display()))?;
        }
        #[cfg(not(unix))]
        {
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(path)
                .with_context(|| format!("无法创建数据库文件 {}", path.display()))?;
        }
    }
    if !path.is_file() {
        bail!("database_path 必须是普通文件");
    }
    Ok(())
}

async fn migrate(db: &DatabaseConnection) -> Result<()> {
    db.execute(Statement::from_string(
        DatabaseBackend::Sqlite,
        "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)".to_owned(),
    ))
    .await?;
    let migrations = [
        (
            1_i64,
            r#"
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
        "#,
        ),
        (
            2,
            r#"
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY NOT NULL,
                subject TEXT NOT NULL UNIQUE,
                qq_lookup_hmac BLOB NOT NULL UNIQUE,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                disabled_at TEXT,
                deleted_at TEXT
            );
            CREATE TABLE IF NOT EXISTS onebot_identities (
                id TEXT PRIMARY KEY NOT NULL,
                protocol TEXT NOT NULL CHECK(protocol = 'onebot11'),
                qq_lookup_hmac BLOB NOT NULL UNIQUE,
                user_id TEXT NOT NULL REFERENCES users(id),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                deleted_at TEXT
            );
            CREATE TABLE IF NOT EXISTS signing_keys (
                kid TEXT PRIMARY KEY NOT NULL,
                algorithm TEXT NOT NULL,
                public_jwk TEXT NOT NULL,
                private_key BLOB NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('active', 'retiring', 'retired')),
                activated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                retired_at TEXT
            );
        "#,
        ),
        (
            3,
            r#"
            CREATE TABLE IF NOT EXISTS auth_transactions (
                id TEXT PRIMARY KEY NOT NULL,
                browser_binding_hmac BLOB NOT NULL,
                csrf_hmac BLOB NOT NULL,
                client_id TEXT NOT NULL,
                redirect_uri TEXT NOT NULL,
                scopes TEXT NOT NULL,
                state TEXT,
                nonce TEXT NOT NULL,
                code_challenge TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('pending_qq', 'identity_verified', 'consented', 'denied', 'expired')),
                expires_at TEXT NOT NULL,
                verified_at TEXT,
                consented_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_auth_transactions_expiry ON auth_transactions(expires_at);
            CREATE TABLE IF NOT EXISTS qq_challenges (
                id TEXT PRIMARY KEY NOT NULL,
                transaction_id TEXT NOT NULL UNIQUE REFERENCES auth_transactions(id),
                qq_lookup_hmac BLOB NOT NULL,
                bot_self_id TEXT NOT NULL,
                code_hmac BLOB NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL CHECK(status IN ('pending', 'consumed', 'expired', 'locked')),
                expires_at TEXT NOT NULL,
                consumed_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_qq_challenges_expiry ON qq_challenges(expires_at);
            CREATE TABLE IF NOT EXISTS consent_events (
                id TEXT PRIMARY KEY NOT NULL,
                transaction_id TEXT NOT NULL REFERENCES auth_transactions(id),
                decision TEXT NOT NULL CHECK(decision IN ('allow', 'deny')),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
        "#,
        ),
        (
            4,
            r#"
            CREATE TABLE IF NOT EXISTS authorization_codes (
                id TEXT PRIMARY KEY NOT NULL,
                code_hmac BLOB NOT NULL UNIQUE,
                transaction_id TEXT NOT NULL REFERENCES auth_transactions(id),
                user_id TEXT NOT NULL REFERENCES users(id),
                client_id TEXT NOT NULL,
                redirect_uri TEXT NOT NULL,
                scopes TEXT NOT NULL,
                nonce TEXT NOT NULL,
                code_challenge TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                used_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_authorization_codes_expiry ON authorization_codes(expires_at);
            CREATE TABLE IF NOT EXISTS refresh_token_families (
                id TEXT PRIMARY KEY NOT NULL,
                user_id TEXT NOT NULL REFERENCES users(id),
                client_id TEXT NOT NULL,
                revoked_at TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS refresh_tokens (
                id TEXT PRIMARY KEY NOT NULL,
                token_hmac BLOB NOT NULL UNIQUE,
                family_id TEXT NOT NULL REFERENCES refresh_token_families(id),
                expires_at TEXT NOT NULL,
                used_at TEXT,
                revoked_at TEXT
            );
        "#,
        ),
        (
            5,
            r#"
            CREATE TABLE IF NOT EXISTS audit_events (
                id TEXT PRIMARY KEY NOT NULL,
                kind TEXT NOT NULL,
                transaction_id TEXT,
                client_id TEXT,
                outcome TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS onebot_actions (
                echo TEXT PRIMARY KEY NOT NULL,
                bot_self_id TEXT NOT NULL,
                action TEXT NOT NULL CHECK(action = 'get_group_member_info'),
                group_id TEXT NOT NULL,
                qq_user_id TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('pending', 'completed', 'failed')),
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
        "#,
        ),
        (
            6,
            r#"
            ALTER TABLE refresh_token_families ADD COLUMN scopes TEXT NOT NULL DEFAULT '';
        "#,
        ),
        (
            7,
            r#"
            CREATE TABLE IF NOT EXISTS application_secrets (
                name TEXT PRIMARY KEY NOT NULL,
                value BLOB NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
        "#,
        ),
        (
            8,
            r#"
            CREATE TABLE IF NOT EXISTS revoked_access_tokens (
                jti_hmac BLOB PRIMARY KEY NOT NULL,
                client_id TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                revoked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_revoked_access_tokens_expiry
                ON revoked_access_tokens(expires_at);
        "#,
        ),
        (
            9,
            r#"
            ALTER TABLE signing_keys ADD COLUMN retire_after TEXT;
        "#,
        ),
    ];

    for (version, sql) in migrations {
        let exists = db
            .query_one(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "SELECT version FROM schema_migrations WHERE version = ? LIMIT 1",
                [version.into()],
            ))
            .await?
            .is_some();
        if exists {
            continue;
        }
        let txn = db.begin().await?;
        for statement in sql
            .split(';')
            .map(str::trim)
            .filter(|statement| !statement.is_empty())
        {
            txn.execute(Statement::from_string(
                DatabaseBackend::Sqlite,
                statement.to_owned(),
            ))
            .await?;
        }
        txn.execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT INTO schema_migrations(version) VALUES (?)",
            [version.into()],
        ))
        .await?;
        txn.commit().await?;
    }
    Ok(())
}
