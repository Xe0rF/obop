use std::{fs, path::Path, process::Command};

use obop::{crypto::KeyMaterial, db};

fn write_config(directory: &Path) -> std::path::PathBuf {
    let config = directory.join("config.toml");
    let database = directory.join("obop.db");
    fs::write(
        &config,
        format!(
            r#"[server]
bind = "127.0.0.1:0"
issuer = "https://auth.example.test"
[storage]
database_path = "{}"
busy_timeout_ms = 1000
[oidc]
id_token_ttl_seconds = 300
access_token_ttl_seconds = 300
authorization_code_ttl_seconds = 60
refresh_token_ttl_seconds = 3600
[login]
ttl_seconds = 300
max_code_attempts = 5
[onebot]
path = "/onebot/v11"
action_timeout_ms = 1000
max_frame_bytes = 65536
[[onebot.bots]]
self_id = "123456"
access_token = "0123456789abcdef0123456789abcdef"
[eligibility]
required_group_ids = ["100000"]
membership_mode = "any"
[[clients]]
client_id = "test-client"
name = "Test Client"
public_client = true
redirect_uris = ["https://client.example.test/callback"]
scopes = ["openid"]
"#,
            database.display()
        ),
    )
    .unwrap();
    config
}

fn run(config: &Path, command: &str) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_obop"))
        .args(["--config", config.to_str().unwrap(), command])
        .output()
        .unwrap()
}

#[test]
fn read_only_commands_do_not_create_missing_database() {
    for command in ["migrate-status", "db-check", "key-rotate", "key-retire"] {
        let directory = tempfile::tempdir().unwrap();
        let config = write_config(directory.path());
        let output = run(&config, command);
        assert!(!output.status.success(), "{command} unexpectedly succeeded");
        assert!(!directory.path().join("obop.db").exists());
    }
}

#[tokio::test]
async fn initialized_database_supports_status_check_and_key_rotation() {
    let directory = tempfile::tempdir().unwrap();
    let config = write_config(directory.path());
    let database = directory.path().join("obop.db");
    let connection = db::connect_and_migrate(&database, 1_000).await.unwrap();
    KeyMaterial::load_or_create(&connection).await.unwrap();
    connection.close().await.unwrap();

    assert!(run(&config, "migrate-status").status.success());
    assert!(run(&config, "db-check").status.success());
    assert!(run(&config, "key-rotate").status.success());
    assert!(run(&config, "key-retire").status.success());
}
