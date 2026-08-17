use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use url::Url;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub storage: StorageConfig,
    pub oidc: OidcConfig,
    pub login: LoginConfig,
    pub onebot: OneBotConfig,
    pub eligibility: EligibilityConfig,
    pub clients: Vec<ClientConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub bind: String,
    pub issuer: Url,
    #[serde(default = "default_request_body_limit")]
    pub request_body_limit_bytes: usize,
    #[serde(default = "default_request_header_limit")]
    pub request_header_limit_bytes: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    pub database_path: PathBuf,
    #[serde(default = "default_busy_timeout")]
    pub busy_timeout_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    pub id_token_ttl_seconds: u64,
    pub access_token_ttl_seconds: u64,
    pub authorization_code_ttl_seconds: u64,
    pub refresh_token_ttl_seconds: u64,
    #[serde(default = "default_signing_algorithm")]
    pub signing_algorithm: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginConfig {
    pub ttl_seconds: u64,
    pub max_code_attempts: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OneBotConfig {
    pub path: String,
    pub action_timeout_ms: u64,
    pub max_frame_bytes: usize,
    pub bots: Vec<BotConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BotConfig {
    pub self_id: String,
    pub access_token: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EligibilityConfig {
    pub required_group_ids: Vec<String>,
    pub membership_mode: MembershipMode,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MembershipMode {
    Any,
    All,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub client_id: String,
    pub name: String,
    pub public_client: bool,
    pub redirect_uris: Vec<Url>,
    pub scopes: Vec<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let source = fs::read_to_string(path)
            .with_context(|| format!("无法读取配置文件 {}", path.display()))?;
        let config: Self = toml::from_str(&source)
            .with_context(|| format!("无法解析配置文件 {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        if self.server.issuer.scheme() != "https" {
            bail!("生产 issuer 必须使用 HTTPS");
        }
        if self.server.issuer.query().is_some() || self.server.issuer.fragment().is_some() {
            bail!("issuer 不能包含 query 或 fragment");
        }
        if self.server.request_body_limit_bytes == 0 || self.server.request_header_limit_bytes == 0
        {
            bail!("HTTP 大小限制必须大于零");
        }
        if self.storage.database_path.as_os_str().is_empty() || self.storage.busy_timeout_ms == 0 {
            bail!("database_path 和 busy_timeout_ms 必须有效");
        }
        for ttl in [
            self.oidc.id_token_ttl_seconds,
            self.oidc.access_token_ttl_seconds,
            self.oidc.authorization_code_ttl_seconds,
            self.oidc.refresh_token_ttl_seconds,
            self.login.ttl_seconds,
        ] {
            if ttl == 0 {
                bail!("所有 TTL 必须大于零");
            }
        }
        if self.oidc.signing_algorithm != "EdDSA" {
            bail!("当前仅支持 EdDSA 签名算法");
        }
        if self.login.max_code_attempts == 0 {
            bail!("max_code_attempts 必须大于零");
        }
        if !self.onebot.path.starts_with('/') || self.onebot.path.contains('?') {
            bail!("onebot.path 必须是无 query 的绝对路径");
        }
        if self.onebot.bots.is_empty() {
            bail!("至少需要配置一个 OneBot bot");
        }
        let mut bot_ids = std::collections::HashSet::new();
        for bot in &self.onebot.bots {
            if bot.self_id.is_empty() || !bot.self_id.bytes().all(|b| b.is_ascii_digit()) {
                bail!("bot self_id 必须为十进制数字");
            }
            if bot.access_token.len() < 32 {
                bail!("OneBot access_token 至少需要 32 个字符");
            }
            if !bot_ids.insert(&bot.self_id) {
                bail!("bot self_id 不可重复");
            }
        }
        if self.eligibility.required_group_ids.is_empty() {
            bail!("必须配置至少一个准入群");
        }
        if self
            .eligibility
            .required_group_ids
            .iter()
            .any(|id| id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()))
        {
            bail!("群号必须为十进制数字");
        }
        if self.clients.is_empty() {
            bail!("至少需要配置一个 OIDC client");
        }
        let mut client_ids = std::collections::HashSet::new();
        for client in &self.clients {
            if client.client_id.is_empty()
                || client.name.is_empty()
                || !client_ids.insert(&client.client_id)
            {
                bail!("client_id 必须唯一且 client name 不可为空");
            }
            if client.redirect_uris.is_empty() {
                bail!("client 必须配置 redirect_uri");
            }
            if !client.scopes.iter().any(|scope| scope == "openid") {
                bail!("client scopes 必须包含 openid");
            }
            if client
                .scopes
                .iter()
                .any(|scope| scope != "openid" && scope != "offline_access")
            {
                bail!("当前仅支持 openid 与 offline_access scope");
            }
            if client.public_client && client.client_secret.is_some() {
                bail!("public client 不可配置 client_secret");
            }
            if !client.public_client
                && client.client_secret.as_deref().unwrap_or_default().len() < 32
            {
                bail!("confidential client 必须配置至少 32 字符的 client_secret");
            }
            if client.public_client && client.scopes.iter().any(|scope| scope == "offline_access") {
                bail!("public client 不允许 offline_access");
            }
            for uri in &client.redirect_uris {
                if uri.scheme() != "https"
                    || uri.fragment().is_some()
                    || !uri.username().is_empty()
                    || uri.password().is_some()
                {
                    bail!("redirect_uri 必须为无 userinfo/fragment 的 HTTPS URL");
                }
                if uri.host_str().is_none()
                    || uri
                        .host_str()
                        .is_some_and(|host| host.parse::<std::net::IpAddr>().is_ok())
                {
                    bail!("生产 redirect_uri 不允许 IP 地址");
                }
            }
        }
        Ok(())
    }
}

const fn default_request_body_limit() -> usize {
    65_536
}
const fn default_request_header_limit() -> usize {
    16_384
}
const fn default_busy_timeout() -> u64 {
    5_000
}
fn default_signing_algorithm() -> String {
    "EdDSA".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_public_client_refresh_scope() {
        let config = toml::from_str::<Config>(
            r#"
            [server]
            bind = "127.0.0.1:8080"
            issuer = "https://id.example.test"
            [storage]
            database_path = "obop.db"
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
            action_timeout_ms = 5000
            max_frame_bytes = 65536
            [[onebot.bots]]
            self_id = "1"
            access_token = "12345678901234567890123456789012"
            [eligibility]
            required_group_ids = ["2"]
            membership_mode = "any"
            [[clients]]
            client_id = "client"
            name = "Client"
            public_client = true
            redirect_uris = ["https://client.example.test/callback"]
            scopes = ["openid", "offline_access"]
        "#,
        )
        .unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn example_config_is_valid_and_unsupported_scopes_are_rejected() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.example.toml");
        let mut config = Config::load(path).unwrap();
        config.clients[0].scopes.push("profile".to_owned());
        assert!(config.validate().is_err());
    }
}
