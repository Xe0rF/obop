use std::{net::SocketAddr, sync::Arc, time::Duration};

use futures_util::{SinkExt, StreamExt};
use http::{HeaderValue, header::AUTHORIZATION};
use obop::{
    app::AppState,
    config::{
        BotConfig, ClientConfig, Config, EligibilityConfig, LoginConfig, MembershipMode,
        OidcConfig, OneBotConfig, ServerConfig, StorageConfig,
    },
    crypto::KeyMaterial,
    db,
    onebot::OneBotHub,
};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async,
    tungstenite::{Message, client::IntoClientRequest},
};

pub const BOT_ID: &str = "123456789";
pub const BOT_TOKEN: &str = "0123456789abcdef0123456789abcdef";
pub const GROUP_ID: &str = "10000001";
pub const USER_ID: &str = "20000002";

pub type NapCatSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

pub async fn spawn_test_server() -> (AppState, SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let database_path =
        std::env::temp_dir().join(format!("obop-onebot-fixture-{}.db", uuid::Uuid::now_v7()));
    let config = Config {
        server: ServerConfig {
            bind: address.to_string(),
            issuer: url::Url::parse(&format!("http://{address}")).unwrap(),
            request_body_limit_bytes: 65_536,
            request_header_limit_bytes: 16_384,
        },
        storage: StorageConfig {
            database_path,
            busy_timeout_ms: 1_000,
        },
        oidc: OidcConfig {
            id_token_ttl_seconds: 300,
            access_token_ttl_seconds: 300,
            authorization_code_ttl_seconds: 60,
            refresh_token_ttl_seconds: 3_600,
            signing_algorithm: "EdDSA".to_owned(),
        },
        login: LoginConfig {
            ttl_seconds: 300,
            max_code_attempts: 5,
        },
        onebot: OneBotConfig {
            path: "/onebot/v11".to_owned(),
            action_timeout_ms: 1_000,
            max_frame_bytes: 65_536,
            bots: vec![BotConfig {
                self_id: BOT_ID.to_owned(),
                access_token: BOT_TOKEN.to_owned(),
            }],
        },
        eligibility: EligibilityConfig {
            required_group_ids: vec![GROUP_ID.to_owned()],
            membership_mode: MembershipMode::Any,
        },
        clients: vec![ClientConfig {
            client_id: "test-client".to_owned(),
            name: "Test Client".to_owned(),
            public_client: true,
            redirect_uris: vec![url::Url::parse("https://client.example.test/callback").unwrap()],
            scopes: vec!["openid".to_owned()],
            client_secret: None,
        }],
    };
    let db = db::connect_and_migrate(
        &config.storage.database_path,
        config.storage.busy_timeout_ms,
    )
    .await
    .unwrap();
    let keys = KeyMaterial::load_or_create(&db).await.unwrap();
    let (auth_events, _) = tokio::sync::broadcast::channel(8);
    let state = AppState {
        config: Arc::new(config),
        db,
        keys: Arc::new(keys),
        onebot: OneBotHub::default(),
        auth_events,
    };
    let server_state = state.clone();
    let task = tokio::spawn(async move {
        axum::serve(listener, obop::app::router(server_state))
            .await
            .unwrap();
    });
    (state, address, task)
}

pub fn reverse_ws_request(address: SocketAddr, token: &str) -> http::Request<()> {
    let mut request = format!("ws://{address}/onebot/v11")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("x-self-id", HeaderValue::from_static(BOT_ID));
    request
        .headers_mut()
        .insert("x-client-role", HeaderValue::from_static("Universal"));
    request.headers_mut().insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    request
}

pub async fn connect_napcat(address: SocketAddr, token: &str) -> NapCatSocket {
    connect_async(reverse_ws_request(address, token))
        .await
        .unwrap()
        .0
}

pub async fn wait_until_connected(state: &AppState) {
    tokio::time::timeout(Duration::from_secs(1), async {
        while state
            .onebot
            .connected_bot(&state.config.onebot.bots)
            .await
            .is_none()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

pub async fn receive_member_query(napcat: &mut NapCatSocket) -> Value {
    let request = tokio::time::timeout(Duration::from_secs(1), napcat.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let Message::Text(request) = request else {
        panic!("fixture 期望文本 action request");
    };
    let request: Value = serde_json::from_str(&request).unwrap();
    assert_eq!(
        request.get("action").and_then(Value::as_str),
        Some("get_group_member_info")
    );
    request
}

pub async fn answer_member_query(napcat: &mut NapCatSocket) {
    let request = receive_member_query(napcat).await;
    let echo = request.get("echo").and_then(Value::as_str).unwrap();
    napcat
        .send(Message::Text(
            json!({
                "status": "ok",
                "retcode": 0,
                "data": {"group_id": GROUP_ID, "user_id": USER_ID},
                "echo": echo,
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
}
