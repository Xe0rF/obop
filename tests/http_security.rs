use std::sync::Arc;

use axum::{body::Body, http::Request};
use http::StatusCode;
use http_body_util::BodyExt;
use obop::{
    app::{AppState, router},
    config::{
        BotConfig, ClientConfig, Config, EligibilityConfig, LoginConfig, MembershipMode,
        OidcConfig, OneBotConfig, ServerConfig, StorageConfig,
    },
    crypto::KeyMaterial,
    db,
    onebot::OneBotHub,
};
use serde_json::{Value, json};
use tower::ServiceExt;

async fn test_state() -> AppState {
    let database_path =
        std::env::temp_dir().join(format!("obop-http-test-{}.db", uuid::Uuid::now_v7()));
    let config = Config {
        server: ServerConfig {
            bind: "127.0.0.1:0".to_owned(),
            issuer: url::Url::parse("https://auth.example.test").unwrap(),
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
            action_timeout_ms: 100,
            max_frame_bytes: 65_536,
            bots: vec![BotConfig {
                self_id: "123456".to_owned(),
                access_token: "a".repeat(32),
            }],
        },
        eligibility: EligibilityConfig {
            required_group_ids: vec!["100000".to_owned()],
            membership_mode: MembershipMode::Any,
        },
        clients: vec![
            ClientConfig {
                client_id: "test-client".to_owned(),
                name: "Test Client".to_owned(),
                public_client: true,
                redirect_uris: vec![
                    url::Url::parse("https://client.example.test/callback").unwrap(),
                ],
                scopes: vec!["openid".to_owned()],
                client_secret: None,
            },
            ClientConfig {
                client_id: "client-a".to_owned(),
                name: "Client A".to_owned(),
                public_client: false,
                redirect_uris: vec![url::Url::parse("https://a.example.test/callback").unwrap()],
                scopes: vec!["openid".to_owned(), "offline_access".to_owned()],
                client_secret: Some("a".repeat(32)),
            },
            ClientConfig {
                client_id: "client-b".to_owned(),
                name: "Client B".to_owned(),
                public_client: false,
                redirect_uris: vec![url::Url::parse("https://b.example.test/callback").unwrap()],
                scopes: vec!["openid".to_owned(), "offline_access".to_owned()],
                client_secret: Some("b".repeat(32)),
            },
        ],
    };
    let db = db::connect_and_migrate(
        &config.storage.database_path,
        config.storage.busy_timeout_ms,
    )
    .await
    .unwrap();
    let keys = KeyMaterial::load_or_create(&db).await.unwrap();
    let (auth_events, _) = tokio::sync::broadcast::channel(8);
    AppState {
        config: Arc::new(config),
        db,
        keys: Arc::new(keys),
        onebot: OneBotHub::default(),
        auth_events,
    }
}

#[tokio::test]
async fn enforces_host_and_rejects_duplicate_authorize_parameters() {
    let app = router(test_state().await);
    let bad_host = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/openid-configuration")
                .header("host", "attacker.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_host.status(), StatusCode::BAD_REQUEST);

    let duplicate = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/authorize?client_id=a&client_id=b")
                .header("host", "auth.example.test")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(duplicate.status(), StatusCode::BAD_REQUEST);

    let discovery = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/openid-configuration")
                .header("host", "auth.example.test")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(discovery.status(), StatusCode::OK);
    assert_eq!(
        discovery.headers().get("cache-control").unwrap(),
        "no-store"
    );
    let body = discovery.into_body().collect().await.unwrap().to_bytes();
    assert!(
        std::str::from_utf8(&body)
            .unwrap()
            .contains("https://auth.example.test")
    );

    let metrics = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(metrics.status(), StatusCode::OK);
    let body = metrics.into_body().collect().await.unwrap().to_bytes();
    let body = std::str::from_utf8(&body).unwrap();
    assert!(body.contains("obop_onebot_connected_bots 0"));
    assert!(body.contains("obop_onebot_configured_bots 1"));
}

async fn client_form(
    app: &axum::Router,
    path: &str,
    client_id: &str,
    secret: &str,
    token: &str,
) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(path)
                .header("host", "auth.example.test")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "client_id={client_id}&client_secret={secret}&token={token}"
                )))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn response_json(response: axum::response::Response) -> Value {
    let body = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn introspection_and_access_token_revocation_are_client_bound() {
    let state = test_state().await;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let access = state
        .keys
        .sign_jwt(&json!({
            "iss": "https://auth.example.test",
            "sub": "subject-1",
            "aud": "userinfo",
            "exp": now + 300,
            "iat": now,
            "jti": "access-jti-1",
            "token_use": "access",
            "scope": "openid",
            "client_id": "client-a",
        }))
        .unwrap();
    let id_token = state
        .keys
        .sign_jwt(&json!({
            "iss": "https://auth.example.test",
            "sub": "subject-1",
            "aud": "client-a",
            "exp": now + 300,
            "iat": now,
            "jti": "id-jti-1",
            "token_use": "id",
            "client_id": "client-a",
        }))
        .unwrap();
    let app = router(state);

    let response = client_form(&app, "/introspect", "client-a", &"a".repeat(32), &access).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    assert_eq!(body.get("active").and_then(Value::as_bool), Some(true));
    assert_eq!(
        body.get("client_id").and_then(Value::as_str),
        Some("client-a")
    );

    let response = client_form(&app, "/introspect", "client-b", &"b".repeat(32), &access).await;
    assert_eq!(
        response_json(response)
            .await
            .get("active")
            .and_then(Value::as_bool),
        Some(false)
    );
    let response = client_form(&app, "/introspect", "client-a", &"a".repeat(32), &id_token).await;
    assert_eq!(
        response_json(response)
            .await
            .get("active")
            .and_then(Value::as_bool),
        Some(false)
    );

    let response = client_form(&app, "/revoke", "client-b", &"b".repeat(32), &access).await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = client_form(&app, "/introspect", "client-a", &"a".repeat(32), &access).await;
    assert_eq!(
        response_json(response)
            .await
            .get("active")
            .and_then(Value::as_bool),
        Some(true)
    );

    for _ in 0..2 {
        let response = client_form(&app, "/revoke", "client-a", &"a".repeat(32), &access).await;
        assert_eq!(response.status(), StatusCode::OK);
    }
    let response = client_form(&app, "/introspect", "client-a", &"a".repeat(32), &access).await;
    assert_eq!(
        response_json(response)
            .await
            .get("active")
            .and_then(Value::as_bool),
        Some(false)
    );
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/userinfo")
                .header("host", "auth.example.test")
                .header("authorization", format!("Bearer {access}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let response = client_form(
        &app,
        "/revoke",
        "client-a",
        &"a".repeat(32),
        "unknown-token",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
}
