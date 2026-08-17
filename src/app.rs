use std::sync::Arc;

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderValue, Request, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use sea_orm::DatabaseConnection;
use serde_json::json;
use tower_http::{catch_panic::CatchPanicLayer, limit::RequestBodyLimitLayer, trace::TraceLayer};

use crate::{
    config::Config,
    crypto::KeyMaterial,
    oidc,
    onebot::{self, OneBotHub},
};

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: DatabaseConnection,
    pub keys: Arc<KeyMaterial>,
    pub onebot: OneBotHub,
    pub auth_events: tokio::sync::broadcast::Sender<AuthEvent>,
}

#[derive(Clone, Debug)]
pub struct AuthEvent {
    pub transaction_id: String,
    pub status: &'static str,
}

pub fn router(state: AppState) -> Router {
    let body_limit = state.config.server.request_body_limit_bytes;
    let onebot_path = state.config.onebot.path.clone();
    let middleware_state = state.clone();
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/jwks.json", get(jwks))
        .route("/metrics", get(metrics))
        .route("/authorize", get(oidc::authorize))
        .route("/login/{transaction_id}", post(oidc::submit_login))
        .route("/login/{transaction_id}/events", get(oidc::events))
        .route(
            "/consent/{transaction_id}",
            get(oidc::consent_page).post(oidc::submit_consent),
        )
        .route("/token", post(oidc::token))
        .route("/userinfo", get(oidc::userinfo).post(oidc::userinfo))
        .route("/revoke", post(oidc::revoke))
        .route("/introspect", post(oidc::introspect))
        .route("/assets/wait.js", get(oidc::wait_script))
        .route(&onebot_path, get(onebot::upgrade))
        .with_state(state)
        .layer(middleware::from_fn_with_state(
            middleware_state,
            security_headers,
        ))
        .layer(RequestBodyLimitLayer::new(body_limit))
        .layer(CatchPanicLayer::new())
        .layer(TraceLayer::new_for_http())
}

async fn healthz() -> &'static str {
    "ok\n"
}

async fn readyz(State(state): State<AppState>) -> Result<&'static str, axum::http::StatusCode> {
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
    state
        .db
        .query_one(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT 1".to_owned(),
        ))
        .await
        .map(|_| "ready\n")
        .map_err(|_| axum::http::StatusCode::SERVICE_UNAVAILABLE)
}

async fn discovery(State(state): State<AppState>) -> Json<serde_json::Value> {
    let issuer = state.config.server.issuer.as_str().trim_end_matches('/');
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "userinfo_endpoint": format!("{issuer}/userinfo"),
        "jwks_uri": format!("{issuer}/jwks.json"),
        "revocation_endpoint": format!("{issuer}/revoke"),
        "introspection_endpoint": format!("{issuer}/introspect"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["EdDSA"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
    }))
}

async fn jwks(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({"keys": state.keys.public_jwks()}))
}

async fn metrics(State(state): State<AppState>) -> String {
    let connected = state.onebot.connected_bot_count().await;
    let configured = state.config.onebot.bots.len();
    format!(
        "# HELP obop_up Whether obop is running\n# TYPE obop_up gauge\nobop_up 1\n# HELP obop_onebot_connected_bots Number of authenticated OneBot connections\n# TYPE obop_onebot_connected_bots gauge\nobop_onebot_connected_bots {connected}\n# HELP obop_onebot_configured_bots Number of configured OneBot bots\n# TYPE obop_onebot_configured_bots gauge\nobop_onebot_configured_bots {configured}\n"
    )
}

async fn security_headers(
    State(state): State<AppState>,
    request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let header_bytes = request
        .headers()
        .iter()
        .map(|(name, value)| name.as_str().len() + value.as_bytes().len())
        .sum::<usize>();
    let valid_headers = request.headers().len() <= 100
        && header_bytes <= state.config.server.request_header_limit_bytes;
    let probe = matches!(request.uri().path(), "/healthz" | "/readyz" | "/metrics");
    let host_values = request
        .headers()
        .get_all(header::HOST)
        .iter()
        .collect::<Vec<_>>();
    let valid_host = probe
        || (host_values.len() == 1
            && host_values[0]
                .to_str()
                .ok()
                .and_then(|host| host.parse::<http::uri::Authority>().ok())
                .is_some_and(|authority| {
                    authority
                        .host()
                        .eq_ignore_ascii_case(state.config.server.issuer.host_str().unwrap_or(""))
                        && authority.port_u16().unwrap_or(443)
                            == state
                                .config
                                .server
                                .issuer
                                .port_or_known_default()
                                .unwrap_or(443)
                }));
    let mut response = if !valid_headers {
        StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE.into_response()
    } else if valid_host {
        next.run(request).await
    } else {
        StatusCode::BAD_REQUEST.into_response()
    };
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
