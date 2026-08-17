use std::{
    collections::{HashMap, HashSet},
    convert::Infallible,
    time::Duration,
};

use axum::{
    Json,
    body::Bytes,
    extract::{Path, RawQuery, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, ORIGIN, REFERER, SET_COOKIE},
    },
    response::{
        Html, IntoResponse, Redirect, Response, Sse,
        sse::{Event, KeepAlive},
    },
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use futures_util::stream;
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement, TransactionTrait};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use time::{Duration as TimeDuration, OffsetDateTime, format_description::well_known::Rfc3339};
use url::Url;
use uuid::Uuid;

use crate::{app::AppState, auth, config::ClientConfig, crypto::random_urlsafe};

#[derive(Debug)]
pub struct OidcError {
    status: StatusCode,
    code: &'static str,
    description: &'static str,
}

impl OidcError {
    fn invalid_request() -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_request",
            description: "请求参数无效",
        }
    }
    fn invalid_grant() -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_grant",
            description: "授权凭据无效或已过期",
        }
    }
    fn invalid_client() -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            code: "invalid_client",
            description: "客户端认证失败",
        }
    }
    fn invalid_token() -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            code: "invalid_token",
            description: "访问令牌无效或已过期",
        }
    }
    fn server_error() -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "server_error",
            description: "服务暂不可用",
        }
    }
}

impl IntoResponse for OidcError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({"error": self.code, "error_description": self.description})),
        )
            .into_response()
    }
}

type OidcResult<T> = Result<T, OidcError>;

pub async fn authorize(
    State(state): State<AppState>,
    RawQuery(raw): RawQuery,
) -> OidcResult<Response> {
    let params = parse_unique_form(raw.as_deref().unwrap_or_default())?;
    let client_id = required(&params, "client_id")?;
    let client = state
        .config
        .clients
        .iter()
        .find(|client| client.client_id == client_id)
        .ok_or_else(OidcError::invalid_request)?;
    if required(&params, "response_type")? != "code" {
        return Err(OidcError::invalid_request());
    }
    let redirect_uri = required(&params, "redirect_uri")?;
    let redirect = client
        .redirect_uris
        .iter()
        .find(|uri| uri.as_str() == redirect_uri)
        .ok_or_else(OidcError::invalid_request)?;
    let scopes = parse_scopes(required(&params, "scope")?, client)?;
    let nonce = required(&params, "nonce")?;
    if nonce.is_empty() || nonce.len() > 512 {
        return Err(OidcError::invalid_request());
    }
    let challenge = required(&params, "code_challenge")?;
    if params.get("code_challenge_method").map(String::as_str) != Some("S256")
        || challenge.len() != 43
        || !is_base64url(challenge)
    {
        return Err(OidcError::invalid_request());
    }
    if params
        .get("response_mode")
        .is_some_and(|mode| mode != "query")
    {
        return Err(OidcError::invalid_request());
    }
    if params
        .get("prompt")
        .is_some_and(|prompt| prompt != "login" && prompt != "consent")
    {
        return Err(OidcError::invalid_request());
    }

    let transaction_id = Uuid::now_v7().to_string();
    let binding = random_urlsafe(32);
    let csrf = random_urlsafe(32);
    let expires =
        OffsetDateTime::now_utc() + TimeDuration::seconds(state.config.login.ttl_seconds as i64);
    state.db.execute(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        r#"INSERT INTO auth_transactions
           (id, browser_binding_hmac, csrf_hmac, client_id, redirect_uri, scopes, state, nonce, code_challenge, status, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_qq', ?)"#,
        [
            transaction_id.clone().into(),
            state.keys.hmac("browser-binding", binding.as_bytes()).to_vec().into(),
            state.keys.hmac("csrf", csrf.as_bytes()).to_vec().into(),
            client_id.to_owned().into(),
            redirect.as_str().to_owned().into(),
            scopes.join(" ").into(),
            params.get("state").cloned().into(),
            nonce.to_owned().into(),
            challenge.to_owned().into(),
            expires.format(&Rfc3339).map_err(|_| OidcError::server_error())?.into(),
        ],
    )).await.map_err(|_| OidcError::server_error())?;

    let html = account_page(&transaction_id, &csrf, &client.name);
    let mut response = Html(html).into_response();
    response.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_str(&format!(
            "__Host-obop-tx={binding}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={}",
            state.config.login.ttl_seconds
        ))
        .map_err(|_| OidcError::server_error())?,
    );
    Ok(response)
}

pub async fn submit_login(
    State(state): State<AppState>,
    Path(transaction_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> OidcResult<Response> {
    if body.len() > 4096 {
        return Err(OidcError::invalid_request());
    }
    verify_browser_origin(&state, &headers)?;
    require_form_content_type(&headers)?;
    verify_transaction_binding(&state, &transaction_id, &headers).await?;
    let params =
        parse_unique_form(std::str::from_utf8(&body).map_err(|_| OidcError::invalid_request())?)?;
    verify_csrf(&state, &transaction_id, required(&params, "csrf")?).await?;
    let challenge = auth::create_challenge(&state, &transaction_id, required(&params, "qq")?)
        .await
        .map_err(|_| OidcError::invalid_request())?;
    Ok(Html(waiting_page(
        &transaction_id,
        &challenge.code,
        challenge.expires_at,
    ))
    .into_response())
}

pub async fn events(
    State(state): State<AppState>,
    Path(transaction_id): Path<String>,
    headers: HeaderMap,
) -> OidcResult<Response> {
    verify_transaction_binding(&state, &transaction_id, &headers).await?;
    let receiver = state.auth_events.subscribe();
    let stream = stream::unfold(
        (receiver, transaction_id),
        |(mut receiver, transaction_id)| async move {
            loop {
                match receiver.recv().await {
                    Ok(event) if event.transaction_id == transaction_id => {
                        let item = Ok::<Event, Infallible>(
                            Event::default().event("status").data(event.status),
                        );
                        return Some((item, (receiver, transaction_id)));
                    }
                    Ok(_) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                }
            }
        },
    );
    Ok(Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("heartbeat"),
        )
        .into_response())
}

pub async fn consent_page(
    State(state): State<AppState>,
    Path(transaction_id): Path<String>,
    headers: HeaderMap,
) -> OidcResult<Response> {
    verify_transaction_binding(&state, &transaction_id, &headers).await?;
    let row = state.db.query_one(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "SELECT client_id, scopes FROM auth_transactions WHERE id = ? AND status = 'identity_verified' AND datetime(expires_at) > CURRENT_TIMESTAMP",
        [transaction_id.clone().into()],
    )).await.map_err(|_| OidcError::server_error())?.ok_or_else(OidcError::invalid_request)?;
    let client_id: String = row
        .try_get("", "client_id")
        .map_err(|_| OidcError::server_error())?;
    let scopes: String = row
        .try_get("", "scopes")
        .map_err(|_| OidcError::server_error())?;
    let client = state
        .config
        .clients
        .iter()
        .find(|client| client.client_id == client_id)
        .ok_or_else(OidcError::invalid_request)?;
    let csrf = random_urlsafe(32);
    state.db.execute(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "UPDATE auth_transactions SET csrf_hmac = ? WHERE id = ? AND status = 'identity_verified'",
        [state.keys.hmac("csrf", csrf.as_bytes()).to_vec().into(), transaction_id.clone().into()],
    )).await.map_err(|_| OidcError::server_error())?;
    Ok(Html(consent_html(
        &transaction_id,
        &csrf,
        &client.name,
        &client.client_id,
        &scopes,
    ))
    .into_response())
}

pub async fn submit_consent(
    State(state): State<AppState>,
    Path(transaction_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> OidcResult<Response> {
    verify_browser_origin(&state, &headers)?;
    require_form_content_type(&headers)?;
    verify_transaction_binding(&state, &transaction_id, &headers).await?;
    let params =
        parse_unique_form(std::str::from_utf8(&body).map_err(|_| OidcError::invalid_request())?)?;
    verify_csrf(&state, &transaction_id, required(&params, "csrf")?).await?;
    let decision = required(&params, "decision")?;
    if decision != "allow" && decision != "deny" {
        return Err(OidcError::invalid_request());
    }

    let row = state.db.query_one(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        r#"SELECT a.client_id, a.redirect_uri, a.scopes, a.state, a.nonce, a.code_challenge, u.id AS user_id
           FROM auth_transactions a
           JOIN qq_challenges q ON q.transaction_id = a.id
           JOIN users u ON u.qq_lookup_hmac = q.qq_lookup_hmac
           WHERE a.id = ? AND a.status = 'identity_verified' AND datetime(a.expires_at) > CURRENT_TIMESTAMP"#,
        [transaction_id.clone().into()],
    )).await.map_err(|_| OidcError::server_error())?.ok_or_else(OidcError::invalid_request)?;
    let client_id: String = row
        .try_get("", "client_id")
        .map_err(|_| OidcError::server_error())?;
    let redirect_uri: String = row
        .try_get("", "redirect_uri")
        .map_err(|_| OidcError::server_error())?;
    let state_param: Option<String> = row
        .try_get("", "state")
        .map_err(|_| OidcError::server_error())?;
    let mut redirect = Url::parse(&redirect_uri).map_err(|_| OidcError::server_error())?;

    if decision == "deny" {
        state.db.execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "UPDATE auth_transactions SET status = 'denied' WHERE id = ? AND status = 'identity_verified'",
            [transaction_id.into()],
        )).await.map_err(|_| OidcError::server_error())?;
        redirect
            .query_pairs_mut()
            .append_pair("error", "access_denied");
        if let Some(state_param) = state_param {
            redirect
                .query_pairs_mut()
                .append_pair("state", &state_param);
        }
        return Ok(Redirect::to(redirect.as_str()).into_response());
    }

    let code = random_urlsafe(32);
    let code_hmac = state.keys.hmac("authorization-code", code.as_bytes());
    let scopes: String = row
        .try_get("", "scopes")
        .map_err(|_| OidcError::server_error())?;
    let nonce: String = row
        .try_get("", "nonce")
        .map_err(|_| OidcError::server_error())?;
    let code_challenge: String = row
        .try_get("", "code_challenge")
        .map_err(|_| OidcError::server_error())?;
    let user_id: String = row
        .try_get("", "user_id")
        .map_err(|_| OidcError::server_error())?;
    let expires = OffsetDateTime::now_utc()
        + TimeDuration::seconds(state.config.oidc.authorization_code_ttl_seconds as i64);
    let txn = state
        .db
        .begin()
        .await
        .map_err(|_| OidcError::server_error())?;
    let changed = txn.execute(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "UPDATE auth_transactions SET status = 'consented', consented_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'identity_verified'",
        [transaction_id.clone().into()],
    )).await.map_err(|_| OidcError::server_error())?;
    if changed.rows_affected() != 1 {
        return Err(OidcError::invalid_request());
    }
    txn.execute(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        r#"INSERT INTO authorization_codes
           (id, code_hmac, transaction_id, user_id, client_id, redirect_uri, scopes, nonce, code_challenge, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
        [
            Uuid::now_v7().to_string().into(), code_hmac.to_vec().into(), transaction_id.clone().into(),
            user_id.into(), client_id.into(), redirect_uri.into(), scopes.into(), nonce.into(), code_challenge.into(),
            expires.format(&Rfc3339).map_err(|_| OidcError::server_error())?.into(),
        ],
    )).await.map_err(|_| OidcError::server_error())?;
    txn.execute(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "INSERT INTO consent_events(id, transaction_id, decision) VALUES (?, ?, 'allow')",
        [Uuid::now_v7().to_string().into(), transaction_id.into()],
    ))
    .await
    .map_err(|_| OidcError::server_error())?;
    txn.commit().await.map_err(|_| OidcError::server_error())?;
    redirect.query_pairs_mut().append_pair("code", &code);
    if let Some(state_param) = state_param {
        redirect
            .query_pairs_mut()
            .append_pair("state", &state_param);
    }
    Ok(Redirect::to(redirect.as_str()).into_response())
}

#[derive(Serialize)]
struct TokenClaims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    exp: i64,
    iat: i64,
    jti: String,
    #[serde(rename = "token_use")]
    token_use: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_id: Option<&'a str>,
}

pub async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> OidcResult<Response> {
    require_form_content_type(&headers)?;
    let params =
        parse_unique_form(std::str::from_utf8(&body).map_err(|_| OidcError::invalid_request())?)?;
    let grant_type = required(&params, "grant_type")?;
    let client = authenticate_client(&state, &headers, &params)?;
    if grant_type == "refresh_token" {
        return refresh_access_token(&state, client, &params).await;
    }
    if grant_type != "authorization_code" {
        return Err(OidcError::invalid_request());
    }
    let verifier = required(&params, "code_verifier")?;
    if verifier.len() < 43 || verifier.len() > 128 || !is_base64url(verifier) {
        return Err(OidcError::invalid_grant());
    }
    let code_hmac = state
        .keys
        .hmac("authorization-code", required(&params, "code")?.as_bytes());
    let row = state.db.query_one(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        r#"SELECT c.id, c.user_id, c.redirect_uri, c.scopes, c.nonce, c.code_challenge, u.subject
           FROM authorization_codes c JOIN users u ON u.id = c.user_id
           WHERE c.code_hmac = ? AND c.client_id = ? AND c.used_at IS NULL
             AND datetime(c.expires_at) > CURRENT_TIMESTAMP AND u.disabled_at IS NULL AND u.deleted_at IS NULL"#,
        [code_hmac.to_vec().into(), client.client_id.clone().into()],
    )).await.map_err(|_| OidcError::server_error())?.ok_or_else(OidcError::invalid_grant)?;
    let redirect_uri: String = row
        .try_get("", "redirect_uri")
        .map_err(|_| OidcError::server_error())?;
    if required(&params, "redirect_uri")? != redirect_uri {
        return Err(OidcError::invalid_grant());
    }
    let expected: String = row
        .try_get("", "code_challenge")
        .map_err(|_| OidcError::server_error())?;
    let actual = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    if actual.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8() != 1 {
        return Err(OidcError::invalid_grant());
    }
    let id: String = row
        .try_get("", "id")
        .map_err(|_| OidcError::server_error())?;
    let changed = state.db.execute(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "UPDATE authorization_codes SET used_at = CURRENT_TIMESTAMP WHERE id = ? AND used_at IS NULL",
        [id.into()],
    )).await.map_err(|_| OidcError::server_error())?;
    if changed.rows_affected() != 1 {
        return Err(OidcError::invalid_grant());
    }

    let user_id: String = row
        .try_get("", "user_id")
        .map_err(|_| OidcError::server_error())?;
    let subject: String = row
        .try_get("", "subject")
        .map_err(|_| OidcError::server_error())?;
    let scopes: String = row
        .try_get("", "scopes")
        .map_err(|_| OidcError::server_error())?;
    let nonce: String = row
        .try_get("", "nonce")
        .map_err(|_| OidcError::server_error())?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let issuer = state.config.server.issuer.as_str().trim_end_matches('/');
    let access = state
        .keys
        .sign_jwt(&TokenClaims {
            iss: issuer,
            sub: &subject,
            aud: "userinfo",
            exp: now + state.config.oidc.access_token_ttl_seconds as i64,
            iat: now,
            jti: random_urlsafe(16),
            token_use: "access",
            nonce: None,
            scope: Some(&scopes),
            client_id: Some(&client.client_id),
        })
        .map_err(|_| OidcError::server_error())?;
    let id_token = state
        .keys
        .sign_jwt(&TokenClaims {
            iss: issuer,
            sub: &subject,
            aud: &client.client_id,
            exp: now + state.config.oidc.id_token_ttl_seconds as i64,
            iat: now,
            jti: random_urlsafe(16),
            token_use: "id",
            nonce: Some(&nonce),
            scope: None,
            client_id: None,
        })
        .map_err(|_| OidcError::server_error())?;
    let mut response = json!({
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": state.config.oidc.access_token_ttl_seconds,
        "id_token": id_token,
        "scope": scopes,
    });
    if !client.public_client
        && scopes
            .split_ascii_whitespace()
            .any(|scope| scope == "offline_access")
    {
        let refresh =
            issue_initial_refresh_token(&state, &user_id, &client.client_id, &scopes).await?;
        response["refresh_token"] = Value::String(refresh);
    }
    Ok(Json(response).into_response())
}

async fn issue_initial_refresh_token(
    state: &AppState,
    user_id: &str,
    client_id: &str,
    scopes: &str,
) -> OidcResult<String> {
    let family_id = Uuid::now_v7().to_string();
    let token_id = Uuid::now_v7().to_string();
    let token = random_urlsafe(32);
    let token_hmac = state.keys.hmac("refresh-token", token.as_bytes());
    let expires = OffsetDateTime::now_utc()
        + TimeDuration::seconds(state.config.oidc.refresh_token_ttl_seconds as i64);
    let txn = state
        .db
        .begin()
        .await
        .map_err(|_| OidcError::server_error())?;
    txn.execute(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "INSERT INTO refresh_token_families(id, user_id, client_id, scopes) VALUES (?, ?, ?, ?)",
        [
            family_id.clone().into(),
            user_id.to_owned().into(),
            client_id.to_owned().into(),
            scopes.to_owned().into(),
        ],
    ))
    .await
    .map_err(|_| OidcError::server_error())?;
    txn.execute(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "INSERT INTO refresh_tokens(id, token_hmac, family_id, expires_at) VALUES (?, ?, ?, ?)",
        [
            token_id.into(),
            token_hmac.to_vec().into(),
            family_id.into(),
            expires
                .format(&Rfc3339)
                .map_err(|_| OidcError::server_error())?
                .into(),
        ],
    ))
    .await
    .map_err(|_| OidcError::server_error())?;
    txn.commit().await.map_err(|_| OidcError::server_error())?;
    Ok(token)
}

async fn refresh_access_token(
    state: &AppState,
    client: &ClientConfig,
    params: &HashMap<String, String>,
) -> OidcResult<Response> {
    if client.public_client {
        return Err(OidcError::invalid_client());
    }
    let presented = required(params, "refresh_token")?;
    let presented_hmac = state.keys.hmac("refresh-token", presented.as_bytes());
    let row = state.db.query_one(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        r#"SELECT r.id, r.family_id, r.used_at, r.revoked_at, f.revoked_at AS family_revoked,
                  f.scopes, u.subject,
                  CASE WHEN datetime(r.expires_at) > CURRENT_TIMESTAMP THEN 1 ELSE 0 END AS unexpired
           FROM refresh_tokens r
           JOIN refresh_token_families f ON f.id = r.family_id
           JOIN users u ON u.id = f.user_id
           WHERE r.token_hmac = ? AND f.client_id = ?"#,
        [presented_hmac.to_vec().into(), client.client_id.clone().into()],
    )).await.map_err(|_| OidcError::server_error())?.ok_or_else(OidcError::invalid_grant)?;
    let family_id: String = row
        .try_get("", "family_id")
        .map_err(|_| OidcError::server_error())?;
    let used_at: Option<String> = row
        .try_get("", "used_at")
        .map_err(|_| OidcError::server_error())?;
    let revoked_at: Option<String> = row
        .try_get("", "revoked_at")
        .map_err(|_| OidcError::server_error())?;
    let family_revoked: Option<String> = row
        .try_get("", "family_revoked")
        .map_err(|_| OidcError::server_error())?;
    let unexpired: i64 = row
        .try_get("", "unexpired")
        .map_err(|_| OidcError::server_error())?;
    if used_at.is_some() {
        state.db.execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "UPDATE refresh_token_families SET revoked_at = COALESCE(revoked_at, CURRENT_TIMESTAMP) WHERE id = ?",
            [family_id.into()],
        )).await.map_err(|_| OidcError::server_error())?;
        return Err(OidcError::invalid_grant());
    }
    if revoked_at.is_some() || family_revoked.is_some() || unexpired != 1 {
        return Err(OidcError::invalid_grant());
    }

    let token_id: String = row
        .try_get("", "id")
        .map_err(|_| OidcError::server_error())?;
    let subject: String = row
        .try_get("", "subject")
        .map_err(|_| OidcError::server_error())?;
    let scopes: String = row
        .try_get("", "scopes")
        .map_err(|_| OidcError::server_error())?;
    let replacement = random_urlsafe(32);
    let replacement_hmac = state.keys.hmac("refresh-token", replacement.as_bytes());
    let expires = OffsetDateTime::now_utc()
        + TimeDuration::seconds(state.config.oidc.refresh_token_ttl_seconds as i64);
    let txn = state
        .db
        .begin()
        .await
        .map_err(|_| OidcError::server_error())?;
    let changed = txn.execute(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "UPDATE refresh_tokens SET used_at = CURRENT_TIMESTAMP WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL",
        [token_id.into()],
    )).await.map_err(|_| OidcError::server_error())?;
    if changed.rows_affected() != 1 {
        return Err(OidcError::invalid_grant());
    }
    txn.execute(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "INSERT INTO refresh_tokens(id, token_hmac, family_id, expires_at) VALUES (?, ?, ?, ?)",
        [
            Uuid::now_v7().to_string().into(),
            replacement_hmac.to_vec().into(),
            family_id.into(),
            expires
                .format(&Rfc3339)
                .map_err(|_| OidcError::server_error())?
                .into(),
        ],
    ))
    .await
    .map_err(|_| OidcError::server_error())?;
    txn.commit().await.map_err(|_| OidcError::server_error())?;

    let now = OffsetDateTime::now_utc().unix_timestamp();
    let issuer = state.config.server.issuer.as_str().trim_end_matches('/');
    let access = state
        .keys
        .sign_jwt(&TokenClaims {
            iss: issuer,
            sub: &subject,
            aud: "userinfo",
            exp: now + state.config.oidc.access_token_ttl_seconds as i64,
            iat: now,
            jti: random_urlsafe(16),
            token_use: "access",
            nonce: None,
            scope: Some(&scopes),
            client_id: Some(&client.client_id),
        })
        .map_err(|_| OidcError::server_error())?;
    Ok(Json(json!({
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": state.config.oidc.access_token_ttl_seconds,
        "refresh_token": replacement,
        "scope": scopes,
    }))
    .into_response())
}

#[derive(Debug)]
struct VerifiedAccessToken {
    sub: String,
    client_id: String,
    scope: String,
    exp: i64,
    iat: i64,
    jti: String,
}

fn verify_access_token(state: &AppState, token: &str) -> OidcResult<VerifiedAccessToken> {
    let claims = state
        .keys
        .verify_jwt(token)
        .map_err(|_| OidcError::invalid_token())?;
    let issuer = state.config.server.issuer.as_str().trim_end_matches('/');
    if claims.get("iss").and_then(Value::as_str) != Some(issuer)
        || claims.get("aud").and_then(Value::as_str) != Some("userinfo")
        || claims.get("token_use").and_then(Value::as_str) != Some("access")
    {
        return Err(OidcError::invalid_token());
    }
    let required_string = |name| {
        claims
            .get(name)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .ok_or_else(OidcError::invalid_token)
    };
    Ok(VerifiedAccessToken {
        sub: required_string("sub")?,
        client_id: required_string("client_id")?,
        scope: required_string("scope")?,
        exp: claims
            .get("exp")
            .and_then(Value::as_i64)
            .ok_or_else(OidcError::invalid_token)?,
        iat: claims
            .get("iat")
            .and_then(Value::as_i64)
            .ok_or_else(OidcError::invalid_token)?,
        jti: required_string("jti")?,
    })
}

async fn access_token_is_revoked(
    state: &AppState,
    claims: &VerifiedAccessToken,
) -> OidcResult<bool> {
    let jti_hmac = state
        .keys
        .hmac("revoked-access-token", claims.jti.as_bytes());
    state
        .db
        .query_one(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            r#"SELECT 1 FROM revoked_access_tokens
               WHERE jti_hmac = ? AND datetime(expires_at) > CURRENT_TIMESTAMP
               LIMIT 1"#,
            [jti_hmac.to_vec().into()],
        ))
        .await
        .map(|row| row.is_some())
        .map_err(|_| OidcError::server_error())
}

pub async fn userinfo(State(state): State<AppState>, headers: HeaderMap) -> OidcResult<Response> {
    let claims = verify_access_token(&state, single_bearer(&headers)?)?;
    if access_token_is_revoked(&state, &claims).await? {
        return Err(OidcError::invalid_token());
    }
    Ok(Json(json!({"sub": claims.sub})).into_response())
}

pub async fn introspect(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> OidcResult<Response> {
    require_form_content_type(&headers)?;
    let params =
        parse_unique_form(std::str::from_utf8(&body).map_err(|_| OidcError::invalid_request())?)?;
    let client = authenticate_client(&state, &headers, &params)?;
    if client.public_client {
        return Err(OidcError::invalid_client());
    }
    let token = required(&params, "token")?;
    let Ok(claims) = verify_access_token(&state, token) else {
        return Ok(Json(json!({"active": false})).into_response());
    };
    if claims.client_id != client.client_id || access_token_is_revoked(&state, &claims).await? {
        return Ok(Json(json!({"active": false})).into_response());
    }
    let issuer = state.config.server.issuer.as_str().trim_end_matches('/');
    Ok(Json(json!({
        "active": true,
        "sub": claims.sub,
        "scope": claims.scope,
        "client_id": claims.client_id,
        "exp": claims.exp,
        "iat": claims.iat,
        "iss": issuer,
        "aud": "userinfo",
        "token_type": "Bearer",
    }))
    .into_response())
}

pub async fn revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> OidcResult<Response> {
    require_form_content_type(&headers)?;
    let params =
        parse_unique_form(std::str::from_utf8(&body).map_err(|_| OidcError::invalid_request())?)?;
    let client = authenticate_client(&state, &headers, &params)?;
    let token = required(&params, "token")?;
    if let Ok(claims) = verify_access_token(&state, token) {
        if claims.client_id == client.client_id {
            let Ok(expires_at) = OffsetDateTime::from_unix_timestamp(claims.exp) else {
                return Ok(StatusCode::OK.into_response());
            };
            let expires_at = expires_at
                .format(&Rfc3339)
                .map_err(|_| OidcError::server_error())?;
            let jti_hmac = state
                .keys
                .hmac("revoked-access-token", claims.jti.as_bytes());
            state
                .db
                .execute(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    r#"INSERT OR IGNORE INTO revoked_access_tokens
                       (jti_hmac, client_id, expires_at) VALUES (?, ?, ?)"#,
                    [
                        jti_hmac.to_vec().into(),
                        client.client_id.clone().into(),
                        expires_at.into(),
                    ],
                ))
                .await
                .map_err(|_| OidcError::server_error())?;
        }
    } else if !client.public_client {
        let token_hmac = state.keys.hmac("refresh-token", token.as_bytes());
        state.db.execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            r#"UPDATE refresh_token_families SET revoked_at = COALESCE(revoked_at, CURRENT_TIMESTAMP)
               WHERE client_id = ? AND id IN (SELECT family_id FROM refresh_tokens WHERE token_hmac = ?)"#,
            [client.client_id.clone().into(), token_hmac.to_vec().into()],
        )).await.map_err(|_| OidcError::server_error())?;
    }
    Ok(StatusCode::OK.into_response())
}

fn authenticate_client<'a>(
    state: &'a AppState,
    headers: &HeaderMap,
    params: &HashMap<String, String>,
) -> OidcResult<&'a ClientConfig> {
    let basic = headers.get_all(AUTHORIZATION).iter().collect::<Vec<_>>();
    if basic.len() > 1 {
        return Err(OidcError::invalid_client());
    }
    let (client_id, secret): (String, String) = if let Some(value) = basic.first() {
        if params.contains_key("client_secret") {
            return Err(OidcError::invalid_client());
        }
        let value = value.to_str().map_err(|_| OidcError::invalid_client())?;
        let encoded = value
            .strip_prefix("Basic ")
            .ok_or_else(OidcError::invalid_client)?;
        let decoded = STANDARD
            .decode(encoded)
            .map_err(|_| OidcError::invalid_client())?;
        let decoded = std::str::from_utf8(&decoded).map_err(|_| OidcError::invalid_client())?;
        let (client_id, secret) = decoded
            .split_once(':')
            .ok_or_else(OidcError::invalid_client)?;
        (client_id.to_owned(), secret.to_owned())
    } else {
        (
            required(params, "client_id")?.to_owned(),
            params.get("client_secret").cloned().unwrap_or_default(),
        )
    };
    let client = state
        .config
        .clients
        .iter()
        .find(|client| client.client_id == client_id)
        .ok_or_else(OidcError::invalid_client)?;
    if client.public_client {
        if !secret.is_empty() {
            return Err(OidcError::invalid_client());
        }
    } else if secret
        .as_bytes()
        .ct_eq(client.client_secret.as_deref().unwrap_or("").as_bytes())
        .unwrap_u8()
        != 1
    {
        return Err(OidcError::invalid_client());
    }
    Ok(client)
}

fn require_form_content_type(headers: &HeaderMap) -> OidcResult<()> {
    let values = headers.get_all(CONTENT_TYPE).iter().collect::<Vec<_>>();
    if values.len() != 1
        || values[0]
            .to_str()
            .ok()
            .and_then(|value| value.split(';').next())
            != Some("application/x-www-form-urlencoded")
    {
        return Err(OidcError::invalid_request());
    }
    Ok(())
}

fn verify_browser_origin(state: &AppState, headers: &HeaderMap) -> OidcResult<()> {
    let origins = headers.get_all(ORIGIN).iter().collect::<Vec<_>>();
    if origins.len() > 1 {
        return Err(OidcError::invalid_request());
    }
    if let Some(origin) = origins.first() {
        let origin = origin.to_str().map_err(|_| OidcError::invalid_request())?;
        return same_origin(&state.config.server.issuer, origin);
    }
    let referers = headers.get_all(REFERER).iter().collect::<Vec<_>>();
    if referers.len() != 1 {
        return Err(OidcError::invalid_request());
    }
    let referer = referers[0]
        .to_str()
        .map_err(|_| OidcError::invalid_request())?;
    same_origin(&state.config.server.issuer, referer)
}

fn same_origin(issuer: &Url, candidate: &str) -> OidcResult<()> {
    let candidate = Url::parse(candidate).map_err(|_| OidcError::invalid_request())?;
    if candidate.scheme() != issuer.scheme()
        || candidate.host_str() != issuer.host_str()
        || candidate.port_or_known_default() != issuer.port_or_known_default()
    {
        return Err(OidcError::invalid_request());
    }
    Ok(())
}

async fn verify_transaction_binding(
    state: &AppState,
    transaction_id: &str,
    headers: &HeaderMap,
) -> OidcResult<()> {
    if transaction_id.len() > 64 {
        return Err(OidcError::invalid_request());
    }
    let binding = transaction_cookie(headers)?;
    let expected = state.keys.hmac("browser-binding", binding.as_bytes());
    let row = state.db.query_one(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "SELECT browser_binding_hmac FROM auth_transactions WHERE id = ? AND datetime(expires_at) > CURRENT_TIMESTAMP",
        [transaction_id.to_owned().into()],
    )).await.map_err(|_| OidcError::server_error())?.ok_or_else(OidcError::invalid_request)?;
    let actual: Vec<u8> = row
        .try_get("", "browser_binding_hmac")
        .map_err(|_| OidcError::server_error())?;
    if actual.as_slice().ct_eq(expected.as_slice()).unwrap_u8() != 1 {
        return Err(OidcError::invalid_request());
    }
    Ok(())
}

async fn verify_csrf(state: &AppState, transaction_id: &str, csrf: &str) -> OidcResult<()> {
    let expected = state.keys.hmac("csrf", csrf.as_bytes());
    let row = state.db.query_one(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "SELECT csrf_hmac FROM auth_transactions WHERE id = ? AND datetime(expires_at) > CURRENT_TIMESTAMP",
        [transaction_id.to_owned().into()],
    )).await.map_err(|_| OidcError::server_error())?.ok_or_else(OidcError::invalid_request)?;
    let actual: Vec<u8> = row
        .try_get("", "csrf_hmac")
        .map_err(|_| OidcError::server_error())?;
    if actual.as_slice().ct_eq(expected.as_slice()).unwrap_u8() != 1 {
        return Err(OidcError::invalid_request());
    }
    Ok(())
}

fn transaction_cookie(headers: &HeaderMap) -> OidcResult<String> {
    let cookies = headers.get_all(COOKIE).iter().collect::<Vec<_>>();
    if cookies.len() != 1 {
        return Err(OidcError::invalid_request());
    }
    let raw = cookies[0]
        .to_str()
        .map_err(|_| OidcError::invalid_request())?;
    let values = raw
        .split(';')
        .filter_map(|part| part.trim().split_once('='))
        .filter(|(name, _)| *name == "__Host-obop-tx")
        .map(|(_, value)| value)
        .collect::<Vec<_>>();
    if values.len() != 1 || values[0].len() > 128 {
        return Err(OidcError::invalid_request());
    }
    Ok(values[0].to_owned())
}

fn single_bearer(headers: &HeaderMap) -> OidcResult<&str> {
    let values = headers.get_all(AUTHORIZATION).iter().collect::<Vec<_>>();
    if values.len() != 1 {
        return Err(OidcError::invalid_token());
    }
    values[0]
        .to_str()
        .map_err(|_| OidcError::invalid_token())?
        .strip_prefix("Bearer ")
        .ok_or_else(OidcError::invalid_token)
}

fn parse_unique_form(raw: &str) -> OidcResult<HashMap<String, String>> {
    if raw.len() > 8192 || !valid_percent_encoding(raw.as_bytes()) {
        return Err(OidcError::invalid_request());
    }
    let mut result = HashMap::new();
    for (key, value) in url::form_urlencoded::parse(raw.as_bytes()) {
        if key.len() > 128
            || value.len() > 2048
            || key.chars().chain(value.chars()).any(char::is_control)
        {
            return Err(OidcError::invalid_request());
        }
        if result
            .insert(key.into_owned(), value.into_owned())
            .is_some()
        {
            return Err(OidcError::invalid_request());
        }
    }
    Ok(result)
}

fn required<'a>(params: &'a HashMap<String, String>, name: &str) -> OidcResult<&'a str> {
    params
        .get(name)
        .filter(|value| !value.is_empty())
        .map(String::as_str)
        .ok_or_else(OidcError::invalid_request)
}

fn parse_scopes(raw: &str, client: &ClientConfig) -> OidcResult<Vec<String>> {
    let scopes = raw
        .split_ascii_whitespace()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let unique = scopes.iter().collect::<HashSet<_>>();
    if scopes.is_empty()
        || unique.len() != scopes.len()
        || !scopes.iter().any(|scope| scope == "openid")
        || scopes.iter().any(|scope| !client.scopes.contains(scope))
    {
        return Err(OidcError::invalid_request());
    }
    Ok(scopes)
}

fn is_base64url(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn valid_percent_encoding(value: &[u8]) -> bool {
    let mut index = 0;
    while index < value.len() {
        if value[index] == b'%' {
            if index + 2 >= value.len()
                || !value[index + 1].is_ascii_hexdigit()
                || !value[index + 2].is_ascii_hexdigit()
            {
                return false;
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    true
}

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

fn account_page(transaction: &str, csrf: &str, client: &str) -> String {
    format!(
        r#"<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>使用 QQ 登录</title></head><body><main><h1>使用 QQ 登录</h1><p>客户端：{}</p><form method="post" action="/login/{}"><input type="hidden" name="csrf" value="{}"><label>QQ 账号 <input name="qq" inputmode="numeric" pattern="[0-9]{{5,20}}" required maxlength="20" autocomplete="username"></label><button type="submit">继续</button></form></main></body></html>"#,
        escape_html(client),
        escape_html(transaction),
        escape_html(csrf)
    )
}

fn waiting_page(transaction: &str, code: &str, expires: OffsetDateTime) -> String {
    format!(
        r#"<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>等待验证</title><script src="/assets/wait.js" defer></script></head><body><main id="wait" data-events="/login/{}/events" data-consent="/consent/{}"><h1>私聊 bot 完成验证</h1><p>请从刚才填写的 QQ 账号私聊 bot，并完整发送：</p><code>OBOP {}</code><p>有效期至 <time>{}</time></p><p id="status">等待私聊验证码……</p></main></body></html>"#,
        escape_html(transaction),
        escape_html(transaction),
        escape_html(code),
        escape_html(&expires.to_string())
    )
}

fn consent_html(
    transaction: &str,
    csrf: &str,
    client_name: &str,
    client_id: &str,
    scopes: &str,
) -> String {
    format!(
        r#"<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>授权确认</title></head><body><main><h1>授权确认</h1><p>{}（<code>{}</code>）请求以下权限：</p><ul>{}</ul><form method="post" action="/consent/{}"><input type="hidden" name="csrf" value="{}"><button name="decision" value="allow" type="submit">允许</button><button name="decision" value="deny" type="submit">拒绝</button></form></main></body></html>"#,
        escape_html(client_name),
        escape_html(client_id),
        scopes
            .split_whitespace()
            .map(|scope| format!("<li>{}</li>", escape_html(scope)))
            .collect::<String>(),
        escape_html(transaction),
        escape_html(csrf)
    )
}

pub async fn wait_script() -> impl IntoResponse {
    (
        [
            ("content-type", "application/javascript; charset=utf-8"),
            ("cache-control", "public, max-age=86400"),
        ],
        r#"const root=document.getElementById('wait');const status=document.getElementById('status');const source=new EventSource(root.dataset.events);source.addEventListener('status',(event)=>{if(event.data==='verified'){source.close();location.assign(root.dataset.consent)}else if(event.data==='expired'||event.data==='failed'){source.close();status.textContent='验证已结束，请重新发起登录。'}});"#,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_and_bad_percent_parameters() {
        assert!(parse_unique_form("client_id=a&client_id=b").is_err());
        assert!(parse_unique_form("state=%ZZ").is_err());
    }

    #[test]
    fn html_escaping_is_context_safe_for_text_and_attributes() {
        assert_eq!(
            escape_html("<x a='b'>&\""),
            "&lt;x a=&#x27;b&#x27;&gt;&amp;&quot;"
        );
    }
}
