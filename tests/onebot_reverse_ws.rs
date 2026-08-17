mod support;

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use http::StatusCode;
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use serde_json::{Value, json};
use support::napcat_fixture::{
    BOT_ID, BOT_TOKEN, GROUP_ID, USER_ID, answer_member_query, connect_napcat,
    receive_member_query, reverse_ws_request, spawn_test_server, wait_until_connected,
};
use time::{Duration as TimeDuration, OffsetDateTime, format_description::well_known::Rfc3339};
use tokio_tungstenite::{connect_async, tungstenite::Message};

#[tokio::test]
async fn universal_reverse_ws_fixture_answers_member_query() {
    let (state, address, server) = spawn_test_server().await;
    let mut napcat = connect_napcat(address, BOT_TOKEN).await;
    wait_until_connected(&state).await;

    let hub = state.onebot.clone();
    let membership = tokio::spawn(async move {
        hub.group_member(BOT_ID, GROUP_ID, USER_ID, Duration::from_secs(1))
            .await
    });

    let request = receive_member_query(&mut napcat).await;
    assert_eq!(
        request.pointer("/params/group_id").and_then(Value::as_str),
        Some(GROUP_ID)
    );
    assert_eq!(
        request.pointer("/params/user_id").and_then(Value::as_str),
        Some(USER_ID)
    );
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

    assert!(membership.await.unwrap().unwrap());
    server.abort();
}

#[tokio::test]
async fn private_message_fixture_completes_challenge() {
    let (state, address, server) = spawn_test_server().await;
    let mut napcat = connect_napcat(address, BOT_TOKEN).await;
    wait_until_connected(&state).await;

    let transaction_id = uuid::Uuid::now_v7().to_string();
    let expires = OffsetDateTime::now_utc() + TimeDuration::minutes(5);
    state
        .db
        .execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            r#"INSERT INTO auth_transactions
               (id, browser_binding_hmac, csrf_hmac, client_id, redirect_uri, scopes, nonce, code_challenge, status, expires_at)
               VALUES (?, ?, ?, 'test-client', 'https://client.example.test/callback', 'openid', 'nonce', ?, 'pending_qq', ?)"#,
            [
                transaction_id.clone().into(),
                vec![1_u8; 32].into(),
                vec![2_u8; 32].into(),
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
                expires.format(&Rfc3339).unwrap().into(),
            ],
        ))
        .await
        .unwrap();

    let challenge_state = state.clone();
    let challenge_transaction = transaction_id.clone();
    let challenge = tokio::spawn(async move {
        obop::auth::create_challenge(&challenge_state, &challenge_transaction, USER_ID).await
    });
    answer_member_query(&mut napcat).await;
    let challenge = challenge.await.unwrap().unwrap();

    let mut events = state.auth_events.subscribe();
    napcat
        .send(Message::Text(
            json!({
                "post_type": "message",
                "message_type": "private",
                "self_id": BOT_ID,
                "user_id": USER_ID,
                "raw_message": format!("OBOP {}", challenge.code),
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    answer_member_query(&mut napcat).await;

    let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(event.transaction_id, transaction_id);
    assert_eq!(event.status, "verified");
    let row = state
        .db
        .query_one(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT status FROM auth_transactions WHERE id = ?",
            [transaction_id.into()],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        row.try_get::<String>("", "status").unwrap(),
        "identity_verified"
    );
    server.abort();
}

#[tokio::test]
async fn private_message_fixture_locks_challenge_after_failed_attempt_limit() {
    let (state, address, server) = spawn_test_server().await;
    let mut napcat = connect_napcat(address, BOT_TOKEN).await;
    wait_until_connected(&state).await;

    let transaction_id = uuid::Uuid::now_v7().to_string();
    let expires = OffsetDateTime::now_utc() + TimeDuration::minutes(5);
    state
        .db
        .execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            r#"INSERT INTO auth_transactions
               (id, browser_binding_hmac, csrf_hmac, client_id, redirect_uri, scopes, nonce, code_challenge, status, expires_at)
               VALUES (?, ?, ?, 'test-client', 'https://client.example.test/callback', 'openid', 'nonce', ?, 'pending_qq', ?)"#,
            [
                transaction_id.clone().into(),
                vec![1_u8; 32].into(),
                vec![2_u8; 32].into(),
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
                expires.format(&Rfc3339).unwrap().into(),
            ],
        ))
        .await
        .unwrap();
    let challenge_state = state.clone();
    let challenge_transaction = transaction_id.clone();
    let challenge = tokio::spawn(async move {
        obop::auth::create_challenge(&challenge_state, &challenge_transaction, USER_ID).await
    });
    answer_member_query(&mut napcat).await;
    let challenge = challenge.await.unwrap().unwrap();
    let mut events = state.auth_events.subscribe();
    obop::auth::handle_onebot_event(
        state.clone(),
        BOT_ID,
        json!({
            "post_type": "message",
            "message_type": "private",
            "user_id": "20000003",
            "raw_message": "OBOP 0000-0000-0000-0000",
        }),
    )
    .await
    .unwrap();
    let row = state
        .db
        .query_one(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT attempts FROM qq_challenges WHERE transaction_id = ?",
            [transaction_id.clone().into()],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.try_get::<i64>("", "attempts").unwrap(), 0);

    for _ in 0..5 {
        napcat
            .send(Message::Text(
                json!({
                    "post_type": "message",
                    "message_type": "private",
                    "self_id": BOT_ID,
                    "user_id": USER_ID,
                    "raw_message": "OBOP 0000-0000-0000-0000",
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
    }

    let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(event.transaction_id, transaction_id);
    assert_eq!(event.status, "failed");
    let row = state
        .db
        .query_one(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT attempts, status FROM qq_challenges WHERE transaction_id = ?",
            [transaction_id.clone().into()],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.try_get::<i64>("", "attempts").unwrap(), 5);
    assert_eq!(row.try_get::<String>("", "status").unwrap(), "locked");

    napcat
        .send(Message::Text(
            json!({
                "post_type": "message",
                "message_type": "private",
                "self_id": BOT_ID,
                "user_id": USER_ID,
                "raw_message": format!("OBOP {}", challenge.code),
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), napcat.next())
            .await
            .is_err()
    );
    let row = state
        .db
        .query_one(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT status FROM auth_transactions WHERE id = ?",
            [transaction_id.into()],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.try_get::<String>("", "status").unwrap(), "expired");
    server.abort();
}

#[tokio::test]
async fn universal_reverse_ws_fixture_rejects_wrong_token() {
    let (_state, address, server) = spawn_test_server().await;
    let error = connect_async(reverse_ws_request(address, "wrong-token"))
        .await
        .unwrap_err();
    match error {
        tokio_tungstenite::tungstenite::Error::Http(response) => {
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
        other => panic!("fixture 期望 HTTP 401，实际为 {other}"),
    }
    server.abort();
}
