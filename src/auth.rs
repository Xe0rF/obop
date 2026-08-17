use std::time::Duration;

use anyhow::{Result, bail};
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement, TransactionTrait};
use serde_json::Value;
use time::{Duration as TimeDuration, OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

use crate::{
    app::{AppState, AuthEvent},
    config::MembershipMode,
    crypto::{parse_verification_message, verification_code},
};

pub struct Challenge {
    pub code: String,
    pub expires_at: OffsetDateTime,
}

pub async fn create_challenge(
    state: &AppState,
    transaction_id: &str,
    qq_user_id: &str,
) -> Result<Challenge> {
    if qq_user_id.is_empty()
        || qq_user_id.len() > 20
        || !qq_user_id.bytes().all(|byte| byte.is_ascii_digit())
    {
        bail!("QQ 账号格式无效");
    }
    let bot_self_id = state
        .onebot
        .connected_bot(&state.config.onebot.bots)
        .await
        .ok_or_else(|| anyhow::anyhow!("验证服务暂不可用"))?;
    if !is_eligible(state, &bot_self_id, qq_user_id).await? {
        bail!("该账号暂不可用于登录");
    }

    let code = verification_code();
    let expires_at =
        OffsetDateTime::now_utc() + TimeDuration::seconds(state.config.login.ttl_seconds as i64);
    let qq_hmac = state.keys.hmac("qq-lookup", qq_user_id.as_bytes());
    let code_hmac = state.keys.hmac("verification-code", code.as_bytes());
    state
        .db
        .execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            r#"INSERT INTO qq_challenges
           (id, transaction_id, qq_lookup_hmac, bot_self_id, code_hmac, status, expires_at)
           VALUES (?, ?, ?, ?, ?, 'pending', ?)"#,
            [
                Uuid::now_v7().to_string().into(),
                transaction_id.to_owned().into(),
                qq_hmac.to_vec().into(),
                bot_self_id.into(),
                code_hmac.to_vec().into(),
                expires_at.format(&Rfc3339)?.into(),
            ],
        ))
        .await?;
    Ok(Challenge { code, expires_at })
}

pub async fn handle_onebot_event(state: AppState, bot_self_id: &str, event: Value) -> Result<()> {
    if event.get("post_type").and_then(Value::as_str) != Some("message")
        || event.get("message_type").and_then(Value::as_str) != Some("private")
    {
        return Ok(());
    }
    let user_id = id_as_string(event.get("user_id"))
        .ok_or_else(|| anyhow::anyhow!("私聊事件缺少 user_id"))?;
    let text = event
        .get("raw_message")
        .and_then(Value::as_str)
        .or_else(|| event.get("message").and_then(Value::as_str))
        .ok_or_else(|| anyhow::anyhow!("私聊事件不含纯文本消息"))?;
    let Some(code) = parse_verification_message(text) else {
        return Ok(());
    };

    let code_hmac = state.keys.hmac("verification-code", code.as_bytes());
    let qq_hmac = state.keys.hmac("qq-lookup", user_id.as_bytes());
    let row = state
        .db
        .query_one(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            r#"SELECT transaction_id, code_hmac FROM qq_challenges
           WHERE qq_lookup_hmac = ? AND bot_self_id = ?
             AND status = 'pending' AND datetime(expires_at) > CURRENT_TIMESTAMP
           ORDER BY code_hmac = ? DESC, expires_at DESC
           LIMIT 1"#,
            [
                qq_hmac.to_vec().into(),
                bot_self_id.to_owned().into(),
                code_hmac.to_vec().into(),
            ],
        ))
        .await?;
    let Some(row) = row else {
        return Ok(());
    };
    let transaction_id: String = row.try_get("", "transaction_id")?;
    let expected_code_hmac: Vec<u8> = row.try_get("", "code_hmac")?;

    if expected_code_hmac != code_hmac {
        record_failed_attempt(&state, &transaction_id).await?;
        return Ok(());
    }

    if !is_eligible(&state, bot_self_id, &user_id).await? {
        return Ok(());
    }

    let txn = state.db.begin().await?;
    let challenge = txn.execute(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        r#"UPDATE qq_challenges SET status = 'consumed', consumed_at = CURRENT_TIMESTAMP
           WHERE transaction_id = ? AND status = 'pending' AND datetime(expires_at) > CURRENT_TIMESTAMP"#,
        [transaction_id.clone().into()],
    )).await?;
    if challenge.rows_affected() != 1 {
        txn.rollback().await?;
        return Ok(());
    }
    let auth = txn.execute(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        r#"UPDATE auth_transactions SET status = 'identity_verified', verified_at = CURRENT_TIMESTAMP
           WHERE id = ? AND status = 'pending_qq' AND datetime(expires_at) > CURRENT_TIMESTAMP"#,
        [transaction_id.clone().into()],
    )).await?;
    if auth.rows_affected() != 1 {
        txn.rollback().await?;
        return Ok(());
    }
    ensure_user(&txn, &qq_hmac).await?;
    txn.commit().await?;
    let _ = state.auth_events.send(AuthEvent {
        transaction_id,
        status: "verified",
    });
    Ok(())
}

async fn record_failed_attempt(state: &AppState, transaction_id: &str) -> Result<()> {
    let txn = state.db.begin().await?;
    let changed = txn
        .execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            r#"UPDATE qq_challenges
               SET attempts = attempts + 1,
                   status = CASE WHEN attempts + 1 >= ? THEN 'locked' ELSE status END
               WHERE transaction_id = ? AND status = 'pending'
                 AND datetime(expires_at) > CURRENT_TIMESTAMP"#,
            [
                i64::from(state.config.login.max_code_attempts).into(),
                transaction_id.to_owned().into(),
            ],
        ))
        .await?;
    if changed.rows_affected() == 1 {
        let locked = txn
            .execute(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                r#"UPDATE auth_transactions SET status = 'expired'
                   WHERE id = ? AND status = 'pending_qq'
                     AND EXISTS (
                       SELECT 1 FROM qq_challenges
                       WHERE transaction_id = ? AND status = 'locked'
                     )"#,
                [
                    transaction_id.to_owned().into(),
                    transaction_id.to_owned().into(),
                ],
            ))
            .await?;
        txn.commit().await?;
        if locked.rows_affected() == 1 {
            let _ = state.auth_events.send(AuthEvent {
                transaction_id: transaction_id.to_owned(),
                status: "failed",
            });
        }
    } else {
        txn.rollback().await?;
    }
    Ok(())
}

async fn is_eligible(state: &AppState, bot_self_id: &str, user_id: &str) -> Result<bool> {
    let timeout = Duration::from_millis(state.config.onebot.action_timeout_ms);
    match state.config.eligibility.membership_mode {
        MembershipMode::Any => {
            for group_id in &state.config.eligibility.required_group_ids {
                if state
                    .onebot
                    .group_member(bot_self_id, group_id, user_id, timeout)
                    .await
                    .unwrap_or(false)
                {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        MembershipMode::All => {
            for group_id in &state.config.eligibility.required_group_ids {
                if !state
                    .onebot
                    .group_member(bot_self_id, group_id, user_id, timeout)
                    .await
                    .unwrap_or(false)
                {
                    return Ok(false);
                }
            }
            Ok(true)
        }
    }
}

async fn ensure_user(txn: &sea_orm::DatabaseTransaction, qq_hmac: &[u8; 32]) -> Result<()> {
    let id = Uuid::now_v7().to_string();
    let subject = Uuid::now_v7().to_string();
    txn.execute(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "INSERT OR IGNORE INTO users(id, subject, qq_lookup_hmac) VALUES (?, ?, ?)",
        [id.clone().into(), subject.into(), qq_hmac.to_vec().into()],
    ))
    .await?;
    txn.execute(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "INSERT OR IGNORE INTO onebot_identities(id, protocol, qq_lookup_hmac, user_id) SELECT ?, 'onebot11', ?, id FROM users WHERE qq_lookup_hmac = ?",
        [Uuid::now_v7().to_string().into(), qq_hmac.to_vec().into(), qq_hmac.to_vec().into()],
    )).await?;
    Ok(())
}

fn id_as_string(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(value)
            if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            Some(value.clone())
        }
        Value::Number(value) if value.as_u64().is_some() => Some(value.to_string()),
        _ => None,
    }
}
