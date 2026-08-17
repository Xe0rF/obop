use std::{collections::HashMap, sync::Arc, time::Duration};

use anyhow::{Result, bail};
use axum::{
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
    response::{IntoResponse, Response},
};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, RwLock, mpsc, oneshot};

use crate::{app::AppState, crypto::random_urlsafe};

#[derive(Clone, Default)]
pub struct OneBotHub {
    connections: Arc<RwLock<HashMap<String, Connection>>>,
    pending: Arc<Mutex<HashMap<String, Pending>>>,
}

#[derive(Clone)]
struct Connection {
    id: String,
    tx: mpsc::Sender<String>,
}

struct Pending {
    bot_self_id: String,
    sender: oneshot::Sender<Value>,
}

impl OneBotHub {
    pub async fn connected_bot_count(&self) -> usize {
        self.connections.read().await.len()
    }

    pub async fn connected_bot(&self, configured: &[crate::config::BotConfig]) -> Option<String> {
        let connections = self.connections.read().await;
        configured
            .iter()
            .find(|bot| connections.contains_key(&bot.self_id))
            .map(|bot| bot.self_id.clone())
    }

    pub async fn group_member(
        &self,
        bot_self_id: &str,
        group_id: &str,
        user_id: &str,
        timeout: Duration,
    ) -> Result<bool> {
        let connection = self
            .connections
            .read()
            .await
            .get(bot_self_id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("OneBot 当前未连接"))?;
        let echo = random_urlsafe(18);
        let (response_tx, response_rx) = oneshot::channel();
        self.pending.lock().await.insert(
            echo.clone(),
            Pending {
                bot_self_id: bot_self_id.to_owned(),
                sender: response_tx,
            },
        );
        let request = json!({
            "action": "get_group_member_info",
            "params": {"group_id": group_id, "user_id": user_id, "no_cache": true},
            "echo": echo,
        });
        if connection.tx.send(request.to_string()).await.is_err() {
            self.pending.lock().await.remove(&echo);
            bail!("OneBot 连接已断开");
        }
        let response = match tokio::time::timeout(timeout, response_rx).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) => bail!("OneBot 响应通道关闭"),
            Err(_) => {
                self.pending.lock().await.remove(&echo);
                bail!("OneBot 群成员查询超时");
            }
        };
        let ok = response.get("status").and_then(Value::as_str) == Some("ok")
            && response.get("retcode").and_then(Value::as_i64) == Some(0)
            && response
                .pointer("/data/user_id")
                .map(id_as_string)
                .as_deref()
                == Some(user_id)
            && response
                .pointer("/data/group_id")
                .map(id_as_string)
                .as_deref()
                == Some(group_id);
        Ok(ok)
    }

    async fn resolve_response(&self, bot_self_id: &str, value: &Value) -> bool {
        let Some(echo) = value.get("echo").and_then(Value::as_str) else {
            return false;
        };
        let mut pending = self.pending.lock().await;
        let Some(entry) = pending.get(echo) else {
            return false;
        };
        if entry.bot_self_id != bot_self_id {
            return true;
        }
        let Some(entry) = pending.remove(echo) else {
            return false;
        };
        let _ = entry.sender.send(value.clone());
        true
    }
}

pub async fn upgrade(
    State(state): State<AppState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let self_ids = headers.get_all("x-self-id").iter().collect::<Vec<_>>();
    let roles = headers.get_all("x-client-role").iter().collect::<Vec<_>>();
    let authorizations = headers.get_all(AUTHORIZATION).iter().collect::<Vec<_>>();
    if self_ids.len() != 1 || roles.len() != 1 || authorizations.len() != 1 {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(self_id) = self_ids[0].to_str() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(role) = roles[0].to_str() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(authorization) = authorizations[0].to_str() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if role != "Universal" {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(token) = authorization.strip_prefix("Bearer ") else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(bot) = state
        .config
        .onebot
        .bots
        .iter()
        .find(|bot| bot.self_id == self_id)
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if token
        .as_bytes()
        .ct_eq(bot.access_token.as_bytes())
        .unwrap_u8()
        != 1
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let self_id = self_id.to_owned();
    let max = state.config.onebot.max_frame_bytes;
    ws.max_message_size(max)
        .max_frame_size(max)
        .on_upgrade(move |socket| serve_socket(state, self_id, socket))
        .into_response()
}

async fn serve_socket(state: AppState, self_id: String, socket: WebSocket) {
    let connection_id = random_urlsafe(12);
    let (tx, mut rx) = mpsc::channel::<String>(64);
    state.onebot.connections.write().await.insert(
        self_id.clone(),
        Connection {
            id: connection_id.clone(),
            tx,
        },
    );
    tracing::info!(bot_self_id = %self_id, "OneBot 已连接");

    let (mut sender, mut receiver) = socket.split();
    loop {
        tokio::select! {
            outbound = rx.recv() => {
                let Some(outbound) = outbound else { break; };
                if sender.send(Message::Text(outbound.into())).await.is_err() { break; }
            }
            inbound = receiver.next() => {
                let Some(Ok(message)) = inbound else { break; };
                match message {
                    Message::Text(text) => {
                        let active = state
                            .onebot
                            .connections
                            .read()
                            .await
                            .get(&self_id)
                            .is_some_and(|connection| connection.id == connection_id);
                        if !active { break; }
                        let Ok(value) = serde_json::from_str::<Value>(&text) else { continue; };
                        if state.onebot.resolve_response(&self_id, &value).await { continue; }
                        let state = state.clone();
                        let self_id = self_id.clone();
                        tokio::spawn(async move {
                            if let Err(error) = crate::auth::handle_onebot_event(state, &self_id, value).await {
                                tracing::warn!(bot_self_id = %self_id, error = %error, "OneBot 事件处理失败");
                            }
                        });
                    }
                    Message::Ping(payload) => {
                        if sender.send(Message::Pong(payload)).await.is_err() { break; }
                    }
                    Message::Close(_) => break,
                    Message::Binary(_) | Message::Pong(_) => {}
                }
            }
        }
    }

    let mut connections = state.onebot.connections.write().await;
    if connections
        .get(&self_id)
        .is_some_and(|connection| connection.id == connection_id)
    {
        connections.remove(&self_id);
    }
    tracing::info!(bot_self_id = %self_id, "OneBot 已断开");
}

fn id_as_string(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        Value::Number(value) => value.to_string(),
        _ => String::new(),
    }
}
