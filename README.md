# OneBot OIDC Provider (`obop`)

**OneBot OIDC Provider**：使用 OneBot 11 群成员资格和 QQ 私聊验证码完成 OIDC 登录。

obop 适合已经运行 NapCat、希望把特定 QQ 群成员接入 OIDC 应用的个人或小型组织。服务端由 Rust/Axum 与本地 SQLite 组成；NapCat 通过 Universal Reverse WebSocket 主动连接 obop，因此 NapCat 所在网络不需要公网 IP。

## 支持范围

- OIDC Authorization Code Flow，强制使用 PKCE S256；
- public client 和 confidential client；
- confidential client 的 refresh token rotation 与 family 撤销；
- access token introspection、按 client 隔离的撤销和 `/userinfo`；
- OneBot 11 Universal Reverse WebSocket；
- 按任一群或全部群检查成员资格；
- QQ 私聊一次性验证码、失败次数限制和显式 consent；
- 本地 SQLite migration、Ed25519 signing key 轮换与安全退休。

当前不支持 OneBot 12、正向 WebSocket、管理后台、动态 client 注册和标准 Profile Claims。`/userinfo` 只返回稳定的 `sub`。obop 不调用 `send_private_msg`、`send_group_msg` 或其他会向 QQ 主动发送内容的 action。

## 登录过程

1. OIDC client 发起 Authorization Code + PKCE 请求。
2. 用户在 obop 页面填写 QQ 号。
3. obop 通过已认证的 OneBot 连接查询群成员资格。
4. 页面显示一次性验证码，用户从该 QQ 账号私聊 bot：`OBOP XXXX-XXXX-XXXX-XXXX`。
5. obop 核对发送者、bot、验证码、有效期，并再次检查群成员资格。
6. 页面通过 SSE 进入 consent；用户允许后，obop 才签发 authorization code。

## 快速开始

准备公开域名与 HTTPS 反向代理，然后复制配置：

```bash
cp config.example.toml config.toml
$EDITOR config.toml
cargo run --release -- --config config.toml serve
```

首次 `serve` 会创建数据库、执行 migration，并生成应用 HMAC key 与初始 Ed25519 signing key。其他运维命令不会创建或迁移数据库。

运行时需要妥善保存：

- `obop` 可执行文件；
- `config.toml`，其中含 OneBot access token 和 confidential client secret；
- `obop.db`，其中含用户映射、授权状态、HMAC key 和 OIDC signing key。

`config.toml` 和 `obop.db` 都属于高敏感凭据，不能提交到 Git、写入镜像或由静态文件服务器暴露。

## NapCat 与 OIDC client

NapCat 侧创建 OneBot 11 **Universal Reverse WebSocket**：

- URL：`wss://auth.example.com/onebot/v11`
- Access Token：与对应 `[[onebot.bots]].access_token` 完全一致
- 连接角色：`Universal`

反向代理必须保留公开域名的 `Host`，并正确转发 WebSocket Upgrade。obop 使用配置中的固定 `issuer` 生成 URL，不读取 `Forwarded` 或 `X-Forwarded-*` 改写外部地址。

OIDC client 只可声明 `openid`；confidential client 还可声明 `offline_access`。redirect URI 按字符串逐字匹配。public client 与 confidential client 都必须使用 PKCE S256。

完整配置、反向代理、NapCat 接入与故障排查将在 [GitHub Wiki](https://github.com/Xe0rF/obop/wiki) 提供；Wiki 在首次发布前可能暂不可访问。

## 运维命令

```bash
# 启动；允许创建数据库并执行向上 migration
obop --config config.toml serve

# 只检查现有数据库的 schema 版本
obop --config config.toml migrate-status

# 只检查现有 SQLite 数据库的完整性
obop --config config.toml db-check

# 创建新 active key，并让旧 key 进入安全等待期
obop --config config.toml key-rotate

# 仅退休已经超过安全等待期的旧 key
obop --config config.toml key-retire
```

`/healthz` 表示进程能够响应，`/readyz` 检查 SQLite。NapCat 断线不会让 readiness 失败；应另外监控 `/metrics` 中的 `obop_onebot_connected_bots` 和 `obop_onebot_configured_bots`。

备份运行中的数据库时，请使用 SQLite online backup API，或停服后再复制。不要在写入期间直接复制 `obop.db`。

## Docker

```bash
cp config.example.toml config.toml
# 将 storage.database_path 改为 /var/lib/obop/obop.db
docker compose -f docker-compose.example.yml up --build
```

Compose 示例使用非 root 用户、只读根文件系统和 named volume，但不提供 TLS、反向代理、自动备份或 OneBot 就绪检查。

## 开发与验证

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-targets --all-features
cargo build --release --locked
```

`tests/` 中的 fixture 会像 NapCat 一样连接随机端口上的 Universal Reverse WebSocket，校验 action/echo、群成员查询、私聊验证码、锁定阈值和错误 token。测试不依赖真实 QQ 或 NapCat；发布到具体 NapCat 版本前，仍应进行一次真实连接冒烟测试。

## 许可证

GNU Affero General Public License v3.0 or later。通过网络提供修改版 obop 服务时，需按 AGPLv3 提供对应源代码。
