# AGENTS.md

本文件是本仓库的代理协作说明入口。请先阅读这里，再按项目架构、测试和发布边界操作。

## 项目定位

obop（OneBot OIDC Provider）是一个 Rust 单二进制 OIDC Provider：浏览器走 OIDC Authorization Code + PKCE，身份由 OneBot 11 bot 的群成员资格和 QQ 私聊一次性验证码确认。运行时使用本地 SQLite；NapCat 通过 Universal Reverse WebSocket 主动连接服务端。

产品边界以 `README.md` 和 `config.example.toml` 为准：不支持 OneBot 12、正向 WebSocket、管理后台或 bot 主动发送 QQ 消息。主仓库不放 Wiki 副本，中文运维手册在独立 GitHub Wiki 仓库中维护。

## 常用命令

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-targets --all-features
cargo test --locked --test onebot_reverse_ws
cargo test --locked --test http_security
cargo test --locked --test cli
cargo test --locked private_message_fixture_locks_challenge_after_failed_attempt_limit
cargo build --release --locked
docker build --tag obop:test .
```

CI 使用 Rust `1.97.1`，执行 fmt、Clippy、全部测试和 Docker build。涉及数据库、OIDC 或路由边界时运行完整测试集。

## 架构概览

- `src/main.rs` 只负责 CLI、配置加载、数据库/密钥初始化、监听和优雅退出；生产模块从 `src/lib.rs` 导出。
- `src/app.rs` 组装 Axum router、全局 `AppState`、Host/header/body 安全 middleware、探针和 Prometheus 文本指标。
- `src/oidc.rs` 实现 discovery、authorize、登录页/SSE、consent、token、userinfo、revoke、introspect。授权流程是状态机：`pending_qq → identity_verified → consented`，code 通过条件更新单次消费。
- `src/auth.rs` 处理 QQ challenge 创建、OneBot 私聊事件、群资格二次复核、验证码尝试计数和用户映射。验证码只保存域隔离 HMAC，不保存明文。
- `src/onebot.rs` 实现 OneBot 11 Universal Reverse WebSocket、单 bot active connection、action/echo pending 映射和严格响应身份校验。该模块不包含测试服务器或 NapCat fixture。
- `src/crypto.rs` 负责 Ed25519 JWT、JWKS、HMAC purpose separation、验证码格式、signing key 轮换和安全退休。retiring key 在安全窗口内仍必须能验签。
- `src/db/mod.rs` 使用内嵌、只追加的 SQLite migration。当前 schema 版本由 `LATEST_SCHEMA_VERSION` 表示；access token 撤销表保存 HMAC 化 jti，不能把 migration 改成隐式外部数据库依赖。
- `src/config.rs` 使用 TOML 和 `deny_unknown_fields` 校验固定 issuer、OneBot bot、群规则、OIDC client、scope 和 redirect URI。

## 测试组织

大型 OneBot/NapCat 模拟夹具位于 `tests/support/napcat_fixture.rs`，通过真实 HTTP WebSocket Upgrade 和随机端口测试协议边界。`tests/onebot_reverse_ws.rs` 覆盖连接、action/echo、私聊验证码、错误 token 和锁定；`tests/http_security.rs` 覆盖 Host、参数、metrics、introspection、撤销和 userinfo；`tests/cli.rs` 覆盖运维命令的数据库副作用边界。

不要把大型 server、临时 SQLite 或 NapCat client fixture 放回 `src/*` 的 `#[cfg(test)]` 模块；生产模块应保持可被集成测试引用但不携带测试基础设施。

## 数据库与运维语义

只有 `serve` 可以创建数据库并执行 migration。`migrate-status`、`db-check`、`key-rotate` 和 `key-retire` 都要求已有数据库；它们不能借机创建数据库、初始化 HMAC 或执行未知 schema 升级。修改 migration 时只追加新版本，并同步更新 CLI/测试/文档。

`/healthz` 表示进程可响应，`/readyz` 只检查 SQLite，不把 NapCat 短暂断线当作服务未就绪。OneBot 状态通过 `/metrics` 的低基数 gauge 观测。

## 文档和发布边界

主仓库只保留 README、配置示例和 Compose 示例，不创建 `docs/`。所有面向部署者的 Wiki 页面放在 `/home/frez79/obop.wiki`，远端创建前不要擅自伪造 Wiki 发布成功。执行 commit、push、tag、Release 或 Wiki 发布前先确认工作树、忽略文件和远端状态。

## Commit 约定

提交信息使用 Conventional Commits：type 标识保持英文，正文使用简体中文，技术术语保留英文。小改动使用简洁标题；涉及多个模块、安全语义、数据库 migration、协议行为或文档的大改动必须添加详细 commit body，说明主要变更和验证范围。常用格式：

```text
feat: 完成 obop OIDC Provider

说明跨模块变更、兼容性边界和验证命令。
```

