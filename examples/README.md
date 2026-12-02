# 对接示例：从官方套件到真实网关

> 面向拿着 [官方套件](https://github.com/ath-protocol/agent-trust-handshake-protocol)（demo/ 演示与规范文档）想接入真实 ATH 网关的开发者。本示例补齐官方演示未覆盖的对接侧能力：真实 HTTP 调用、网关错误响应处理（重点：确认通道未配置的 503 与缺确认凭证的 403）、预授权凭证替代路径。

## 一、官方套件与本示例的关系

官方仓 `demo/ath_simple_demo.py` 为单机模拟演示（截至 2026-12-02 官方套件版本）：客户端与服务端是同一进程内的两个对象，消息不经过网络，也没有错误处理——拿到真实网关的 401/403/503 响应时无从下手。本示例（`ath_gateway_client.py`）保持官方九步握手的步骤编号与消息语义不变，把「步骤间交互」换成真实 HTTP/JSON，并补上网关对接主流程重点错误的逐类处理。对照关系：

| 官方演示步骤 | 本示例对应 | 差异 |
| --- | --- | --- |
| Step 1-2 握手请求/响应 | `POST /ath/handshake/init` | 真实 HTTP；nonce 单次有效，重放被 409 拒绝（旧版网关为 401） |
| Step 3-4 身份证明/结果 | `POST /ath/handshake/verify` | 证明 = HMAC-SHA256(client_secret, 服务端 nonce)，非模拟签名 |
| Step 5-6 scope 请求/用户确认 | `POST /ath/auth/request` | 服务方生成待确认授权，等用户侧凭证通道投票 |
| Step 7-8 确认结果 | `POST /ath/auth/confirm` | 需确认凭证；未配置通道返回 503（见第三节） |
| Step 9 令牌 | `POST /ath/token` | 真实令牌，可访问受保护资源、可吊销 |
| （官方未覆盖） | 注册、发现文档、受保护访问、吊销 | 本示例补齐 |

## 二、快速开始

```bash
# 线上网关（内置只读演示凭证，零配置）
python3 examples/ath_gateway_client.py --base-url https://api.huodouai.com

# 自建网关全流程（自备注册凭证；有确认密钥则走完整确认）
python3 examples/ath_gateway_client.py --base-url http://127.0.0.1:9130 \
    --name <账号名> --registration-proof <注册凭证> [--confirm-secret <确认密钥>]
```

内置演示凭证为只读权限（`a2a:discover`），凭证说明与申请通道见 [docs/演示接入指南.md](../docs/演示接入指南.md)。

## 三、确认环节的两条设计内路径（重点）

「用户同意」是三方权限交集的第三票：Agent 请求 ∩ 用户同意 ∩ 服务策略。这一票必须由用户侧凭证通道投出，因此确认环节有两种设计内结果，客户端都应按指引处理而不是当作故障：

### 路径 A：网关未配置确认通道（HTTP 503 `confirmation_channel_not_configured`）

网关未配置确认密钥时，确认请求一律 503 拒绝（fail-closed）。客户端应提示接入方二选一：

1. 联系服务方开通确认通道；
2. 改用**预授权凭证**路径：服务方发放 `pre_authorization` 凭证后，授权请求带上 `pre_authorization` + `pre_issued_at`（Unix 秒），校验通过即视为用户已同意，无需再走确认请求。凭证有有效期（默认 86400 秒），过期或签名不符显式拒绝。

### 路径 B：确认通道在役但缺凭证（HTTP 403 `confirm_proof_required`）

确认凭证 = HMAC-SHA256(确认密钥, `"confirm:" + request_id + ":" + user_id`)，**每次授权请求动态生成**，无法预先内置。客户端应将 `request_id` 与 `user_id` 经服务方指定渠道（如申请邮箱）提交，取得凭证后重试 `/ath/auth/confirm`。

两条路径在示例代码中分别由 `classify_confirm()` 的对应分支承载，运行示例即可看到实际处理效果。其中预授权凭证路径为**指引说明**（本示例未内置对应参数，实际接入时按服务方发放的凭证拼入授权请求即可）；可执行演示以确认凭证路径为准——自建网关加 `--confirm-secret` 即走通全流程。

## 四、错误响应速查

| 响应 | 含义 | 客户端该做什么 |
| --- | --- | --- |
| 503 `registration_closed` | 注册通道未配置（fail-closed） | 联系服务方获取注册凭证，或用公布的演示凭证 |
| 403 `registration_proof_required` | 注册凭证不符 | 核对账号名与凭证（凭证只对特定账号名有效） |
| 409 `nonce_replayed` | 握手 nonce 重放（旧版网关为 401）| 每次握手生成新 nonce，勿复用 |
| 401 `identity_verification_failed` | 身份证明不符 | 核对 client_secret 与服务端 nonce |
| 401 `handshake_required` | 授权请求未挂在已验证握手上 | 先完成握手 verify，再发授权请求 |
| 401 `request_expired` | 授权请求过期（默认 600 秒） | 重新握手＋授权请求 |
| 503 `confirmation_channel_not_configured` | 确认通道未配置 | 见第三节路径 A |
| 403 `confirm_proof_required` | 缺确认凭证 | 见第三节路径 B |
| 401 `unauthorized`（detail: revoked/expired） | 令牌已吊销/过期 | 重新走全流程取新令牌 |
| 403 `forbidden`（detail: scope_not_granted） | 令牌无该 scope | 申请 scope 时对齐三方交集，勿越权访问 |

> 速查表覆盖对接主流程的重点错误；网关尚有其他错误形态（如 400 `invalid_request`、429 `too_many_requests` 等），处理思路相同：按 `error`/`detail` 字段判断后重试或调整请求。

## 五、与自助对齐工具的关系

本示例面向**接入方**：把流程走通、把错误处理做对。接入完成后，可用[自助对齐工具](../tools/ath_selfcheck.py)（`python3 tools/ath_selfcheck.py --base-url <网关>`）对网关做 22 项对齐自测并出报告页，两者配合构成「对接＋验证」闭环。
