---
name: ath-connector
description: Use this skill when an agent needs trusted access to the ATH gateway (authenticate-first gateway) — discovery, handshake, scoped authorization, token, protected calls, and standard A2A v1.0 messaging. Use when the user asks to connect an agent to the trusted gateway, verify gateway access, or send A2A messages through it.
---

# ATH 连接器

把「先鉴权后通信」的可信接入流程封装成一个客户端类，供智能体直接挂载使用。

## 何时使用

- 智能体需要经可信握手后访问网关受保护能力（真值上报、任务读写等）。
- 需要按标准 A2A v1.0 报文与网关互通（发现、发消息、查任务）。
- 评估或演示「智能体如何可信接入」时的一键接入。

## 快速开始

```python
from ath_connector import connect

agent = connect(scopes=["a2a:discover", "a2a:tasks:read"], user_id="user-xxx")
print(agent.final_scopes)                          # 三方交集后的最终权限
print(agent.protected("/ath/protected/ping"))      # 受保护探针
```

凭证从环境变量读取：`ATH_CLIENT_ID` / `ATH_CLIENT_SECRET` / `ATH_CLIENT_DID`（可选 `ATH_BASE_URL`）。

## 获取凭证

- 已注册代理：直接使用现有 client_id / client_secret / DID。
- 新的外部智能体：向网关服务方申请（邮箱通道），取得「注册凭证」后调用
  `ATHConnector.register(account, registration_credential, scopes)` 一次完成注册，
  拿到 client_id / client_secret / DID 后按环境变量配置。
- 授权确认环节如走带外通道，服务方会就每次请求动态签发确认凭证，
  传入 `confirm(scopes, confirm_credential=...)` 即可。

## 分步用法

```python
from ath_connector import ATHConnector

c = ATHConnector()
c.discover()                                        # 步骤0 发现文档
c.handshake()                                       # 步骤1-4 握手与身份互验
c.request_scopes(["a2a:discover"], user_id="u-1")   # 步骤5-6 授权请求
c.confirm(["a2a:discover"])                         # 步骤7-8 三方交集确认
c.get_token()                                       # 步骤9 令牌（自动缓存，TTL 3600s）
c.protected("/ath/protected/ping")
c.revoke()                                          # 吊销，令牌立即失效
```

## 安全约定

- 凭证只经环境变量或密钥管理注入，不写入代码、日志、产物。
- 令牌自动缓存，过期前 30 秒自动重取；用完建议 `revoke()`。
- 越权权限项会被网关三方交集拦截，无需客户端自行过滤。

## 已验证

- 2026-12-02 对公网网关（api.huodouai.com）实测：发现 → 握手 → 授权 → 令牌 → 受保护访问 → 吊销全流程通过；标准 A2A v1.0 端到端（message/send 建任务、tasks/get 查询）闭环。详见《互通验证记录 网关×openJiuwen A2A v0.1》。
