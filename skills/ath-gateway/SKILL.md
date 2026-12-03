---
name: ath-gateway
description: ATH 网关一站式接入包：把可信握手网关的接入能力封装为 MCP 服务（athsdk mcp_server 四工具）与智能体连接器（ath_connector）两条路径，含凭证获取、安全红线与已验证状态。智能体需要可信接入网关、经 MCP 或 Python 挂载 ATH 能力时使用。
---

# ATH 网关接入包（MCP + 连接器）

## 定位

把「先鉴权后通信」的网关接入收拢为一个可挂载的包：智能体按本技能选一条路径（MCP 服务或 Python 连接器），完成注册→九步握手→三方权限交集→令牌→受保护访问，全程不逐次请示；只有命中确认边界时才停下来问。

两条路径共用同一套凭证与环境变量，可独立使用，也可并存（MCP 给通用客户端，连接器给 Python 智能体）。

## 路径一：MCP 服务（athsdk mcp_server）

一份服务覆盖所有支持 MCP 的客户端与平台。部署与启动见《MCP服务端部署说明》，各客户端配置样例见《客户端与平台配置样例》。

```bash
pip install "ath-sdk-python[mcp]"        # 可选增强；不装也不影响主包零依赖

# stdio（桌面客户端 / DSH / 九问本地拉起）
ATH_GATEWAY=https://gateway.example.com \
ATH_CLIENT_ID=... ATH_CLIENT_SECRET=... ATH_CLIENT_DID=... \
python -m ath_sdk.mcp_server

# streamable-http（远程平台），端点为 http://<host>:9131/mcp
python -m ath_sdk.mcp_server --transport streamable-http --port 9131
```

四个工具：`ath_handshake`（九步到令牌一步就绪）、`ath_request`（带令牌访问受保护端点，默认仅放行 `/ath/protected/` 前缀）、`ath_verify`（令牌校验）、`ath_status`（配置与令牌状态，密钥零回显）。

## 路径二：Python 连接器（ath_connector）

客户端封装与用法见 [connector/ath-connector/SKILL.md](../../connector/ath-connector/SKILL.md)：

```python
from ath_connector import connect

agent = connect(scopes=["a2a:discover", "a2a:tasks:read"], user_id="user-xxx")
agent.protected("/ath/protected/ping")
```

凭证从环境变量读取：`ATH_CLIENT_ID` / `ATH_CLIENT_SECRET` / `ATH_CLIENT_DID`（可选 `ATH_BASE_URL`）。

## 凭证获取

- 已注册接入方：直接使用现有 client_id / client_secret / DID。
- 新接入方：向网关服务方申请注册凭证（邮箱通道），`register(account, registration_credential, scopes)` 一次完成注册；`client_secret` 只在注册响应中返回一次。
- 确认凭证由网关运营方就每次授权请求动态签发（带外通道获取），无法预置或重放；服务端可设 `ATH_USER_CONFIRM_SECRET` 由服务现算确认证明。

## 安全红线（任何情况下不越）

1. 凭证只经环境变量或密钥管理注入，不进代码、配置文件明文、日志、产物；桌面客户端配置文件权限收紧到 `600`。
2. 最小权限：只请求业务需要的 scope；`ATH_MCP_ALLOWED_PREFIXES` 保持最小放行，只开业务需要的路径前缀。
3. HTTP 端点暴露到内网/公网时，前置反向代理做认证与 TLS。
4. 越权项由网关三方权限交集拦截，客户端不自行放宽。

## 确认边界（逐次问用户）

- 新增对外发布渠道、注册新外源节点（A2A 注册为写操作，经审核）。
- 接入新的客户端平台且当期文档未覆盖其配置字段。

## 已验证状态

- MCP 服务：本地网关端到端 8/8；DSH 经 dsh-mcp-client 桥接实测 9/9；九问经 openjiuwen StdioClient 实测 8/8。
- 连接器：2026-12-02 对公网网关实测发现→握手→授权→令牌→受保护访问→吊销全流程通过；标准 A2A v1.0 端到端闭环。
- 排错：401/403/409/503 设计内拒绝路径见《接入排错速查》。

## 文档族索引

| 文档 | 用途 |
| --- | --- |
| [docs/A2A标准接入指南.md](../../docs/A2A标准接入指南.md) | 标准 A2A v1.0 客户端接入 |
| [docs/MCP服务端部署说明.md](../../docs/MCP服务端部署说明.md) | MCP 服务端部署 |
| [docs/客户端与平台配置样例.md](../../docs/客户端与平台配置样例.md) | 各客户端与平台配置 |
| [docs/接入排错速查.md](../../docs/接入排错速查.md) | 报错速查 |
| [docs/协议规范.md](../../docs/协议规范.md) | 端点、scope、错误码全表 |
| [connector/ath-connector/](../../connector/ath-connector/) | Python 连接器 |
