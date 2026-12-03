# MCP 服务端部署说明

本网关的接入面经 athsdk 的 MCP 服务对外提供：一份服务覆盖所有支持 MCP 的客户端与平台（DSH、华为九问、Dify、Coze、Claude Desktop、Cursor、阿里百炼、百度千帆等）。两份智能体接入指南（《DSH智能体接入指南》《九问智能体接入指南》）引用的 `streamable-http :9131` 远程模式，部署方法即本篇。

- SDK 侧正本：[tanbopiao/ath-sdk-python](https://github.com/tanbopiao/ath-sdk-python)（README「MCP 服务」章节），本篇为网关侧同步副本，口径一致。
- 实测基线：本地网关端到端 8/8；DSH 经 dsh-mcp-client 桥接实测 9/9；九问经 openjiuwen StdioClient 实测 8/8。

## 一、安装与启动

```bash
pip install "ath-sdk-python[mcp]"        # 可选增强；不装也不影响主包零依赖

# stdio（桌面客户端 / DSH / 九问本地拉起）
ATH_GATEWAY=https://gateway.example.com \
ATH_CLIENT_ID=... ATH_CLIENT_SECRET=... ATH_CLIENT_DID=... \
python -m ath_sdk.mcp_server

# streamable-http（远程平台：百炼 / 千帆工作流 / Dify 等），端点为 http://<host>:9131/mcp
python -m ath_sdk.mcp_server --transport streamable-http --port 9131
```

## 二、环境变量

| 变量 | 作用 |
|---|---|
| `ATH_GATEWAY` | 网关地址 |
| `ATH_CLIENT_ID` / `ATH_CLIENT_SECRET` | 接入方凭证（`client_secret` 只在注册响应中返回一次，从密钥管理取用） |
| `ATH_CLIENT_DID` | 接入方 DID |
| `ATH_USER_ID` | 代表的用户标识 |
| `ATH_USER_CONFIRM_SECRET` | 设置后由服务就每次授权请求现算确认证明 |
| `ATH_MCP_ALLOWED_PREFIXES` | `ath_request` 放行的路径前缀（逗号分隔），保持最小放行 |

## 三、工具清单

| 工具 | 说明 |
|---|---|
| `ath_handshake` | 九步握手到令牌一步就绪 |
| `ath_request` | 带令牌访问受保护端点，默认仅放行 `/ath/protected/` 前缀 |
| `ath_verify` | 令牌校验 |
| `ath_status` | 配置与令牌状态，密钥零回显 |

## 四、部署形态选择

| 场景 | 传输 | 说明 |
|---|---|---|
| 桌面客户端（Claude Desktop / Cursor / Windsurf / Zed / Continue 等） | stdio | 客户端本地拉起服务进程，配置样例见《客户端与平台配置样例》 |
| DSH / 九问本地接入 | stdio | 经各自 MCP 客户端桥拉起，见对应接入指南 |
| 远程平台（Dify / Coze / 百炼 / 千帆 / ChatGPT 等） | streamable-http | 服务端以 `--transport streamable-http --port 9131` 常驻，平台填 `http://<host>:9131/mcp` 端点 |

HTTP 端点暴露到内网/公网时，前置反向代理做认证与 TLS。

## 五、集成矩阵

| 接入面 | 方式 | 状态 |
|---|---|---|
| LangChain / LangGraph | `athsdk[langchain]` 工具集成 | ✅ 已验证（真实网关端到端） |
| DeepSeek Harness（DSH） | `athsdk[mcp]` MCP 服务（stdio） | ✅ 已验证（dsh-mcp-client 桥接实测 9/9，见《DSH智能体接入指南》） |
| 九问（openJiuwen / JiuwenSwarm） | `athsdk[mcp]` MCP 服务（stdio） | ✅ 已验证（openjiuwen StdioClient 实测 8/8，见《九问智能体接入指南》） |
| MCP 客户端与平台（Dify / Coze / Claude Desktop / Cursor / 百炼 / 千帆等） | `athsdk[mcp]` MCP 服务（stdio + streamable-http） | ✅ 已验证（本地网关端到端 8/8；配置样例见《客户端与平台配置样例》） |
| LlamaIndex / AutoGen / OpenAI Agents SDK / CrewAI | 各框架 MCP 客户端接入本服务 | 按需薄适配 |

## 六、安全约定

- 凭证外置：`client_secret` 不落盘、不打印，经环境变量或密钥管理注入。
- 确认凭证动态签发：每次授权请求由网关运营方就 `request_id + user_id` 现算现发，无法预置或重放。
- 最小权限：只请求业务需要的 scope；越权项会被网关三方权限交集拦截。
