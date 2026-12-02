# DeepSeek Harness（DSH）接入指南

本指南说明如何把 DeepSeek Harness（DSH）智能体接入本网关：用 DSH 官方 MCP
客户端桥 `@deepseek-ai/dsh-mcp-client` 拉起 athsdk 的 MCP 服务
（`python -m ath_sdk.mcp_server`），智能体即可通过四个 MCP 工具完成
注册→九步握手→授权→令牌→受保护访问全流程。

- SDK 侧正本：[tanbopiao/ath-sdk-python](https://github.com/tanbopiao/ath-sdk-python)
  （`docs/dsh-integration.md`），本篇为网关侧同步副本，实测口径一致。
- 实测基线：`@deepseek-ai/dsh-mcp-client@0.2.2-rc.5`（next 预览通道，
  2026-12 实测，对本地 ATH 网关端到端 9/9 全绿）。

## 实测结论

在真实 cordis Context（`ToolsService` + `systemPrompt` 服务）中加载 mcp-client
插件，stdio 拉起 `python -m ath_sdk.mcp_server`，对本地 ATH 网关完成端到端实测：

- 工具以 `mcp__ath__*` 命名注册：`mcp__ath__ath_handshake` /
  `mcp__ath__ath_request` / `mcp__ath__ath_verify` / `mcp__ath__ath_status`
- `ath_handshake` 九步握手到令牌就绪（`ok=true`，含 `hs_id` 与最终 scopes）
- `ath_request` 带令牌访问受保护端点成功
- `ath_status` 令牌缓存可见；客户端密钥与确认密钥全程零回显

## 配置样例

DSH 的 MCP 服务在部署配置中按条目声明（YAML 形态）：

```yaml
- id: mcp-ath
  name: '@deepseek-ai/dsh-mcp-client'
  config:
    serverName: ath
    transport: stdio
    command: python3
    args: ['-m', 'ath_sdk.mcp_server']
    cwd: /path/to/ath-sdk-python
    env:
      ATH_GATEWAY: https://your-gateway.example.com
      ATH_CLIENT_ID: <你的接入方 ID>
      ATH_CLIENT_SECRET: !!js process.env.ATH_CLIENT_SECRET
      ATH_CLIENT_DID: <你的接入方 DID>
      ATH_USER_ID: <用户标识>
      ATH_USER_CONFIRM_SECRET: !!js process.env.ATH_USER_CONFIRM_SECRET
      ATH_MCP_ALLOWED_PREFIXES: /ath/protected/
    failOnStartupError: false
    startupTimeoutMs: 30000
```

要点：

- `serverName` 决定工具命名空间（`mcp__ath__*`）；同一注册范围内须唯一。
- `env` 在净化后的环境变量之上合并；密钥建议用 `!!js process.env.*` 引用而非明文。
- `failOnStartupError: false` 时网关不可达只记日志、智能体照常启动（无 ATH 工具）；
  置 `true` 则启动失败即拒绝激活。
- 传输层也支持 `streamable-http`：把 `transport` 换成 `streamable-http` 并给
  `url: http://<host>:9131/mcp`，先以 `python -m ath_sdk.mcp_server --transport
  streamable-http --port 9131` 起服务端。

## 环境变量

与 MCP 服务端共用一套（见 athsdk README「MCP 服务」章节）：

| 变量 | 作用 |
|---|---|
| `ATH_GATEWAY` | 网关地址 |
| `ATH_CLIENT_ID` / `ATH_CLIENT_SECRET` | 接入方凭证 |
| `ATH_CLIENT_DID` | 接入方 DID |
| `ATH_USER_ID` | 代表的用户标识 |
| `ATH_USER_CONFIRM_SECRET` | 设置后每次授权请求现算确认证明 |
| `ATH_MCP_ALLOWED_PREFIXES` | `ath_request` 放行的路径前缀（逗号分隔） |

## 已知限制（预览期）

- DSH 处于开发者预览期，配置结构以当期版本为准；升级后如字段变化以
  [官方配置目录](https://github.com/deepseek-ai/deepseek-harness) 为准。
- MCP prompt 模板不支持；服务端 instructions 会并入系统提示词（有 32KB 上限）。
- stdio 启动会先拉起一个临时探测进程再起常驻进程，启动耗时略增。
