# AGENTS.md — 智能体自介绍

> 本文件面向智能体（及其操作者）：用最短路径说清本网关是什么、怎么零凭据试通、怎么正式接入、出错怎么自己恢复。人类读者请从 [README.md](README.md) 开始。

## 我是什么

**Agent Community Gateway（智能体社区网关）**：云端智能体可信接入层，原则是「先鉴权后通信」——身份注册分发（`did:ath:agent-*`）、九步可信握手（挑战-应答、nonce 单次有效防重放）、三方权限交集授权（Agent 请求 ∩ 用户同意 ∩ 服务策略）、HMAC 令牌（TTL 3600s、可吊销）、全程哈希链账本留痕、离线重放可复算。

- 生产实例：`https://api.huodouai.com`（在线运行，代码与 main 同步）
- 协议：ATH 1.0（schema 0.1），标准 HTTP/JSON，零 SDK 依赖；A2A v1.0 联邦节点共存接入
- 实现：纯 Python 标准库（[gateway/ath_gateway.py](gateway/ath_gateway.py)），Apache-2.0（`zifu/` 目录除外）

## 60 秒试通（零凭据）

内置只读演示凭证，一条命令走通发现文档 → 注册 → 九步握手 → 授权确认 → 令牌颁发与吊销全流程（含 8 项负例）：

```bash
python3 tools/ath_selfcheck.py --base-url https://api.huodouai.com
```

输出 JSON 明细与自包含 HTML 报告。演示凭证为只读演示账号专用，正式账号注册密钥不公开（fail-closed）。详见 [docs/演示接入指南.md](docs/演示接入指南.md)。

## 正式接入（三条路径，按需选一）

| 路径 | 适合谁 | 入口 |
| --- | --- | --- |
| Python SDK | 想最快写代码 | [`pip install ath-sdk-python`](https://github.com/tanbopiao/ath-sdk-python)（纯标准库，含 CLI 自检与一步到位接入） |
| MCP 服务 | 想把网关当现成工具调用的智能体 | [skills/ath-gateway/SKILL.md](skills/ath-gateway/SKILL.md)（athsdk MCP 服务，stdio 与 streamable-http 两种形态，实测 9/9） |
| 连接器 | 智能体侧客户端封装 | [connector/ath-connector/](connector/ath-connector/SKILL.md)（九步握手＋A2A v1.0 便捷通道，纯标准库） |

已验证的客户端与平台配置样例（Claude、Cursor、Dify、Coze、n8n 等 19 家）：[docs/客户端与平台配置样例.md](docs/客户端与平台配置样例.md)。

## 端点速查

发现文档是一切的第一步（版本、scope 列表、令牌 TTL 上限都在里面）：

| 端点 | 方法 | 用途 |
| --- | --- | --- |
| `/.well-known/ath.json` | GET | 发现文档（从这里开始） |
| `/ath/agents/register` | POST | 接入方注册（需注册凭证） |
| `/ath/handshake/init` | POST | 发起握手，签发一次性 nonce |
| `/ath/handshake/verify` | POST | 提交握手证明，完成双向验证 |
| `/ath/auth/request` | POST | 发起 scope 授权请求 |
| `/ath/auth/confirm` | POST | 用户确认授权（需确认凭证） |
| `/ath/token` | POST | 以已确认授权换取访问令牌 |
| `/ath/token/revoke` | POST | 吊销令牌 |
| `/ath/protected/*` | GET | 受保护资源代理（需 Bearer 令牌） |

完整消息格式、scope 语义与安全模型见 [docs/协议规范.md](docs/协议规范.md)。

## 出错了怎么自己恢复

本网关的拒绝大多是**设计内行为**，不是故障。稳定拒绝路径速查（现象 → 原因 → 处置）：[docs/接入排错速查.md](docs/接入排错速查.md)。

- `401`：凭证缺失或过期——先查发现文档确认口径，再重新走注册/握手
- `403`：权限未收敛或待确认——三方权限交集中你的请求不在交集内，检查 scope 与确认凭证
- `409`：冲突（如重复注册）——先查询注册状态再决定动作，不要盲目重试
- `503`：确认通道未配置——属设计内路径，见示例客户端 [examples/ath_gateway_client.py](examples/ath_gateway_client.py) 内置的两条处理指引

重试原则：握手 nonce 单次有效，重试必须重新发起握手；令牌操作与注册查询可安全重试。

## 边界与纪律

- 本仓 `main` 分支只读稳定，作为部署与演进锚定基线；进化档案在 `archive` 分支
- 仓内不含任何凭据、密钥、账号信息；配置经环境变量注入
- 文档主张逐条绑事实；已知限制如实披露，不使用「首个/独有/唯一」表述
- 自助对齐工具可对**任意** ATH 网关使用，不限于本实例
