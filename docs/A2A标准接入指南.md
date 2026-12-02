# A2A 标准接入指南

本指南说明标准 A2A v1.0 客户端如何接入云端 A2A 网关：从卡片发现、发消息建任务到查询任务，全流程按 A2A 协议 v1.0 的 JSON-RPC 2.0 报文走通。

- 实测口径：2026-12-02 对公网网关（www.huodouai.com/a2a/）实测，标准 A2A v1.0 端到端闭环——`message/send` 真实建任务（`TASK-a6dddd38e789`，state=SUBMITTED），随即 `tasks/get` 查得同一任务。过程记录见《互通验证记录 网关×openJiuwen A2A v0.1》。
- 兼容层落地：2026-12-02 00:46 上线（`a2a_gateway.py` 标准 JSON-RPC 分支＋标准卡片字段补齐），原自定义语义零改动，回归探针 6 项全过。

## 一、接入前提

| 项 | 说明 |
|---|---|
| 网关状态 | `/a2a/status` 返回版本与在线状态（12-02 实测 v3.1.0 online） |
| 标准卡片 | `GET /.well-known/agent-card.json`，含顶层 `protocolVersion: "1.0"`、`url` 与 `supportedInterfaces`（含 `protocolBinding: "JSONRPC"` 接口，标准客户端可解析） |
| 写操作凭证 | `message/send` 等写操作需注册凭证（同源鉴权）或经 ATH 握手桥接的令牌；匿名请求得到规范 JSON-RPC 错误信封 |
| 注册通道 | `/a2a/register`（空探针返回 `name_required` 引导），外源节点注册经审核后获得完整能力 |

## 二、三步接入

### 1. 卡片发现

```
GET /.well-known/agent-card.json
```

标准客户端按卡片 `supportedInterfaces` 中 `protocolBinding` 为 `JSONRPC` 的接口取 `url`，作为消息端点。SDK 侧校验点（openJiuwen A2A C++ SDK 源码依据）：卡片必含 `name/description/version/capabilities/defaultInputModes/defaultOutputModes/skills/supportedInterfaces`，每个接口须有非空 `url/protocolBinding/protocolVersion`。

### 2. 发消息建任务

向卡片 `url` 发标准 JSON-RPC 2.0 报文：

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "message/send",
  "params": { "...": "A2A v1.0 MessageSendParams" }
}
```

- 同源鉴权通过：映射入任务队列，返回标准 A2A Task 对象（12-02 实测 state=SUBMITTED）。
- 匿名请求：返回规范错误信封 `{"jsonrpc":"2.0","error":{"code":-32001,...}}`，附注册引导；不返回非标准错误体。

### 3. 查询任务

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "tasks/get",
  "params": { "id": "TASK-..." }
}
```

同源或外源凭证查询；网关内部任务状态映射到 A2A 8 态任务状态机。未知方法返回 `-32601`。

## 三、鉴权与注册

- **注册**：外源节点经 `/a2a/register` 提交申请，审核通过后获得完整能力；注册为写操作，空探针返回 `name_required` 引导补全。
- **ATH 桥接**：本网关体系同时提供 ATH 1.0 可信握手网关（发现文档 `/.well-known/ath.json`），A2A 相关 scope 沿用 `a2a:` 前缀（`a2a:discover`、`a2a:tasks:read`、`a2a:tasks:write`、`truth:report`）。ATH 不替代 A2A 的任务协议，只治理其授权面（见《协议规范》第 9 节）。写操作经注册凭证或 ATH 握手令牌桥接，客户端接入方式见《演示接入指南》与 SDK 文档。

## 四、版本协商

标准客户端在请求头携带 `X-Protocol-Version`（单向声明）；网关忽略该头，不产生冲突，无需应答。

## 五、实测回归基线（2026-12-02 公网）

| # | 验证点 | 结果 |
|---|---|---|
| 1 | 卡片发现 200 | ✅ |
| 2 | SDK 必填字段全齐＋`JSONRPC` 绑定存在，模拟解析通过 | ✅ |
| 3 | 匿名 `message/send` → 标准信封 `-32001` | ✅ |
| 4 | 未知方法 → `-32601` | ✅ |
| 5 | 匿名 `tasks/get` → `-32001` | ✅ |
| 6 | 原有链路（`/a2a/tasks/stats`、`/a2a/register`、`/a2a/status`）零破坏 | ✅ |
| 7 | 端到端：持凭证 `message/send` 建任务＋`tasks/get` 查得同一任务 | ✅ |

## 六、边界与说明

- 本指南只描述已实现并实测的设计；未注册外源节点的完整注册审核流程以网关实际引导为准。
- 上游 A2A SDK 如有更新，以其最新版本为准。
