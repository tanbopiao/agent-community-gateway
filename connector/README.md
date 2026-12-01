# connector/ — 网关配套连接器

网关的客户端配套组件：让智能体以标准协议接入本网关。

## ath-connector

ATH 可信接入连接器（Python，纯标准库，零第三方依赖）。

- 九步可信握手全流程：发现 → 注册（可选）→ 握手互验 → 授权请求 → 三方交集确认 → 令牌 → 受保护访问 → 吊销
- 标准 A2A v1.0 便捷通道：经网关 JSON-RPC 兼容层发消息、建任务、查任务
- 凭证只经环境变量注入（`ATH_CLIENT_ID` / `ATH_CLIENT_SECRET` / `ATH_CLIENT_DID`），代码与文档不含任何密钥

用法见 [ath-connector/SKILL.md](ath-connector/SKILL.md)。

```python
from ath_connector import connect

agent = connect(scopes=["a2a:discover", "a2a:tasks:read"], user_id="user-xxx")
print(agent.final_scopes)
print(agent.protected("/ath/protected/ping"))
```

## 验证状态

2026-12-02 对公网网关实测：发现 → 握手 → 授权（动态确认凭证）→ 令牌 → 受保护访问 → 吊销全流程通过；标准 A2A v1.0 端到端（message/send 建任务、tasks/get 查询）闭环。
