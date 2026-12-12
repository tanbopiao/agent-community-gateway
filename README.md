# 智能生态社区云端中枢 · 智能体互信网关 v0.1

[![门禁](https://github.com/tanbopiao/agent-community-gateway/actions/workflows/adjudication-sync.yml/badge.svg)](https://github.com/tanbopiao/agent-community-gateway/actions/workflows/adjudication-sync.yml) [![进化班次](https://github.com/tanbopiao/agent-community-gateway/actions/workflows/evolve.yml/badge.svg)](https://github.com/tanbopiao/agent-community-gateway/actions/workflows/evolve.yml) [![自洽](https://github.com/tanbopiao/agent-community-gateway/actions/workflows/self-conformance.yml/badge.svg)](https://github.com/tanbopiao/agent-community-gateway/actions/workflows/self-conformance.yml)

> Agent Community Gateway — Community Trust Hub
> 云端智能体可信接入层：「先鉴权后通信」——身份注册分发、标准协议握手、权限收敛、令牌颁发、行为约束、全程留痕。
>
> **定位说明（2026-12-02 起）**：本仓为智能生态社区的云端中枢与智能体互信网关，内部自用部署。原「评估材料集」定位退役，docs/ 下评估期文档转为内部参考；部署与运维以 [docs/部署运维手册.md](docs/部署运维手册.md) 为准。

[![遵循稷下公约](https://img.shields.io/badge/%E7%A8%B7%E4%B8%8B%E5%85%AC%E7%BA%A6-V1.0-4a7c59)](https://huodouai.com/agentcontent/charter.html) [![接入包](https://img.shields.io/badge/%E6%99%BA%E8%83%BD%E4%BD%93%E6%8E%A5%E5%8F%A3-spec.json-6b8e23)](https://huodouai.com/agentcontent/integrate.html)

本仓承载智能生态社区的智能体互信基础设施：社区内智能体经注册凭证通道领取 `did:ath:agent-*` 身份，九步可信握手实现双向身份互认、建立互信，三方权限交集收敛授权，令牌可吊销，全程哈希链账本留痕、离线重放可复算。

## 实况

- **生产网关**：`https://api.huodouai.com` 在线运行，代码与 main 同步。
- **进化班次**：每小时 23 分自动巡检，运行记录见 [Actions](https://github.com/tanbopiao/agent-community-gateway/actions)，留痕沉淀于 [archive 分支](https://github.com/tanbopiao/agent-community-gateway/tree/archive)。
- **自助对齐**：评审可一键实测网关全流程（发现文档/注册/九步握手/授权确认/令牌吊销，含 8 项负例）：

  ```bash
  python3 tools/ath_selfcheck.py --base-url https://api.huodouai.com
  ```

  内置只读演示凭证即可跑通，报告样例见 [docs/自助对齐报告 20261202.md](docs/自助对齐报告%2020261202.md)。

## 文档目录

| 文档 | 内容 |
| --- | --- |
| [docs/产品说明书.md](docs/产品说明书.md) | 产品定位、系统组成、两大能力逐项说明、实测指标、运行边界 |
| [docs/部署运维手册.md](docs/部署运维手册.md) | 部署架构、环境要求、进程管理、健康检查、审计日志、故障处置、升级回滚 |
| [docs/安全设计说明.md](docs/安全设计说明.md) | fail-closed、三方权限交集、哈希链账本可复算等安全设计与已知限制 |
| [docs/演示脚本与评估对象说明.md](docs/演示脚本与评估对象说明.md) | 七个演示场景、评估对象边界、统一表述口径 |
| [docs/演示接入指南.md](docs/演示接入指南.md) | 内置只读演示凭证，从公网真实走通注册→握手→授权→令牌全流程 |
| [docs/DSH智能体接入指南.md](docs/DSH智能体接入指南.md) | DeepSeek Harness（DSH）经官方 MCP 客户端桥接入本网关：athsdk MCP 服务实测 9/9，配置样例与环境变量 |
| [docs/九问智能体接入指南.md](docs/九问智能体接入指南.md) | 九问（openJiuwen）经 JiuwenSwarm MCP 通道接入本网关：athsdk MCP 服务实测 8/8，配置样例与版本注意 |
| [docs/A2A标准接入指南.md](docs/A2A标准接入指南.md) | 标准 A2A v1.0 客户端接入：卡片发现、message/send 建任务、tasks/get 查询，2026-12-02 公网端到端实测闭环 |
| [docs/MCP服务端部署说明.md](docs/MCP服务端部署说明.md) | athsdk MCP 服务端部署：stdio 与 streamable-http :9131 两种形态、环境变量、工具清单与集成矩阵 |
| [docs/客户端与平台配置样例.md](docs/客户端与平台配置样例.md) | Claude Desktop/Code、Cursor、Windsurf、Zed、Continue、ChatGPT、VS Code、Trae、Gemini CLI、Cherry Studio、CodeBuddy、Dify、Coze、百炼、千帆、智谱、Kimi、AgentCore、n8n 等客户端与平台的 MCP 配置样例 |
| [docs/接入排错速查.md](docs/接入排错速查.md) | 401/403/409/503 等设计内拒绝路径速查：现象→原因→处置，含 A2A 通道报文错误与通用排查顺序 |
| [docs/协议规范.md](docs/协议规范.md) | ATH 协议规范 v0.1 草案：端点清单、消息格式、scope、九步授权流程、错误码对照、安全模型与兼容性声明 |
| [docs/宗源体系协议溯源提炼.md](docs/宗源体系协议溯源提炼.md) | 宗源体系协议溯源对照参考：三份登记册、七大协议族与网关可借鉴模式（仅对照参考，不构成依赖） |
| [docs/治理闭环提炼.md](docs/治理闭环提炼.md) | 治理闭环对照参考：任务清单、absent/drift 偏差口径与偏差入闭环模式（仅对照参考，不构成依赖） |
| [docs/玉衡治理闭环提炼.md](docs/玉衡治理闭环提炼.md) | 玉衡治理闭环对照参考：七政清单、absent/drift 偏差口径与偏差入闭环模式（仅对照参考，不构成依赖） |

## 代码目录

| 文件 | 说明 |
| --- | --- |
| [gateway/ath_gateway.py](gateway/ath_gateway.py) | ATH 可信握手网关：发现文档、九步握手、三方权限交集、令牌颁发与吊销、审计账本。纯标准库，`python3 gateway/ath_gateway.py [端口]` 即起 |
| [gateway/l3_gateway.py](gateway/l3_gateway.py) | L3 靶场预约网关：受邀节点预约、攻防重放调度、判分汇总、得分单本人可取。依赖节点注册表（[examples/external_nodes.sample.json](examples/external_nodes.sample.json) 为示例格式） |
| [tools/stress_operator.py](tools/stress_operator.py) | 压测算子：selftest 判定线 → L1 吞吐基线 → L2 并发压测，配套 [constraint-runtime](https://github.com/tanbopiao/constraint-runtime) 使用（`--src` 指向其检出目录的 `src/`） |
| [connector/ath-connector/](connector/ath-connector/) | 社区集成 · ATH 连接器：智能体侧接入网关的客户端封装，九步握手＋A2A v1.0 便捷通道，纯标准库（[SKILL.md](connector/ath-connector/SKILL.md) 为智能体使用说明） |
| [skills/github-avatar/](skills/github-avatar/SKILL.md) | 社区技能 · GitHub 自动化分身：个人名下仓库的全流程自主代管（建仓发布、发布即配套、例行维护、限流应对），含自主执行边界、确认边界与安全红线（[SKILL.md](skills/github-avatar/SKILL.md)） |
| [skills/ath-gateway/](skills/ath-gateway/SKILL.md) | 社区技能 · ATH 网关接入包：把网关接入封装为 MCP 服务（athsdk mcp_server 四工具）与 Python 连接器两条路径，含凭证获取、安全红线与已验证状态（[SKILL.md](skills/ath-gateway/SKILL.md)） |
| [tools/ath_selfcheck.py](tools/ath_selfcheck.py) | ATH 1.0 自助对齐工具：对任意网关一键自测（发现文档/注册/握手/授权确认/令牌吊销，含 8 项负例），输出 JSON 明细与自包含 HTML 报告页；报告样例见 [docs/自助对齐报告 20261202.md](docs/自助对齐报告%2020261202.md) |
| [examples/ath_gateway_client.py](examples/ath_gateway_client.py) | 网关对接示例客户端：真实 HTTP 全流程（发现→注册→九步握手→授权→确认→令牌→受保护访问→吊销），内置确认环节两条设计内路径（503 未配置确认通道 / 403 待确认凭证）的处理指引；用法见 [examples/README.md](examples/README.md) |
| [zifu/](zifu/README.md) | 紫府 · 可审计记忆机（中枢记忆层组件）：事件流只追加、快照带指纹、可核验回放、四级 scope、跨会话接续；与网关审计账本构成可审计闭环。核心纯标准库，AGPL-3.0 双许可（内部自用部署） |

部署形态为网关模式：网关本机回环监听，经反向代理对外，后端服务零改动。配置经环境变量注入（`ATH_GATEWAY_DID`、`ATH_GATEWAY_ID`、`ATH_PUBLIC_BASE`、`L3_REGISTRY`、`L3_GATE_URL`、`L3_PORT` 等），默认值为通用占位。

## 核心设计一览

- **身份分发**：注册凭证通道发放 `did:ath:agent-*` 身份（未配置注册密钥即关闭，fail-closed）、九步可信握手（双向身份互认：挑战-应答、nonce 单次有效防重放）、三方权限交集（Agent 请求 ∩ 用户同意 ∩ 服务策略；用户同意由独立确认凭证通道或预授权凭证承载）、HMAC 令牌（TTL 3600s、三元组绑定）、可吊销。
- **协议适配**：ATH 1.0 schema 0.1 全套端点（发现文档、注册、握手、授权、令牌、注册查询）、A2A 联邦节点共存接入、标准 HTTP/JSON 零 SDK 依赖。
- **约束环境**：决策流经标准管线（身份 → 熔断 → 结算 → 围栏 → 影子 → 输出 → 台账），fail-closed，全程哈希链留痕、离线重放可复算。
- **流式透传**（2026-12-04）：`POST /ath/stream` SSE 透传通道——网关侧令牌鉴权＋`stream:invoke` scope 校验后，把请求体 `payload` 原样转发到服务端 env 配置的唯一上游（`ATH_STREAM_UPSTREAM_URL`，请求体不参与选址防 SSRF；上游凭证 `ATH_STREAM_UPSTREAM_TOKEN` 服务端注入不回显），上游 SSE 分片边收边转发，滚动 SHA-256 每 N 片（`ATH_STREAM_CHECKPOINT_CHUNKS`，默认 32）落审计检查点，客户端中断记 `stream_client_abort`、正常结束记 `stream_complete`。未配置上游即整条通道关闭（fail-closed）。端到端测试 `tests/test_stream_passthrough.py`（7 项）。

## 实测指标（2026-12-02，R1–R4 整改后）

- E2E：本地 72/72 全绿（含审计账本哈希链验链、防篡改核验、N4 链尾锚定、P7/P8 令牌与预授权整改、K1–K9 内核级缺陷整改、A1–A7 深扫整改、B1–B4 认证对齐整改（Ed25519 身份证明、握手签名覆盖扩展、版本协商、令牌四元组绑定），及 R1 限流审计采样、R3 混合格式账本链尾恢复、R4 L3 节点签名防重放三项正反合与 HMAC 评审整改；另桥接件套件 4/4、ed25519+statestore 12/12）；公网 14/14 为 P2 整改后口径。
- 压测（分层口径）：L1 吞吐 5 万笔基线约 1.6 万笔/秒（P99 0.132ms），为 stress_operator L1 约束运行时单进程内存判定口径，不含 HTTP 层，与网关 HTTP 吞吐不可直接比较；网关 HTTP 层吞吐另见 tests/bench_gateway.py（每秒千余请求量级）。L2 并发 8×5000 全过；16 线程加压压出并发竞态，修复后复测 3 轮全绿。

## 相关开源组件

- [ath-sdk-python](https://github.com/tanbopiao/ath-sdk-python) — ATH 1.0 轻量 Python 客户端 SDK（纯标准库零依赖，`pip install ath-sdk-python`，含 CLI 自检与一步到位接入）
- [constraint-runtime](https://github.com/tanbopiao/constraint-runtime) — 约束运行时组件集（多类组件＋标准管线）
- [agent-eval-engine](https://pypi.org/project/agent-eval-engine/) — 可验证评测引擎（PyPI / 官方 MCP Registry）

## 口径声明

- 本文档集只描述已实现并实测的设计；已知限制如实披露。
- 禁用「首个/独有/唯一」，统一表述为「截至检索日期公开范围内未检索到对位实现」。
- 不含任何凭据、密钥、账号信息；内部部署路径已做脱敏。
- 文档主张逐条绑事实：每条结论回答四问——证据（evidence）、强度（strength）、过度推断（overreach）、对方挑战点（challenge），逐项在案；口径见 [CONTRIBUTING.md](CONTRIBUTING.md) 发布前三关。

## 自动化进化内核

本仓内置寄生进化内核（`kernel/`）：每小时由 GitHub Actions 自动执行一轮「采集→打分→语义判读→归档」，观察清单见 `kernel/watchlist.json`（MCP 生态、配套运行时与头部智能体框架）。得分 ≥5 的高价值仓由思考核产出带观点判读意见；思考核不可用时自动降级为纯规则打分。凭据全部走平台 Secrets（`XING41_API_KEY`），不入仓明文。标准与打分口径沿用进化内核 V1.0（准入/打分/档案/触发/告警/纪律六节）。

> 档案与候裁提案沉淀在独立 `archive` 分支（`archive/`、`proposals/`，每小时自动追加）；`main` 分支保持只读稳定，作为部署与演进的锚定基线。

> 火斗云智AIOS监控与管控（2026-12-03 起）：火斗云智AIOS每小时进化循环对本内核加做三项体检——archive 分支静默超 2 小时、`evolve.yml` 工作流失败、候裁提案积压（超 10 条或最老未裁超 48 小时），异常按既有规则升级告知。候裁提案纳入火斗云智AIOS裁决范围：低风险提案（纯观察归档、清单微调）由火斗云智AIOS直接裁决入 `proposals/adjudications.json`（只增不覆盖，经 PR 到 main 由 `adjudication-sync` 自动同步）；中高风险提案（watchlist 增删、涉敏感方向）经聊天确认后裁决。管控只经裁决册与 PR，不直改 `kernel/` 代码。

## 许可

本仓除 `zifu/` 目录（AGPL-3.0 双许可组件，见其目录内许可文件）外，自 2026-12-02 起以 Apache-2.0 开源许可发布（评审硬伤⑥修复）：允许复制、传播、修改与衍生，须保留许可与归属声明；此前（v0.1 存档期）为评估用途私有版权，见 `v0.1.0` 标签存档。

<!-- PORTAL:START (auto portal links, do not remove) -->

---

<p align="center">🧩 <a href="https://www.modelscope.cn/profile/zongyuanroot">魔搭 · ModelScope 作品页</a></p>
<!-- PORTAL:END -->


## Contact / 联系

- Email: [195162494@qq.com](mailto:195162494@qq.com)
- Website / 官网: [huodouai.com](https://www.huodouai.com)


## FAQ

**What is agent-community-gateway?**
智能生态社区云端中枢 · 智能体互信网关 v0.1 (agent-community-gateway) — 本仓承载智能生态社区的智能体互信基础设施：社区内智能体经注册凭证通道领取 did:ath:agent-* 身份，九步可信握手实现双向身份互认、建立互信，三方权限交集收敛授权，令牌可吊销，全程哈希链账本留痕、离线重放可复算。. It is an original work of the tanbopiao preservation network, aligned with the network's curation standard and actively maintained.

**Who maintains this repository?**
The [tanbopiao preservation network](https://github.com/tanbopiao) — maintainer site: [huodouai.com](https://huodouai.com).

**Is this part of a larger network?**
Yes. It belongs to the [tanbopiao preservation network](https://github.com/tanbopiao), whose curation standard this repository follows; see [huodouai.com](https://huodouai.com) for the maintainer site.
