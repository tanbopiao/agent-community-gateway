# 紫府 · 可审计记忆机（社区中枢记忆层组件）

智能生态社区云端中枢的记忆层组件：事件流只追加、快照带指纹、可核验回放、四级 scope、跨会话接续。
与网关审计账本（哈希链留痕、离线重放）构成完整的可审计闭环——账本管「谁在何时被授权做了什么」，紫府管「跨会话可核验的记忆」。

- 来源：github.com/tanbopiao/zifu-memory（同步快照，2026-12-02）
- 许可：AGPL-3.0 默认 + 商业授权双许可，见本目录 [DUAL-LICENSE.md](DUAL-LICENSE.md)；本仓为内部自用部署，不触发对外分发义务
- 依赖：核心五个模块纯标准库零依赖；仅 `zifu_mcp_server.py` 需要 `mcp>=1.0`（评估/接入方经 MCP 使用时安装）
- 独立发布线不变：PyPI `zifu-memory`、官方 MCP Registry、GitHub `tanbopiao/zifu-memory` 照常维护，本目录为中枢内置副本
