#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
紫府 · 记忆插件 MCP 壳（V0.1）

命名：紫府——道统中仙人居所、仙籍府库（2026-11-29 用户拍板）。
定位：元神（智能体）的经验库藏。写入过闸、读取按级、回放沿时间轴。
本体：memory_machine.py（零依赖标准库）；本壳仅依赖 mcp 包。

工具面（刻意收窄，学 mem0 的极简接口）：
  zifu_write     写入一条经验（过紫府闸：疑似凭据/验证码/手机号/证件号/卡号一律拒写）
  zifu_search    按关键词检索
  zifu_events    按时间窗读事件流
  zifu_state     当前状态
  zifu_replay    任意时刻状态重建（可核验）
  zifu_export    打包冷备
  zifu_retention 分层保留报告

启动：zifu-mcp（pip 安装后自带命令行入口）
接入（宿主 mcpServers 配置）：
  {"mcpServers": {"zifu": {"command": "zifu-mcp", "args": []}}}
数据目录：环境变量 ZIFU_HOME（缺省 ~/.zifu）
"""

from __future__ import annotations

import json
import os
import re
import sys

import memory_machine as mm  # noqa: E402
import zifu_contract as zc  # noqa: E402
import zifu_index  # noqa: E402
import zifu_scope as zs  # noqa: E402
from mcp.server.fastmcp import FastMCP  # noqa: E402

mcp = FastMCP("zifu")

# 紫府闸：fail-closed。命中即拒，宁可不记，不可错记。
_DENY_PATTERNS = [
    ("手机号", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")),
    ("证件号", re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)")),
    ("银行卡号", re.compile(r"(?<!\d)\d{16,19}(?!\d)")),
    ("密钥凭据", re.compile(r"(?i)(api[_-]?key|secret|token|password|passwd|pwd)\s*[:=]\s*\S+")),
    ("验证码", re.compile(r"验证码\s*[:：]?\s*\d{4,8}")),
]


def _guard(entity: str, kind: str, payload: dict) -> None:
    blob = json.dumps({"entity": entity, "kind": kind, "payload": payload},
                      ensure_ascii=False)
    for label, pat in _DENY_PATTERNS:
        if pat.search(blob):
            raise ValueError(f"紫府闸拒写：疑似{label}，宁缺不错")


def _dump(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2, default=str)


@mcp.tool()
def zifu_write(entity: str, kind: str, payload: dict, source: str = "internal",
               scope: str = "org", session_id: str | None = None,
               agent_id: str | None = None, user_id: str | None = None) -> str:
    """写入一条经验记忆。source: internal=体系内部动作(正本完整) / external=外部观测(采样带证据)。
    scope 分级: org=人人可读(缺省) / agent=仅该agent / user=仅该user名下 / session=仅该会话。
    写入前过紫府闸。返回事件与来源指针（契约1：来源指针先行）。"""
    _guard(entity, kind, payload)
    ev = zs.write_scoped(entity=entity, kind=kind, payload=payload, source=source,
                         scope=scope, session_id=session_id,
                         agent_id=agent_id, user_id=user_id)
    pointer = {
        "event_file": mm.event_file_path(ev["ts"]),
        "ts": ev["ts"],
        "fingerprint": mm.state_fingerprint(ev),
    }
    return _dump({"event": ev, "pointer": pointer})


@mcp.tool()
def zifu_search(keyword: str, reader: dict | None = None) -> str:
    """按关键词精确检索记忆（实体级汇总）。reader 自报身份按分级读取；缺省只读 org 级。"""
    return _dump(mm.lookup(keyword))


@mcp.tool()
def zifu_semantic(query: str, top_k: int = 5, reader: dict | None = None) -> str:
    """文义检索：按意思找记忆（字符二元文义匹配，可插拔向量芯）。reader 自报身份按分级读取。"""
    return _dump(zifu_index.semantic_search(query, top_k=top_k, reader=reader))


@mcp.tool()
def zifu_hybrid(query: str, top_k: int = 5, reader: dict | None = None) -> str:
    """混合检索：关键词命中 + 文义 top-k 合并去重。reader 自报身份按分级读取。"""
    return _dump(zifu_index.hybrid_search(query, top_k=top_k, reader=reader))


# ---- 契约模式（五契约） ----

@mcp.tool()
def zifu_assert(fact_id: str, statement: str, entity: str, pointer: dict) -> str:
    """契约1+2：带来源指针登记事实（指针来自 zifu_write 的返回）。同 ID 重复登记是确定性错误；改口走 zifu_replace。"""
    _guard(entity, "fact", {"statement": statement})
    return _dump(zc.assert_fact(fact_id=fact_id, statement=statement, entity=entity, pointer=pointer))


@mcp.tool()
def zifu_replace(old_id: str, new_statement: str, reason: str, entity: str) -> str:
    """契约2：改口走 replace，旧事实标记 replaced 并留痕，历史不删。"""
    _guard(entity, "fact", {"new_statement": new_statement, "reason": reason})
    return _dump(zc.replace_fact(old_id=old_id, new_statement=new_statement, reason=reason, entity=entity))


@mcp.tool()
def zifu_retire(fact_id: str, reason: str) -> str:
    """事实退役：只标记不删除（账本只追加）。"""
    return _dump(zc.retire_fact(fact_id=fact_id, reason=reason))


@mcp.tool()
def zifu_facts(status: str | None = None) -> str:
    """列事实账本（status: active/replaced/retired，缺省全部）。"""
    return _dump(zc.list_facts(status=status))


@mcp.tool()
def zifu_inject(query: str | None = None, budget: int = 400) -> str:
    """契约3：硬预算装配上下文（字符预算，确定性结果，可复算）。query 提供时按文义相关性排序。"""
    return _dump(zc.inject(query=query, budget=budget))


@mcp.tool()
def zifu_view(at_ts: float | None = None) -> str:
    """契约5：一致视图——该时刻状态重建 + 当时仍有效的事实。"""
    return _dump(zc.view(at_ts=at_ts))


# ---- 分级读取与跨会话接续（V0.3） ----

@mcp.tool()
def zifu_events(since_ts: float = 0.0, until_ts: float | None = None,
                reader: dict | None = None) -> str:
    """按时间窗顺序读事件流（正本）。reader 自报身份按分级读取；缺省只读 org 级。"""
    return _dump(zs.filter_events(mm.read_events(since_ts=since_ts, until_ts=until_ts), reader))


@mcp.tool()
def zifu_handoff(session_id: str, summary: str, entity: str = "会话交接",
                 scope: str = "user", agent_id: str | None = None,
                 user_id: str | None = None) -> str:
    """会话收尾：写交接摘要（会话边界无关，供后续会话接续）。scope 不能是 session 级。"""
    _guard(entity, "session_handoff", {"summary": summary})
    return _dump(zs.handoff(session_id=session_id, summary=summary, entity=entity,
                            scope=scope, agent_id=agent_id, user_id=user_id))


@mcp.tool()
def zifu_resume(reader: dict, budget: int = 800, recent_limit: int = 10) -> str:
    """新会话开场：拉接续包——可见交接摘要优先＋active 事实＋近期可见事件，硬预算内确定性装配。
    reader 自报身份（session_id/agent_id/user_id）；无身份只给 org 级（fail-closed）。"""
    return _dump(zs.resume(reader=reader, budget=budget, recent_limit=recent_limit))


@mcp.tool()
def zifu_state() -> str:
    """当前记忆状态。"""
    return _dump(mm.current_state())


@mcp.tool()
def zifu_replay(at_ts: float | None = None) -> str:
    """从最近快照+事件流重建指定时刻状态（可核验）。at_ts 缺省为当前时刻。"""
    return _dump(mm.replay(at_ts=at_ts))


@mcp.tool()
def zifu_export() -> str:
    """打包冷备（供后续推魔搭私有仓）。"""
    return mm.pack()


@mcp.tool()
def zifu_retention() -> str:
    """分层保留报告（7天细粒度/90天整点/更久只留事件册与指纹）。"""
    return _dump(mm.retention_report())


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
