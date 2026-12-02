#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
紫府 · 分级读取与跨会话接续（V0.3）

分级读取（scope 四级，fail-closed）：
  session < user < agent < org
  - org：人人可读（缺省，兼容存量数据）
  - agent：仅该 agent_id 可读
  - user：仅该 user_id 名下可读
  - session：仅该 session_id 可读
  读取方必须自报身份（reader）；不报身份只看得见 org 级。

跨会话接续：
  - zifu_handoff：会话收尾写交接摘要（scope=user/agent，会话边界无关）
  - zifu_resume：新会话开场拉接续包——可见的交接摘要优先＋近期可见事件＋
    active 事实，硬预算内确定性装配（复用契约3纪律）。

仅依赖 Python 标准库。
"""

from __future__ import annotations

import json

import memory_machine as mm
import zifu_contract as zc

SCOPES = ("session", "user", "agent", "org")


def _check_scope(scope: str) -> str:
    if scope not in SCOPES:
        raise ValueError(f"scope 必须是 {'/'.join(SCOPES)} 之一")
    return scope


def visible(ev: dict, reader: dict | None) -> bool:
    """fail-closed：无身份只读 org；各级按归属匹配。"""
    scope = ev.get("scope", "org")
    if scope == "org":
        return True
    if not reader:
        return False
    if scope == "session":
        return bool(reader.get("session_id")) and reader.get("session_id") == ev.get("session_id")
    if scope == "user":
        return bool(reader.get("user_id")) and reader.get("user_id") == ev.get("user_id")
    if scope == "agent":
        return bool(reader.get("agent_id")) and reader.get("agent_id") == ev.get("agent_id")
    return False


def write_scoped(entity: str, kind: str, payload: dict, source: str = "internal",
                 scope: str = "org", session_id: str | None = None,
                 agent_id: str | None = None, user_id: str | None = None) -> dict:
    _check_scope(scope)
    meta = {"scope": scope}
    if session_id:
        meta["session_id"] = session_id
    if agent_id:
        meta["agent_id"] = agent_id
    if user_id:
        meta["user_id"] = user_id
    return mm.record(entity=entity, kind=kind, payload=payload, source=source, **meta)


def filter_events(events: list[dict], reader: dict | None) -> list[dict]:
    return [ev for ev in events if visible(ev, reader)]


def handoff(session_id: str, summary: str, entity: str = "会话交接",
            scope: str = "user", agent_id: str | None = None,
            user_id: str | None = None) -> dict:
    """会话收尾：写交接摘要，供后续会话接续（会话边界无关）。"""
    _check_scope(scope)
    if scope == "session":
        raise ValueError("交接摘要不能是 session 级（那就跨不了会话了）")
    return write_scoped(entity=entity, kind="session_handoff",
                        payload={"session_id": session_id, "summary": summary},
                        scope=scope, session_id=session_id,
                        agent_id=agent_id, user_id=user_id)


def resume(reader: dict, budget: int = 800, recent_limit: int = 10) -> dict:
    """新会话开场：接续包 = 可见交接摘要（优先）＋近期可见事件＋active 事实，
    硬预算内确定性装配。无身份只给 org 级（fail-closed）。"""
    used = 0
    pack: list[str] = []

    # 1) 交接摘要优先（按时间倒序取最近 3 条可见的）
    events = filter_events(mm.read_events(), reader)
    handoffs = [ev for ev in events if ev.get("kind") == "session_handoff"][-3:][::-1]
    for ev in handoffs:
        line = f"[交接@{mm.fmt_ts(ev['ts'])}] {ev['payload'].get('summary', '')}"
        if used + len(line) <= budget:
            pack.append(line)
            used += len(line)

    # 2) active 事实（契约3纪律：确定性装配）
    inj = zc.inject(budget=max(0, budget - used))
    for line in inj.get("facts", []):
        if used + len(line) <= budget:
            pack.append(line)
            used += len(line)

    # 3) 近期可见事件（非交接，取最近 recent_limit 条）
    recent = [ev for ev in events if ev.get("kind") != "session_handoff"][-recent_limit:][::-1]
    for ev in recent:
        line = f"[{mm.fmt_ts(ev['ts'])}] {ev['entity']}/{ev['kind']}: {json.dumps(ev['payload'], ensure_ascii=False)}"
        if used + len(line) <= budget:
            pack.append(line)
            used += len(line)

    return {"reader": reader, "budget": budget, "used": used,
            "count": len(pack), "pack": pack}
