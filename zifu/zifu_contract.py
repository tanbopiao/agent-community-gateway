#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
紫府 · 契约模式（V0.2 第二块砖）

把记忆契约闸的五契约纪律原生落进紫府自己的账本（不依赖中枢存储）：
  契约1 来源指针先行：事实登记必须携带可解析来源指针（事件文件+ts+指纹）
  契约2 重复写即错：同 fact_id 重复登记是确定性错误；改口走 replace 并留痕
  契约3 注入硬预算：zifu_inject 按字符预算确定性装配上下文，结果可复算
  契约4 重放幂等：账本重放任意次结果一致（append-only + 确定性排序）
  契约5 fork 一致视图：zifu_view(at_ts) 返回该时刻状态+当时仍有效的事实

账本：facts.jsonl 只追加、禁改删历史（正本）。
仅依赖 Python 标准库。
"""

from __future__ import annotations

import json
import os
import secrets

import memory_machine as mm

FACTS_PATH = os.path.join(os.environ.get("ZIFU_HOME", os.path.join(os.path.expanduser("~"), ".zifu")), "facts.jsonl")


def _append(entry: dict) -> dict:
    with open(FACTS_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def _load_all() -> list[dict]:
    if not os.path.exists(FACTS_PATH):
        return []
    out = []
    with open(FACTS_PATH, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def _state() -> dict:
    """重放账本得到事实现状（契约4：确定性重放）。"""
    state: dict[str, dict] = {}
    for entry in _load_all():
        if entry["op"] == "assert":
            state[entry["fact_id"]] = {**entry, "status": "active"}
        elif entry["op"] == "replace":
            old = state.get(entry["old_id"])
            if old is not None:
                old["status"] = "replaced"
                old["replaced_by"] = entry["fact_id"]
            state[entry["fact_id"]] = {**entry, "status": "active"}
        elif entry["op"] == "retire":
            if entry["fact_id"] in state:
                state[entry["fact_id"]]["status"] = "retired"
                state[entry["fact_id"]]["retire_reason"] = entry.get("reason", "")
    return state


def assert_fact(fact_id: str, statement: str, entity: str,
                pointer: dict) -> dict:
    """契约1+2：带来源指针登记事实；同 ID 重复登记是确定性错误。"""
    if not pointer or not pointer.get("event_file") or not pointer.get("fingerprint"):
        raise ValueError("契约1拒登：缺少可解析来源指针（event_file/ts/fingerprint）")
    if not os.path.exists(pointer["event_file"]):
        raise ValueError("契约1拒登：来源指针指向的事件文件不存在")
    state = _state()
    if fact_id in state:
        raise ValueError(f"契约2拒登：fact_id={fact_id} 已存在（status={state[fact_id]['status']}），改口请走 replace")
    ev = mm.record(entity=entity, kind="fact_assert",
                   payload={"fact_id": fact_id, "statement": statement})
    entry = _append({
        "op": "assert", "fact_id": fact_id, "statement": statement,
        "entity": entity, "ts": ev["ts"],
        "pointer": {"event_file": pointer["event_file"], "ts": pointer["ts"],
                    "fingerprint": pointer["fingerprint"]},
    })
    return entry


def replace_fact(old_id: str, new_statement: str, reason: str,
                 entity: str) -> dict:
    """契约2：改口走 replace，旧事实标记 replaced 并留痕，历史不删。"""
    state = _state()
    if old_id not in state:
        raise ValueError(f"replace 拒绝：fact_id={old_id} 不存在")
    if state[old_id]["status"] != "active":
        raise ValueError(f"replace 拒绝：fact_id={old_id} 当前 status={state[old_id]['status']}，只有 active 事实可改口")
    # S5 整改(2026-12-03, 深扫稿 v0.2): new_id 加随机后缀——并发改口不再生成
    # 重复 fact_id（原按计数生成, 两个并发 replace 同 old_id 会算出同一 new_id,
    # 违反契约2「重复写即错」）。
    new_id = (f"{old_id}.r{sum(1 for e in _load_all() if e.get('old_id') == old_id) + 1}"
              f"-{secrets.token_hex(3)}")
    ev = mm.record(entity=entity, kind="fact_replace",
                   payload={"old_id": old_id, "new_id": new_id, "reason": reason})
    entry = _append({
        "op": "replace", "old_id": old_id, "fact_id": new_id,
        "statement": new_statement, "entity": entity, "ts": ev["ts"],
        "reason": reason,
        "pointer": {"event_file": mm.event_file_path(ev["ts"]), "ts": ev["ts"],
                    "fingerprint": mm.state_fingerprint(ev)},
    })
    return entry


def retire_fact(fact_id: str, reason: str) -> dict:
    """事实退役：只标记不删除（账本只追加）。"""
    state = _state()
    if fact_id not in state:
        raise ValueError(f"retire 拒绝：fact_id={fact_id} 不存在")
    if state[fact_id]["status"] == "retired":
        return {"op": "retire", "fact_id": fact_id, "status": "retired", "note": "已是退役态，幂等"}
    ev = mm.record(entity=state[fact_id].get("entity", "unknown"), kind="fact_retire",
                   payload={"fact_id": fact_id, "reason": reason})
    return _append({"op": "retire", "fact_id": fact_id, "reason": reason, "ts": ev["ts"]})


def list_facts(status: str | None = None) -> list[dict]:
    state = _state()
    out = [{"fact_id": k, **{kk: vv for kk, vv in v.items() if kk != "op"}}
           for k, v in sorted(state.items())]
    if status:
        out = [f for f in out if f.get("status") == status]
    return out


def inject(query: str | None = None, budget: int = 400) -> dict:
    """契约3：硬预算装配。active 事实按 (ts, fact_id) 确定性排序，
    逐条装入直到预算（字符数）用尽；结果可复算。query 提供时先按文义排序。"""
    facts = [f for f in list_facts(status="active")]
    if query:
        import math
        import zifu_index
        qg = zifu_index._fallback_embed(query)
        q_norm = math.sqrt(sum(v * v for v in qg.values()))

        def _score(f: dict) -> float:
            dg = zifu_index._fallback_embed(f["statement"])
            d_norm = math.sqrt(sum(v * v for v in dg.values()))
            return zifu_index._cosine(qg, dg, q_norm, d_norm)

        facts.sort(key=lambda f: -_score(f))
    else:
        facts.sort(key=lambda f: (f["ts"], f["fact_id"]))
    picked, used = [], 0
    for f in facts:
        line = f"[{f['fact_id']}] {f['statement']}"
        if used + len(line) > budget:
            continue
        picked.append(line)
        used += len(line)
    return {"budget": budget, "used": used, "count": len(picked), "facts": picked}


def view(at_ts: float | None = None) -> dict:
    """契约5：fork 一致视图——该时刻的状态重建 + 当时仍 active 的事实。"""
    state_snapshot = mm.replay(at_ts=at_ts)
    ts = at_ts if at_ts is not None else mm.now_ts()
    facts = [f for f in list_facts() if f["ts"] <= ts and f.get("status") == "active"]
    return {"at_ts": ts, "state": state_snapshot, "active_facts": facts}
