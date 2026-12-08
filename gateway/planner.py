#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""通用规划器 V0（2026-12-08, 信通院OS评价·任务规划维补齐）

定位：把体系内隐含的规划实践（班次编排、推送班依赖、失败停手留痕）
收敛为显式通用规划器组件。三能力对齐信通院十大维度·任务规划：
    目标拆解   decompose()  目标 → 子任务序列（模板库规则拆解，可注册自定义模板）
    并行与依赖 build_dag()  子任务依赖图 → 拓扑分层（波次并行调度）
    重规划纠错 replan()     节点失败 → 备选路径替换 / 余图重排 / 失败留痕

口径：纯标准库；规划事件全量入哈希链账本（只增不覆盖、离线可复算，
与算力账同款）；拆解为规则模板——诚实边界：不做模型侧意图理解，
与意图识别边界声明同款处理（评估口径：任务接入维已声明该边界）。

数据结构：
    Step = {id, type, params, deps: [step_id], alternates: [type...],
            optional: bool}
    Plan = {goal, steps: [Step], created_at}

CLI:
    python3 gateway/planner.py plan '<json>'    # 拆解+建图，打印波次
    python3 gateway/planner.py run '<json>'     # 用回显执行器实跑一遍
    python3 gateway/planner.py verify           # 验规划账本链
"""
import hashlib
import json
import os
import sys
import time
from datetime import datetime, timezone, timedelta

DATA_DIR = os.environ.get("ATH_PLANNER_DIR") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "data")
LEDGER_FILE = os.path.join(DATA_DIR, "plan_ledger.jsonl")
GENESIS_HASH = "0" * 64

CST = timezone(timedelta(hours=8))


def now_cst() -> str:
    return datetime.now(CST).strftime("%Y-%m-%dT%H:%M:%S%z")


# ---------------------------------------------------------------- 模板库
# 内置模板：体系班次实践的显式化。每个模板 = 目标关键词 → 子任务序列。
# 子任务 type 对应执行器可分派的动作；deps 用 "prev" 表示顺序依赖。
BUILTIN_TEMPLATES = {
    "提炼推送": [
        {"id": "s1", "type": "fetch_updates", "deps": [], "alternates": [], "optional": False},
        {"id": "s2", "type": "distill", "deps": ["s1"], "alternates": [], "optional": False},
        {"id": "s3", "type": "review", "deps": ["s2"], "alternates": [], "optional": False},
        {"id": "s4", "type": "push", "deps": ["s3"],
         "alternates": ["push_mirror"], "optional": False},
        {"id": "s5", "type": "verify", "deps": ["s4"], "alternates": [], "optional": False},
    ],
    "晨检巡检": [
        {"id": "s1", "type": "probe_sources", "deps": [], "alternates": [], "optional": False},
        {"id": "s2", "type": "score_health", "deps": ["s1"], "alternates": [], "optional": False},
        {"id": "s3", "type": "report", "deps": ["s2"], "alternates": [], "optional": False},
    ],
    "体检评审": [
        {"id": "s1", "type": "collect", "deps": [], "alternates": [], "optional": False},
        {"id": "s2", "type": "review", "deps": ["s1"], "alternates": [], "optional": False},
        {"id": "s3", "type": "adjudicate", "deps": ["s2"], "alternates": [], "optional": False},
    ],
}


def decompose(goal: str, templates: dict = None) -> list:
    """目标拆解：按模板库关键词匹配返回子任务序列；无命中回退单步直执。

    诚实边界：规则匹配，不做模型侧理解。匹配键=目标串包含模板名或
    其任一同义词；同义词表随模板注册。
    """
    tpl = dict(BUILTIN_TEMPLATES)
    if templates:
        tpl.update(templates)
    g = goal.strip()
    for name, steps in tpl.items():
        synonyms = SYNONYMS.get(name, [name])
        if any(s in g for s in synonyms):
            # 深拷贝，避免调用方改到内置模板
            return [dict(s) for s in steps]
    return [{"id": "s1", "type": "direct_execute", "params": {"goal": g},
             "deps": [], "alternates": [], "optional": False}]


SYNONYMS = {
    "提炼推送": ["推送", "提炼", "distill", "push"],
    "晨检巡检": ["晨检", "巡检", "probe", "health"],
    "体检评审": ["体检", "评审", "review", "adjudicat"],
}


# ---------------------------------------------------------------- 建图
def build_dag(steps: list) -> list:
    """依赖图 → 拓扑分层（波次）。同层任务可并行。

    校验：引用不存在的依赖、环，均抛 ValueError（fail-closed）。
    返回 [ [step_id,...], ... ] 波次列表。
    """
    ids = {s["id"] for s in steps}
    for s in steps:
        for d in s.get("deps", []):
            if d not in ids:
                raise ValueError(f"step {s['id']} 依赖不存在的 {d}")
    remaining = {s["id"]: [d for d in s.get("deps", [])] for s in steps}
    waves = []
    while remaining:
        ready = sorted(sid for sid, ds in remaining.items() if not ds)
        if not ready:
            raise ValueError("依赖图存在环: " + ",".join(sorted(remaining)))
        waves.append(ready)
        for sid in ready:
            remaining.pop(sid)
        for sid in list(remaining):
            remaining[sid] = [d for d in remaining[sid] if d not in ready]
    return waves


# ---------------------------------------------------------------- 执行与重规划
def execute(dag_waves: list, steps_by_id: dict, executor,
            ledger: str = LEDGER_FILE, plan_goal: str = "") -> dict:
    """波次执行：同波并行语义（此处顺序调用，波次即并行批次）。

    失败处理（重规划纠错）：
      1. 先试备选类型 alternates（换路径不换目标）；
      2. 备选全败且 optional=True → 标记 skipped，余图继续；
      3. 备选全败且 optional=False → 整计划 abort，失败留痕。
    全部事件入哈希链账本。
    """
    _ledger_event({"event": "plan_created", "goal": plan_goal,
                   "waves": dag_waves}, ledger)
    done, skipped, failed = {}, [], None
    for wave in dag_waves:
        for sid in wave:
            step = steps_by_id[sid]
            if any(d in skipped for d in step.get("deps", [])):
                # 依赖被跳过：本步连带跳过（可选）或中止
                if step.get("optional"):
                    skipped.append(sid)
                    _ledger_event({"event": "step_skipped", "step": sid,
                                   "reason": "dependency_skipped"}, ledger)
                    continue
                failed = (sid, "dependency_skipped")
                _ledger_event({"event": "plan_aborted", "step": sid,
                               "reason": "dependency_skipped"}, ledger)
                return {"status": "aborted", "done": done, "skipped": skipped,
                        "failed": failed}
            attempts = [step["type"]] + list(step.get("alternates", []))
            ok = False
            last_err = ""
            for i, t in enumerate(attempts):
                try:
                    done[sid] = executor(t, step.get("params", {}))
                    _ledger_event({"event": "step_done", "step": sid,
                                   "type": t, "attempt": i + 1}, ledger)
                    ok = True
                    break
                except Exception as e:  # noqa: BLE001 执行器异常即重规划信号
                    last_err = str(e)
                    _ledger_event({"event": "step_retry", "step": sid,
                                   "type": t, "attempt": i + 1,
                                   "error": last_err}, ledger)
            if not ok:
                if step.get("optional"):
                    skipped.append(sid)
                    _ledger_event({"event": "step_skipped", "step": sid,
                                   "reason": last_err}, ledger)
                    continue
                failed = (sid, last_err)
                _ledger_event({"event": "plan_aborted", "step": sid,
                               "reason": last_err}, ledger)
                return {"status": "aborted", "done": done, "skipped": skipped,
                        "failed": failed}
    _ledger_event({"event": "plan_completed", "goal": plan_goal}, ledger)
    return {"status": "completed", "done": done, "skipped": skipped,
            "failed": None}


def replan(steps: list, failed_id: str) -> list:
    """重规划：失败步替换为其首个备选类型（换路径），返回新步骤序列。

    无备选且非可选 → 抛 ValueError（调用方决定降级或中止）；
    可选步 → 直接剔除。
    """
    out = []
    for s in steps:
        if s["id"] != failed_id:
            out.append(dict(s))
            continue
        if s.get("alternates"):
            ns = dict(s)
            ns["type"] = s["alternates"][0]
            ns["alternates"] = list(s["alternates"][1:])
            out.append(ns)
        elif s.get("optional"):
            continue
        else:
            raise ValueError(f"step {failed_id} 无备选且不可跳过，无法重规划")
    return out


# ---------------------------------------------------------------- 账本
def _ledger_event(event: dict, path: str = LEDGER_FILE) -> dict:
    records = _load_chain(path)
    prev = records[-1]["hash"] if records else GENESIS_HASH
    rec = {"seq": len(records) + 1, "ts": now_cst(), "event": event}
    rec["hash"] = _rec_hash(rec, prev)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return rec


def _rec_hash(rec: dict, prev: str) -> str:
    payload = dict(rec)
    payload["prev"] = prev
    return hashlib.sha256(json.dumps(payload, sort_keys=True,
                                     ensure_ascii=False).encode("utf-8")).hexdigest()


def _load_chain(path: str) -> list:
    if not os.path.exists(path):
        return []
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def verify_chain(path: str = LEDGER_FILE):
    records = _load_chain(path)
    prev = GENESIS_HASH
    for i, rec in enumerate(records):
        calc = _rec_hash({k: v for k, v in rec.items() if k != "hash"}, prev)
        if rec.get("hash") != calc or rec.get("seq") != i + 1:
            return False, i + 1
        prev = rec["hash"]
    return True, len(records)


# ---------------------------------------------------------------- CLI
def _main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd = argv[1]
    if cmd == "plan":
        goal = argv[2]
        steps = decompose(goal)
        waves = build_dag(steps)
        print(json.dumps({"goal": goal, "waves": waves,
                          "steps": steps}, ensure_ascii=False, indent=2))
        return 0
    if cmd == "run":
        goal = argv[2]
        steps = decompose(goal)
        waves = build_dag(steps)
        by_id = {s["id"]: s for s in steps}
        res = execute(waves, by_id,
                      lambda t, p: {"echo": t, "params": p},
                      plan_goal=goal)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if cmd == "verify":
        ok, n = verify_chain()
        print(f"{'OK' if ok else 'BROKEN'} records={n}")
        return 0 if ok else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(_main(sys.argv))
