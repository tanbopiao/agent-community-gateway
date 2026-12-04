#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""算力账 V0（2026-12-04, 信通院OS评价缺口补齐第二项·资源调度）

定位：不自建算力池，建「算力账」——把模型池多源轮换、晨检、额度状态
升级为结构化算力台账，并提供优先级路由打分。口径与体系一致：
只增不覆盖、哈希链留痕、离线可复算。

台账记录（每模型源一条，追加式）：
    source_id     模型源标识
    healthy       健康状态（晨检口径）
    quota_left    额度余量 0.0~1.0（归一化）
    latency_p95   P95 延迟毫秒
    failure_rate  失败率 0.0~1.0
    cost_index    成本指数（相对值，越低越省）
    updated_at    记录时间戳

优先级路由打分：
    score = 健康度 × 额度因子 × 成本因子 × 延迟因子
    健康度 = 1 - failure_rate（不健康源直接出局）
    抢占语义：高优先级任务可在低优先级任务已选中的源之外
    重新择优（不抢机器，抢路由）。

CLI:
    python3 gateway/compute_ledger.py append '<json>'   # 追加一条台账
    python3 gateway/compute_ledger.py verify            # 验链
    python3 gateway/compute_ledger.py route '<json数组>' # 对候选源打分排序
"""
import hashlib
import json
import os
import sys
import time

DATA_DIR = os.environ.get("ATH_COMPUTE_LEDGER_DIR") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "data")
LEDGER_FILE = os.path.join(DATA_DIR, "compute_ledger.jsonl")
GENESIS_HASH = "0" * 64


def _load_chain(path: str) -> list:
    if not os.path.exists(path):
        return []
    records = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def _rec_hash(rec: dict, prev: str) -> str:
    payload = dict(rec)
    payload["prev"] = prev
    return hashlib.sha256(json.dumps(payload, sort_keys=True,
                                     ensure_ascii=False).encode("utf-8")).hexdigest()


def append_record(rec: dict, path: str = LEDGER_FILE) -> dict:
    """追加一条台账记录（哈希链，只增不覆盖）。"""
    chain = _load_chain(path)
    prev = chain[-1]["hash"] if chain else GENESIS_HASH
    rec = dict(rec)
    rec.setdefault("recorded_at", int(time.time()))
    rec["hash"] = _rec_hash(rec, prev)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return rec


def verify_chain(path: str = LEDGER_FILE) -> tuple:
    """验链: 返回 (是否完整, 校验条数, 首个坏行号或 None)。"""
    chain = _load_chain(path)
    prev = GENESIS_HASH
    for i, rec in enumerate(chain):
        expect = rec.pop("hash", None)
        if _rec_hash(rec, prev) != expect:
            return False, i, i
        prev = expect
    return True, len(chain), None


def latest_state(path: str = LEDGER_FILE) -> dict:
    """每个 source_id 取最新一条记录作为当前状态。"""
    state = {}
    for rec in _load_chain(path):
        sid = rec.get("source_id")
        if sid:
            state[sid] = rec
    return state


def score_source(rec: dict) -> float:
    """单源打分: 健康度 × 额度因子 × 成本因子 × 延迟因子。"""
    if not rec.get("healthy", False):
        return 0.0
    health = 1.0 - float(rec.get("failure_rate", 1.0))
    quota = max(0.0, min(1.0, float(rec.get("quota_left", 0.0))))
    cost = 1.0 / (1.0 + max(0.0, float(rec.get("cost_index", 0.0))))
    latency = 1.0 / (1.0 + max(0.0, float(rec.get("latency_p95", 0.0))) / 1000.0)
    return round(health * (0.5 + 0.5 * quota) * cost * latency, 6)


def route(candidates: list, task_priority: str = "normal") -> dict:
    """优先级路由: 对候选源打分排序, 返回选中源与完整排序。

    抢占语义: high 优先级任务忽略「已占用」标记重新择优;
    normal 任务让已占用源降权（不抢占）。
    """
    ranked = []
    for rec in candidates:
        s = score_source(rec)
        if task_priority != "high" and rec.get("occupied_by"):
            s *= 0.5  # normal 任务对已占用源降权, 让高优先级任务先选
        ranked.append({"source_id": rec.get("source_id"), "score": s,
                       "healthy": rec.get("healthy", False)})
    ranked.sort(key=lambda x: x["score"], reverse=True)
    usable = [r for r in ranked if r["score"] > 0.0]
    return {"task_priority": task_priority, "selected": usable[0] if usable else None,
            "ranking": ranked}


def main() -> None:
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "append" and len(sys.argv) > 2:
        rec = json.loads(sys.argv[2])
        print(json.dumps(append_record(rec), ensure_ascii=False))
    elif cmd == "verify":
        ok, n, bad = verify_chain()
        print(json.dumps({"intact": ok, "verified": n, "bad_line": bad},
                         ensure_ascii=False))
        sys.exit(0 if ok else 1)
    elif cmd == "route" and len(sys.argv) > 2:
        cands = json.loads(sys.argv[2])
        prio = sys.argv[3] if len(sys.argv) > 3 else "normal"
        print(json.dumps(route(cands, prio), ensure_ascii=False))
    else:
        print(__doc__)
        sys.exit(1)


if __name__ == "__main__":
    main()
