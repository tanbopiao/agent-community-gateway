#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""晨检→算力账桥接（2026-12-04, 信通院OS评价·算力账接晨检实数）

把模型池晨检 sweep-*.json 转成算力账记录并追加进 compute_ledger
（哈希链追加，只增不覆盖），随后跑一次 route() 演示分配闭环。

字段映射（晨检口径 → 算力账口径）：
    source_id     = sweep.name
    healthy       = (http == 200)          # 200 即绿，与晨检 6/9 绿口径一致
    quota_left    = 1.0 健康 / 0.3 限流(429) / 0.0 额度尽(402/403)或鉴权失败(401)
    latency_p95   = jitter 三次探测的最大值（无 jitter 用主探测 ms）
    failure_rate  = jitter 失败占比（无 jitter：不健康 1.0 / 健康 0.0）
    cost_index    = 0.0（晨检不含成本字段，V0 统一记 0，候成本口径）
    另附 fault_class / route_label / sweep_file 便于复算溯源。

CLI:
    python3 tools/sweep_to_ledger.py <sweep.json> [--route-only]
"""
import json
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)

from gateway import compute_ledger  # noqa: E402

QUOTA_BY_HTTP = {200: 1.0, 429: 0.3, 402: 0.0, 403: 0.0, 401: 0.0}


def sweep_to_records(sweep: list, sweep_file: str = "") -> list:
    """把一份晨检结果转成算力账记录（只转启用源）。"""
    records = []
    for d in sweep:
        if not d.get("enabled"):
            continue
        http = d.get("http")
        healthy = http == 200
        jitter = d.get("jitter") or {}
        runs = jitter.get("runs") or []
        if runs:
            latency_p95 = max(r.get("ms") or 0 for r in runs)
            n = max(1, jitter.get("n", len(runs)))
            failure_rate = round((n - jitter.get("ok", 0)) / n, 4)
        else:
            latency_p95 = d.get("ms") or 0
            failure_rate = 0.0 if healthy else 1.0
        records.append({
            "source_id": d.get("name"),
            "healthy": healthy,
            "quota_left": QUOTA_BY_HTTP.get(http, 0.0),
            "latency_p95": latency_p95,
            "failure_rate": failure_rate,
            "cost_index": 0.0,
            "fault_class": d.get("fault_class"),
            "route_label": d.get("route_label"),
            "sweep_file": os.path.basename(sweep_file) if sweep_file else "",
        })
    return records


def main() -> None:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    route_only = "--route-only" in sys.argv
    if not args:
        print(__doc__)
        sys.exit(1)
    with open(args[0], encoding="utf-8") as f:
        sweep = json.load(f)
    records = sweep_to_records(sweep, args[0])
    if not route_only:
        for rec in records:
            compute_ledger.append_record(rec)
    state = compute_ledger.latest_state()
    candidates = [state[r["source_id"]] for r in records if r["source_id"] in state]
    result = compute_ledger.route(candidates, "normal")
    ok, n, bad = compute_ledger.verify_chain()
    print(json.dumps({
        "appended": 0 if route_only else len(records),
        "chain": {"intact": ok, "verified": n, "bad_line": bad},
        "route_normal": result,
        "route_high": compute_ledger.route(candidates, "high")["selected"],
    }, ensure_ascii=False, indent=2))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
