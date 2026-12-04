#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""算力账 V0 测试（2026-12-04, 信通院OS评价缺口补齐第二项）

覆盖: 追加与哈希链验链 / 篡改可发现 / 只增不覆盖 / 最新状态取值 /
单源打分 / 优先级路由与抢占语义 / 不健康源出局。

用法: python3 tests/test_compute_ledger.py
"""
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "gateway"))
import compute_ledger as cl  # noqa: E402

results = []


def check(name, cond, evidence=""):
    results.append((name, bool(cond), evidence))
    print(f"{'PASS' if cond else 'FAIL'}  {name}  {evidence}")


def src(sid, healthy=True, quota=0.8, p95=200, fail=0.01, cost=1.0, occupied=None):
    return {"source_id": sid, "healthy": healthy, "quota_left": quota,
            "latency_p95": p95, "failure_rate": fail, "cost_index": cost,
            "occupied_by": occupied}


def main():
    tmp = tempfile.mkdtemp(prefix="ath-cl-test-")
    ledger = os.path.join(tmp, "compute_ledger.jsonl")

    # C1 追加与验链
    r1 = cl.append_record(src("model-a"), ledger)
    r2 = cl.append_record(src("model-b", quota=0.5, cost=2.0), ledger)
    ok, n, bad = cl.verify_chain(ledger)
    check("C1 追加两条验链完整", ok and n == 2 and bad is None, f"n={n}")
    check("C2 链式哈希前向绑定", r2["hash"] != r1["hash"] and len(r1["hash"]) == 64)

    # C3 篡改可发现
    lines = open(ledger, encoding="utf-8").read().splitlines()
    tampered = json.loads(lines[0])
    tampered["quota_left"] = 0.99
    lines[0] = json.dumps(tampered, ensure_ascii=False)
    open(ledger, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    ok, n, bad = cl.verify_chain(ledger)
    check("C3 篡改可发现", not ok and bad == 0, f"bad_line={bad}")
    # 还原后继续（只增不覆盖：不改历史，用新临时目录重演）
    ledger2 = os.path.join(tmp, "ledger2.jsonl")
    cl.append_record(src("model-a"), ledger2)
    cl.append_record(src("model-a", quota=0.3), ledger2)
    state = cl.latest_state(ledger2)
    check("C4 最新状态取末条", state["model-a"]["quota_left"] == 0.3,
          f"quota={state['model-a']['quota_left']}")

    # C5 单源打分: 健康满分源高于高成本低额度源
    good = cl.score_source(src("good", quota=0.9, p95=100, fail=0.0, cost=0.5))
    poor = cl.score_source(src("poor", quota=0.2, p95=2000, fail=0.2, cost=5.0))
    check("C5 优源分高于劣源", good > poor, f"good={good} poor={poor}")
    check("C6 不健康源零分", cl.score_source(src("dead", healthy=False)) == 0.0)

    # C7 路由: normal 任务让已占用源降权
    cands = [src("busy-good", quota=0.9, p95=100, fail=0.0, cost=0.5, occupied="t1"),
             src("free-ok", quota=0.7, p95=300, fail=0.02, cost=1.0)]
    r = cl.route(cands, "normal")
    check("C7 normal不抢占已占用优源", r["selected"]["source_id"] == "free-ok",
          f"selected={r['selected']['source_id']}")
    # C8 high 任务抢占: 忽略占用标记重新择优
    r = cl.route(cands, "high")
    check("C8 high抢占重新择优", r["selected"]["source_id"] == "busy-good",
          f"selected={r['selected']['source_id']}")
    # C9 全不健康时选中为 None
    r = cl.route([src("dead", healthy=False)], "normal")
    check("C9 无可用源返回空", r["selected"] is None)

    failed = [n for n, ok, _ in results if not ok]
    print(f"\n== 汇总: {len(results) - len(failed)}/{len(results)} ==")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
