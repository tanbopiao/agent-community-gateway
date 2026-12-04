#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""晨检→算力账桥接测试（tools/sweep_to_ledger.py）

覆盖: 启用源过滤 / 字段映射（健康、额度、P95延迟、失败率、溯源字段）/
追加验链 / 路由闭环（健康源胜出、不健康源出局）。

用法: python3 tests/test_sweep_to_ledger.py
"""
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))

from gateway import compute_ledger  # noqa: E402
import sweep_to_ledger  # noqa: E402


class TestSweepToLedger(unittest.TestCase):
    SWEEP = [
        {"name": "A", "enabled": 1, "http": 200, "ms": 900,
         "jitter": {"ok": 3, "n": 3, "runs": [{"ms": 500}, {"ms": 700}, {"ms": 1200}]},
         "fault_class": "HEALTHY", "route_label": None},
        {"name": "B", "enabled": 1, "http": 429, "ms": 100,
         "jitter": {"ok": 2, "n": 3, "runs": [{"ms": 100}, {"ms": 100}, {"ms": 150}]},
         "fault_class": "MODEL_OFFLINE", "route_label": None},
        {"name": "C", "enabled": 1, "http": 402, "ms": 200,
         "jitter": {"ok": 0, "n": 3, "runs": [{"ms": 200}, {"ms": 200}, {"ms": 200}]},
         "fault_class": "RATE_LIMIT", "route_label": "RATE_LIMIT"},
        {"name": "D", "enabled": 0, "http": 200, "ms": 1, "jitter": None,
         "fault_class": "HEALTHY", "route_label": None},
    ]

    def test_mapping(self):
        recs = sweep_to_ledger.sweep_to_records(self.SWEEP, "sweep-x.json")
        self.assertEqual(len(recs), 3)  # 停用源不入账
        a, b, c = recs
        self.assertTrue(a["healthy"])
        self.assertEqual(a["latency_p95"], 1200)  # jitter 最大值
        self.assertEqual(a["failure_rate"], 0.0)
        self.assertEqual(a["quota_left"], 1.0)
        self.assertFalse(b["healthy"])
        self.assertEqual(b["quota_left"], 0.3)  # 429 限流半额
        self.assertAlmostEqual(b["failure_rate"], 0.3333, places=4)
        self.assertEqual(c["quota_left"], 0.0)  # 402 额度尽
        self.assertEqual(c["failure_rate"], 1.0)
        self.assertTrue(all(r["sweep_file"] == "sweep-x.json" for r in recs))

    def test_append_and_route(self):
        tmp = tempfile.mkdtemp(prefix="ath-s2l-test-")
        ledger = os.path.join(tmp, "compute_ledger.jsonl")
        recs = sweep_to_ledger.sweep_to_records(self.SWEEP, "sweep-x.json")
        for r in recs:
            compute_ledger.append_record(r, ledger)
        ok, n, bad = compute_ledger.verify_chain(ledger)
        self.assertTrue(ok)
        self.assertEqual(n, 3)
        state = compute_ledger.latest_state(ledger)
        result = compute_ledger.route([state[r["source_id"]] for r in recs])
        self.assertEqual(result["selected"]["source_id"], "A")  # 唯一健康源胜出
        self.assertEqual([r["score"] for r in result["ranking"] if not r["healthy"]],
                         [0.0, 0.0])  # 不健康源出局


if __name__ == "__main__":
    unittest.main()
