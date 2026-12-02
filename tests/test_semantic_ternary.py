#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""三态语义基座单测（2026-12-03）：三态互化、耦合封闭、语义符号转译、
账本校验、八十一首九赞逢五为枢。"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "kernel"))

import semantic_ternary  # noqa: E402


class TristateTest(unittest.TestCase):
    def test_position_mapping(self):
        # 1107 号卷宗：天2生发 / 地0敛藏 / 人1中和
        self.assertEqual(semantic_ternary.POSITION_TO_STATE, {"天": 2, "地": 0, "人": 1})

    def test_transition_through_pivot_allowed(self):
        self.assertTrue(semantic_ternary.can_transition(0, 1))
        self.assertTrue(semantic_ternary.can_transition(1, 2))
        self.assertTrue(semantic_ternary.can_transition(2, 1))
        self.assertTrue(semantic_ternary.can_transition(1, 0))

    def test_direct_transition_forbidden(self):
        # 无枢则不化：0↔2 禁止直转
        self.assertFalse(semantic_ternary.can_transition(0, 2))
        self.assertFalse(semantic_ternary.can_transition(2, 0))

    def test_coupling_closed_rules(self):
        self.assertEqual(semantic_ternary.couple(0, 0), 0)
        self.assertEqual(semantic_ternary.couple(2, 2), 2)
        self.assertEqual(semantic_ternary.couple(0, 2), 1)
        self.assertEqual(semantic_ternary.couple(2, 0), 1)
        self.assertEqual(semantic_ternary.couple(1, 1), 1)

    def test_coupling_with_zhong_returns_xuanshu(self):
        # G2 缺口候裁：1+0/1+2 输出态未封闭，返回悬置态不硬分配
        self.assertEqual(semantic_ternary.couple(1, 0), semantic_ternary.PENDING_STATE)
        self.assertEqual(semantic_ternary.couple(1, 2), semantic_ternary.PENDING_STATE)

    def test_invalid_state_rejected(self):
        with self.assertRaises(semantic_ternary.SemanticError):
            semantic_ternary.can_transition(3, 0)

    def test_coupling_invalid_input_rejected(self):
        # 评审硬伤 1 整改：非法入参抛错，不得静默并入悬置态
        with self.assertRaises(semantic_ternary.SemanticError):
            semantic_ternary.couple(1, 3)
        with self.assertRaises(semantic_ternary.SemanticError):
            semantic_ternary.couple(3, 1)
        with self.assertRaises(semantic_ternary.SemanticError):
            semantic_ternary.couple(-1, 0)


class XuanfuTest(unittest.TestCase):
    def test_roundtrip_all_81(self):
        for idx in range(81):
            fu = semantic_ternary.index_to_symbol(idx)
            self.assertEqual(semantic_ternary.symbol_to_index(fu), idx)

    def test_known_symbols(self):
        self.assertEqual(semantic_ternary.symbol_to_index("天天天天"), 80)
        self.assertEqual(semantic_ternary.symbol_to_index("地地地地"), 0)
        self.assertEqual(semantic_ternary.index_to_symbol(0), "地地地地")
        self.assertEqual(semantic_ternary.index_to_symbol(80), "天天天天")

    def test_format_validation(self):
        with self.assertRaises(semantic_ternary.SemanticError):
            semantic_ternary.validate_symbol("天天天")       # 不足四重
        with self.assertRaises(semantic_ternary.SemanticError):
            semantic_ternary.validate_symbol("天天天阳")     # 非法取值
        self.assertTrue(semantic_ternary.validate_symbol("地天人地"))

    def test_describe_position_semantics(self):
        d = semantic_ternary.describe("地天人地")
        self.assertEqual(d["方"], "治理域")
        self.assertEqual(d["部"], "记录/凭证")
        self.assertEqual(d["家"], "守（黄）")
        d2 = semantic_ternary.describe("人天地天")
        self.assertEqual(d2["方"], "资源域")
        self.assertEqual(d2["部"], "门禁/检查")


class JiuzanTest(unittest.TestCase):
    def test_nine_zan_per_shou(self):
        for idx in (0, 40, 80):
            self.assertEqual(len(semantic_ternary.jiu_zan(idx)), 9)

    def test_fifth_zan_is_pivot(self):
        # 逢五为枢：第五赞两重皆【1】，且全书唯一枢位赞
        for idx in range(0, 81, 9):
            zan = semantic_ternary.jiu_zan(idx)
            self.assertTrue(zan[4]["为枢"])
            self.assertEqual([z["为枢"] for z in zan].count(True), 1)
        pivots = semantic_ternary.pivot_positions()
        self.assertEqual(len(pivots), 1)
        self.assertEqual(pivots[0]["赞位"], 5)
        self.assertEqual(pivots[0]["两重"], [1, 1])


class LedgerTest(unittest.TestCase):
    def setUp(self):
        self.ledger = semantic_ternary.load_ledger()

    def test_v1_fifteen_entries(self):
        self.assertEqual(self.ledger["version"], "V1")
        self.assertEqual(len(self.ledger["entries"]), 15)

    def test_ledger_valid(self):
        self.assertEqual(semantic_ternary.validate_ledger(self.ledger), [])

    def test_encode_decode_roundtrip(self):
        fu = semantic_ternary.encode("红线", self.ledger)
        self.assertEqual(fu, "地天人地")
        entry = semantic_ternary.decode(fu, self.ledger)
        self.assertEqual(entry["yingwen"], "red-line")
        fu2 = semantic_ternary.encode("append-only", self.ledger)
        self.assertEqual(fu2, "地人天地")

    def test_unknown_concept_rejected(self):
        with self.assertRaises(semantic_ternary.SemanticError):
            semantic_ternary.encode("不存在的概念", self.ledger)
        with self.assertRaises(semantic_ternary.SemanticError):
            semantic_ternary.decode("天天天地", self.ledger)  # 未入表语义符号

    def test_duplicate_symbol_detected(self):
        bad = {"entries": [self.ledger["entries"][0],
                           dict(self.ledger["entries"][0])]}
        problems = semantic_ternary.validate_ledger(bad)
        self.assertTrue(any("重复" in p for p in problems))

    def test_corrupt_ledger_raises_semantic_ternary_error(self):
        # 评审建议 5 整改：账本缺失/损坏转 SemanticError，不裸抛
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "broken.json")
            with open(p, "w", encoding="utf-8") as f:
                f.write("{not json")
            with self.assertRaises(semantic_ternary.SemanticError):
                semantic_ternary.load_ledger(p)
            with self.assertRaises(semantic_ternary.SemanticError):
                semantic_ternary.load_ledger(os.path.join(d, "missing.json"))


class MainTest(unittest.TestCase):
    def test_main_selfcheck_ok(self):
        import io
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = semantic_ternary.main()
        self.assertEqual(rc, 0)
        self.assertIn("SEMANTIC_OK", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
