#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""太玄经编程基座单测（2026-12-03）：三态互化、耦合封闭、玄符转译、
账本校验、八十一首九赞逢五为枢。"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "kernel"))

import taixu  # noqa: E402


class TristateTest(unittest.TestCase):
    def test_trigram_mapping(self):
        # 1107 号卷宗＋2026-12-03 宗源令：天1阳生发 / 地-1阴敛藏 / 人0中枢和
        self.assertEqual(taixu.TRIGRAM_TO_STATE, {"天": 1, "地": -1, "人": 0})

    def test_state_constants(self):
        self.assertEqual(taixu.STATE_YIN, -1)
        self.assertEqual(taixu.STATE_ZHONG, 0)
        self.assertEqual(taixu.STATE_YANG, 1)
        self.assertEqual(taixu.XUANSHU, "0*")

    def test_transition_through_pivot_allowed(self):
        self.assertTrue(taixu.can_transition(-1, 0))
        self.assertTrue(taixu.can_transition(0, 1))
        self.assertTrue(taixu.can_transition(1, 0))
        self.assertTrue(taixu.can_transition(0, -1))

    def test_direct_yin_yang_transition_forbidden(self):
        # 无枢则不化：-1↔1 禁止直转
        self.assertFalse(taixu.can_transition(-1, 1))
        self.assertFalse(taixu.can_transition(1, -1))

    def test_coupling_closed_rules(self):
        self.assertEqual(taixu.couple(-1, -1), -1)
        self.assertEqual(taixu.couple(1, 1), 1)
        self.assertEqual(taixu.couple(-1, 1), 0)
        self.assertEqual(taixu.couple(1, -1), 0)
        self.assertEqual(taixu.couple(0, 0), 0)

    def test_coupling_with_zhong_returns_xuanshu(self):
        # G2 缺口候裁：0+-1/0+1 输出态未封闭，返回悬枢不硬分配
        self.assertEqual(taixu.couple(0, -1), taixu.XUANSHU)
        self.assertEqual(taixu.couple(0, 1), taixu.XUANSHU)

    def test_invalid_state_rejected(self):
        with self.assertRaises(taixu.TaixuError):
            taixu.can_transition(3, 0)
        with self.assertRaises(taixu.TaixuError):
            taixu.can_transition(-2, 0)

    def test_coupling_invalid_input_rejected(self):
        # 评审硬伤 1 整改：非法入参抛错，不得静默并入悬枢
        with self.assertRaises(taixu.TaixuError):
            taixu.couple(1, 3)
        with self.assertRaises(taixu.TaixuError):
            taixu.couple(3, 1)
        with self.assertRaises(taixu.TaixuError):
            taixu.couple(2, 0)
        with self.assertRaises(taixu.TaixuError):
            taixu.couple(0, 2)


class XuanfuTest(unittest.TestCase):
    def test_roundtrip_all_81(self):
        for idx in range(81):
            fu = taixu.index_to_xuanfu(idx)
            self.assertEqual(taixu.xuanfu_to_index(fu), idx)

    def test_known_symbols(self):
        self.assertEqual(taixu.xuanfu_to_index("天天天天"), 80)
        self.assertEqual(taixu.xuanfu_to_index("地地地地"), 0)
        self.assertEqual(taixu.index_to_xuanfu(0), "地地地地")
        self.assertEqual(taixu.index_to_xuanfu(80), "天天天天")

    def test_format_validation(self):
        with self.assertRaises(taixu.TaixuError):
            taixu.validate_xuanfu("天天天")       # 不足四重
        with self.assertRaises(taixu.TaixuError):
            taixu.validate_xuanfu("天天天阳")     # 非法取值
        self.assertTrue(taixu.validate_xuanfu("地天人地"))

    def test_describe_position_semantics(self):
        d = taixu.describe("地天人地")
        self.assertEqual(d["方"], "治理域")
        self.assertEqual(d["部"], "记录/凭证")
        self.assertEqual(d["家"], "守（黄）")
        d2 = taixu.describe("人天地天")
        self.assertEqual(d2["方"], "资源域")
        self.assertEqual(d2["部"], "门禁/检查")


class JiuzanTest(unittest.TestCase):
    def test_nine_zan_per_shou(self):
        for idx in (0, 40, 80):
            self.assertEqual(len(taixu.jiu_zan(idx)), 9)

    def test_fifth_zan_is_pivot(self):
        # 逢五为枢：第五赞两重皆【0】（中），且全书唯一枢位赞
        for idx in range(0, 81, 9):
            zan = taixu.jiu_zan(idx)
            self.assertTrue(zan[4]["为枢"])
            self.assertEqual([z["为枢"] for z in zan].count(True), 1)
        pivots = taixu.pivot_positions()
        self.assertEqual(len(pivots), 1)
        self.assertEqual(pivots[0]["赞位"], 5)
        self.assertEqual(pivots[0]["两重"], [0, 0])


class LedgerTest(unittest.TestCase):
    def setUp(self):
        self.ledger = taixu.load_ledger()

    def test_v1_fifteen_entries(self):
        self.assertEqual(self.ledger["version"], "V1")
        self.assertEqual(len(self.ledger["entries"]), 15)

    def test_ledger_valid(self):
        self.assertEqual(taixu.validate_ledger(self.ledger), [])

    def test_encode_decode_roundtrip(self):
        fu = taixu.encode("红线", self.ledger)
        self.assertEqual(fu, "地天人地")
        entry = taixu.decode(fu, self.ledger)
        self.assertEqual(entry["yingwen"], "red-line")
        fu2 = taixu.encode("append-only", self.ledger)
        self.assertEqual(fu2, "地人天地")

    def test_unknown_concept_rejected(self):
        with self.assertRaises(taixu.TaixuError):
            taixu.encode("不存在的概念", self.ledger)
        with self.assertRaises(taixu.TaixuError):
            taixu.decode("天天天地", self.ledger)  # 未入表玄符

    def test_duplicate_symbol_detected(self):
        bad = {"entries": [self.ledger["entries"][0],
                           dict(self.ledger["entries"][0])]}
        problems = taixu.validate_ledger(bad)
        self.assertTrue(any("重复" in p for p in problems))

    def test_corrupt_ledger_raises_taixu_error(self):
        # 评审建议 5 整改：账本缺失/损坏转 TaixuError，不裸抛
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "broken.json")
            with open(p, "w", encoding="utf-8") as f:
                f.write("{not json")
            with self.assertRaises(taixu.TaixuError):
                taixu.load_ledger(p)
            with self.assertRaises(taixu.TaixuError):
                taixu.load_ledger(os.path.join(d, "missing.json"))


class MainTest(unittest.TestCase):
    def test_main_selfcheck_ok(self):
        import io
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = taixu.main()
        self.assertEqual(rc, 0)
        self.assertIn("TAIXU_OK", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
