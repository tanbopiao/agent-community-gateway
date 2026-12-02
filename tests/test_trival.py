#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""三值真值状态编码（中性版）单测：两轴枚举、七条校验、英文漂移拦截、
位阶裁定、五例验证样例。"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "kernel"))

import trival  # noqa: E402


def entry(**kw):
    base = {"可信状态": "实", "层级": "实例层", "结论": "样例结论",
            "依据": ["命令输出摘要"], "来源": ["上位条目-01"]}
    base.update(kw)
    return base


class EnumTest(unittest.TestCase):
    def test_axis_values(self):
        self.assertEqual(trival.TRIV_VALUES, ("实", "推", "疑"))
        self.assertEqual(trival.LAYER_VALUES,
                         ("本体层", "规则层", "实例层", "证据层"))

    def test_layer_rank_order(self):
        self.assertGreater(trival.LAYER_RANK["本体层"], trival.LAYER_RANK["规则层"])
        self.assertGreater(trival.LAYER_RANK["规则层"], trival.LAYER_RANK["实例层"])
        self.assertGreater(trival.LAYER_RANK["实例层"], trival.LAYER_RANK["证据层"])


class ValidateEntryTest(unittest.TestCase):
    def test_valid_entry_passes(self):
        self.assertEqual(trival.validate_entry(entry()), [])

    def test_verified_requires_evidence(self):
        problems = trival.validate_entry(entry(依据=[]))
        self.assertTrue(any("依据为空" in p for p in problems))

    def test_evidence_layer_requires_source(self):
        problems = trival.validate_entry(entry(层级="证据层", 来源=[]))
        self.assertTrue(any("来源为空" in p for p in problems))

    def test_uncertain_must_not_assert(self):
        problems = trival.validate_entry(
            entry(可信状态="疑", 结论="该配置已确认持久", 依据=[]))
        self.assertTrue(any("疑不得硬判" in p for p in problems))

    def test_bad_enum_rejected(self):
        self.assertTrue(trival.validate_entry(entry(可信状态="对")))
        self.assertTrue(trival.validate_entry(entry(层级="第5层")))


class DriftTest(unittest.TestCase):
    def test_english_field_key_rejected(self):
        # CASE-05：把状态「实」写成 evidence——语义被换成实体，拦截
        drifted = {"triv": "实", "层级": "实例层", "结论": "x",
                   "依据": ["y"], "来源": ["z"]}
        problems = trival.validate_entry(drifted)
        self.assertTrue(any("语义已漂移" in p for p in problems))

    def test_english_value_rejected(self):
        problems = trival.validate_entry(entry(可信状态="verified"))
        self.assertTrue(any("语义已漂移" in p for p in problems))
        problems2 = trival.validate_entry(entry(层级="ontology"))
        self.assertTrue(any("语义已漂移" in p for p in problems2))


class ValidateEntriesTest(unittest.TestCase):
    def test_group_valid(self):
        self.assertEqual(trival.validate_entries([entry(), entry(可信状态="推")]), [])

    def test_rank_conflict_flagged(self):
        # 同一结论，层级与可信状态均不同 → 位阶冲突，须人工审批
        a = entry(可信状态="实", 层级="实例层", 结论="系统层配置可持久")
        b = entry(可信状态="推", 层级="规则层", 结论="系统层配置可持久")
        problems = trival.validate_entries([a, b])
        self.assertTrue(any("位阶冲突" in p and "人工审批" in p for p in problems))

    def test_same_state_different_layer_not_conflict(self):
        a = entry(可信状态="实", 层级="实例层", 结论="同一结论")
        b = entry(可信状态="实", 层级="规则层", 结论="同一结论")
        self.assertEqual(trival.validate_entries([a, b]), [])

    def test_non_list_rejected(self):
        self.assertTrue(trival.validate_entries("not-a-list"))


class OverrideTest(unittest.TestCase):
    def test_upper_overrides_lower(self):
        self.assertTrue(trival.can_override("本体层", "实例层"))
        self.assertTrue(trival.can_override("规则层", "证据层"))

    def test_lower_cannot_override_upper(self):
        self.assertFalse(trival.can_override("证据层", "本体层"))
        self.assertFalse(trival.can_override("实例层", "规则层"))

    def test_same_layer_not_decided_here(self):
        # 同层冲突走人工审批，本函数不裁定
        self.assertFalse(trival.can_override("规则层", "规则层"))

    def test_invalid_layer_raises(self):
        with self.assertRaises(trival.TrivalError):
            trival.can_override("第5层", "实例层")


class AdjudicateTest(unittest.TestCase):
    def test_summary_shape(self):
        result = trival.adjudicate([entry()])
        self.assertEqual(result["条目数"], 1)
        self.assertEqual(result["通过条目"], 1)
        self.assertFalse(result["须人工审批"])

    def test_conflict_marks_review(self):
        a = entry(可信状态="实", 层级="实例层", 结论="X")
        b = entry(可信状态="推", 层级="规则层", 结论="X")
        result = trival.adjudicate([a, b])
        self.assertTrue(result["须人工审批"])
        self.assertEqual(len(result["位阶冲突"]), 1)

    def test_non_list_summary(self):
        result = trival.adjudicate(None)
        self.assertFalse(result["须人工审批"])


if __name__ == "__main__":
    unittest.main()
