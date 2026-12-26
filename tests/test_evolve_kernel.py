#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""evolve-kernel 指纹分层与裁决册合并视图单测（2026-12-02）。
运行：python3 -m pytest tests/test_evolve_kernel.py -q
（无 pytest 时：python3 tests/test_evolve_kernel.py 直接跑断言）"""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "kernel"))
import evolve  # noqa: E402


def entry(repo="org/repo", releases=None, commits=None, score=5):
    return {
        "repo": repo,
        "releases": releases or [],
        "commits": commits or [],
        "score": score,
        "reasons": [],
        "judge": None,
    }


class FingerprintTests(unittest.TestCase):
    def test_observation_fingerprint(self):
        """观察类＝仓+「持续观察」，动作文案不进指纹。"""
        e1 = entry(commits=[{"sha": "aaa", "message": "fix bug", "url": ""}])
        e2 = entry(commits=[{"sha": "bbb", "message": "docs update", "url": ""}])
        self.assertEqual(evolve.fingerprint(e1), "org/repo|持续观察")
        self.assertEqual(evolve.fingerprint(e1), evolve.fingerprint(e2))

    def test_release_fingerprint(self):
        """版本类＝仓+release tag；新版本产生新指纹（新案子入账）。"""
        e1 = entry(releases=[{"tag": "v1.0", "name": "", "url": ""}])
        e2 = entry(releases=[{"tag": "v1.0", "name": "", "url": ""},
                             {"tag": "v2.0", "name": "", "url": ""}])
        self.assertEqual(evolve.fingerprint(e1), "org/repo|release:v1.0")
        self.assertNotEqual(evolve.fingerprint(e1), evolve.fingerprint(e2))

    def test_keyword_fingerprint(self):
        """关键词类＝仓+命中 commit sha；新架构提交产生新指纹。"""
        e1 = entry(commits=[{"sha": "abc1", "message": "rewrite kernel", "url": ""}])
        e2 = entry(commits=[{"sha": "abc1", "message": "rewrite kernel", "url": ""}])
        e3 = entry(commits=[{"sha": "abc1", "message": "rewrite kernel", "url": ""},
                            {"sha": "def2", "message": "major redesign", "url": ""}])
        self.assertEqual(evolve.fingerprint(e1), "org/repo|kw:abc1")
        self.assertEqual(evolve.fingerprint(e1), evolve.fingerprint(e2))
        self.assertNotEqual(evolve.fingerprint(e1), evolve.fingerprint(e3))

    def test_release_priority_over_keyword(self):
        """有 release 时按版本类指纹（与建议动作优先级一致）。"""
        e = entry(releases=[{"tag": "v1.0", "name": "", "url": ""}],
                  commits=[{"sha": "abc1", "message": "rewrite kernel", "url": ""}])
        self.assertEqual(evolve.fingerprint(e), "org/repo|release:v1.0")


class MergedViewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.patcher = mock.patch.object(evolve, "PROPOSALS_DIR", self.tmp)
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()

    def _write(self, name, data):
        with open(os.path.join(self.tmp, name), "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)

    def test_ruled_repo_skipped(self):
        """仓级已裁（最新裁决非「重开观察」）不进待评估清单。"""
        self._write("adjudications.json", [
            {"fingerprint": "old-fp", "repo": "org/ruled",
             "ruling": "深拆归档", "ruled_at": "2026-12-01", "source": "项目决策"}])
        results = [entry(repo="org/ruled")]
        self.assertEqual(evolve.write_proposals(results), [])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "pending.json")))

    def test_reopen_observation_allows_proposal(self):
        """最新裁决为「重开观察」时该仓重新开放提案。"""
        self._write("adjudications.json", [
            {"fingerprint": "old-fp", "repo": "org/ruled",
             "ruling": "深拆归档", "ruled_at": "2026-12-01", "source": "项目决策"},
            {"fingerprint": "", "repo": "org/ruled",
             "ruling": "重开观察", "ruled_at": "2026-12-02", "source": "项目决策"}])
        results = [entry(repo="org/ruled")]
        items = evolve.write_proposals(results)
        self.assertEqual(len(items), 1)

    def test_ruled_fingerprint_skipped(self):
        """指纹已裁不进待评估清单（同仓未裁指纹不受影响）。"""
        self._write("adjudications.json", [
            {"fingerprint": "org/x|持续观察", "repo": "org/x",
             "ruling": "归档", "ruled_at": "2026-12-02", "source": "项目决策"}])
        results = [entry(repo="org/x"), entry(repo="org/y")]
        items = evolve.write_proposals(results)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["repo"], "org/y")

    def test_missing_register_no_effect(self):
        """无裁决册时行为与原逻辑一致（仅指纹去重）。"""
        results = [entry(repo="org/z")]
        items = evolve.write_proposals(results)
        self.assertEqual(len(items), 1)
        again = evolve.write_proposals(results)
        self.assertEqual(again, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
