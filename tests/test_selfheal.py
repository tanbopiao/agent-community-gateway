"""女蜗式自愈引擎测试——探测分级、应急恢复、提案产出、留痕格式。"""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "kernel"))
import selfheal  # noqa: E402


class TestProbe(unittest.TestCase):
    def test_probe_json_ok(self):
        """仓内 JSON 完好时，json 探测项全绿、无 failure。"""
        checks, failures = selfheal.probe(skip_tests=True, skip_selfcheck=True)
        json_checks = [c for c in checks if c["name"].startswith("json:")]
        self.assertEqual(len(json_checks), len(selfheal.JSON_TARGETS))
        self.assertTrue(all(c["ok"] for c in json_checks))
        self.assertFalse([f for f in failures if f["kind"].startswith("json_")])

    def test_probe_detects_corrupt_json(self, ):
        """JSON 损坏时检出 json_corrupt 且标记可修复。"""
        target = os.path.join(selfheal.ROOT, selfheal.JSON_TARGETS[0])
        original = open(target, encoding="utf-8").read()
        try:
            with open(target, "w", encoding="utf-8") as f:
                f.write("{broken!!")
            checks, failures = selfheal.probe(skip_tests=True, skip_selfcheck=True)
            kinds = [f["kind"] for f in failures]
            self.assertIn("json_corrupt", kinds)
            corrupt = [f for f in failures if f["kind"] == "json_corrupt"][0]
            self.assertTrue(corrupt["fixable"])
        finally:
            with open(target, "w", encoding="utf-8") as f:
                f.write(original)

    def test_selfcheck_skipped_without_base_url(self):
        """未配置网关地址时自检项跳过，不产生 failure。"""
        with mock.patch.dict(os.environ, {"GATEWAY_BASE_URL": ""}):
            checks, failures = selfheal.probe(skip_tests=True, skip_selfcheck=False)
        sc = [c for c in checks if c["name"] == "selfcheck"][0]
        self.assertTrue(sc["ok"])
        self.assertIn("跳过", sc["detail"])
        self.assertFalse([f for f in failures if f["check"] == "selfcheck"])


class TestHeal(unittest.TestCase):
    def test_unfixable_becomes_proposal(self):
        """不可修复项（测试未绿）转修复提案，不自动执行。"""
        repaired, proposals = selfheal.heal(
            [{"check": "tests", "kind": "tests_failing", "fixable": False, "detail": "3 failed"}])
        self.assertEqual(repaired, [])
        self.assertEqual(len(proposals), 1)
        self.assertEqual(proposals[0]["kind"], "tests_failing")

    def test_restore_json_rejects_corrupt_source(self):
        """恢复源本身损坏时不得写入，返回失败转提案。"""
        with mock.patch.object(selfheal.subprocess, "run") as run:
            run.return_value = mock.Mock(returncode=0, stdout="{still broken!!")
            ok, note = selfheal._restore_json("kernel/watchlist.json")
        self.assertFalse(ok)
        self.assertIn("无可恢复版本", note)


class TestSnapshot(unittest.TestCase):
    def test_snapshot_appends_log(self):
        """快照落盘且台账按序追加（只增不覆盖）。"""
        import shutil
        log_path = os.path.join(selfheal.HEAL_DIR, "selfheal-log.jsonl")
        before = open(log_path).read().splitlines() if os.path.exists(log_path) else []
        path = selfheal.snapshot([{"name": "t", "ok": True}], [], [], [])
        self.assertTrue(os.path.exists(path))
        after = open(log_path).read().splitlines()
        self.assertEqual(len(after), len(before) + 1)
        last = json.loads(after[-1])
        self.assertEqual(last["checks"], 1)
        shutil.rmtree(selfheal.HEAL_DIR, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
