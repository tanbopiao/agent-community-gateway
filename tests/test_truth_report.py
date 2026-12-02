#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""真值上报端点 /ath/protected/truth:report 功能测试（2026-12-03, 宗源令「要」）。

覆盖：无令牌 401、越权 scope 403、坏请求体 400、非法条目 422（含英文漂移拦截）、
合格条目 200 并落真值账本、位阶冲突受理但标记须人工审批、单条直传兼容。
沿用 test_ath_gateway.py 的 subprocess 起服模式（端口 19131，演示接入方播种）。
unittest 风格，pytest 可收集。
"""
import hashlib
import hmac
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GW = os.path.join(ROOT, "gateway", "ath_gateway.py")
PORT = 19131
BASE = f"http://127.0.0.1:{PORT}"
LEDGER_NAME = "truth_ledger.jsonl"


def call(method, path, body=None, token=None):
    req = urllib.request.Request(BASE + path, method=method)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    data = json.dumps(body).encode() if body is not None else None
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, data=data, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def entry(**kw):
    base = {"可信状态": "实", "层级": "实例层", "结论": "样例结论",
            "依据": ["命令输出摘要"], "来源": ["上位条目-01"]}
    base.update(kw)
    return base


class TruthReportTest(unittest.TestCase):
    proc = None
    data_dir = None
    token = None          # 含 truth:report 范围的令牌
    plain_token = None    # 不含 truth:report 范围的令牌

    @classmethod
    def setUpClass(cls):
        cls.data_dir = tempfile.mkdtemp(prefix="truth-report-test-")
        env = dict(os.environ, ATH_DATA_DIR=cls.data_dir, ATH_SEED_DEMO="1")
        cls.proc = subprocess.Popen(
            [sys.executable, GW, str(PORT)], env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                call("GET", "/health")
                break
            except Exception:
                time.sleep(0.2)
        else:
            raise RuntimeError("gateway did not start")
        agents = json.load(open(os.path.join(cls.data_dir, "agents.json")))
        cid = next(iter(agents))
        sec = agents[cid]["client_secret"]
        did = agents[cid]["did"]
        preauth_secret = json.load(
            open(os.path.join(cls.data_dir, "keys.json")))["preauth_secret"].encode()

        def get_token(scopes, user_id):
            nonce = secrets.token_hex(16)
            _, r = call("POST", "/ath/handshake/init",
                        {"client_did": did, "nonce": nonce})
            proof = hmac.new(sec.encode(), r["nonce"].encode(),
                             hashlib.sha256).hexdigest()
            s, _ = call("POST", "/ath/handshake/verify",
                        {"hs_id": r["hs_id"], "client_id": cid, "proof": proof})
            assert s == 200, s
            issued_at = int(time.time())
            scope_key = ",".join(sorted(scopes))
            pre = hmac.new(preauth_secret,
                           f"preauth:{did}:{user_id}:{issued_at}:{scope_key}".encode(),
                           hashlib.sha256).hexdigest()
            _, r = call("POST", "/ath/auth/request",
                        {"hs_id": r["hs_id"], "client_id": cid, "scopes": scopes,
                         "user_id": user_id, "pre_authorization": pre,
                         "pre_issued_at": issued_at})
            rid = r["request_id"]
            client_proof = hmac.new(sec.encode(), ("token:" + rid).encode(),
                                    hashlib.sha256).hexdigest()
            _, r = call("POST", "/ath/token",
                        {"request_id": rid, "client_id": cid,
                         "client_proof": client_proof})
            return r["access_token"]

        cls.token = get_token(["a2a:discover", "truth:report"], "u-truth")
        cls.plain_token = get_token(["a2a:discover"], "u-plain")

    @classmethod
    def tearDownClass(cls):
        if cls.proc:
            cls.proc.terminate()
            cls.proc.wait(timeout=10)
        if cls.data_dir:
            shutil.rmtree(cls.data_dir, ignore_errors=True)

    def ledger_lines(self):
        path = os.path.join(self.data_dir, LEDGER_NAME)
        if not os.path.exists(path):
            return []
        with open(path, encoding="utf-8") as f:
            return [json.loads(line) for line in f if line.strip()]

    def test_no_token_401(self):
        s, r = call("POST", "/ath/protected/truth:report", {"entries": [entry()]})
        self.assertEqual(s, 401)
        self.assertEqual(r.get("error"), "unauthorized")

    def test_scope_not_granted_403(self):
        s, r = call("POST", "/ath/protected/truth:report",
                    {"entries": [entry()]}, token=self.plain_token)
        self.assertEqual(s, 403)
        self.assertEqual(r.get("error"), "forbidden")

    def test_bad_body_400(self):
        s, r = call("POST", "/ath/protected/truth:report",
                    {"note": "没有条目"}, token=self.token)
        self.assertEqual(s, 400)
        self.assertEqual(r.get("error"), "bad_request")
        s, r = call("POST", "/ath/protected/truth:report",
                    {"entries": ["不是对象"]}, token=self.token)
        self.assertEqual(s, 400)

    def test_invalid_entry_422_no_ledger_write(self):
        before = len(self.ledger_lines())
        # 缺依据的「实」条目：硬伤
        s, r = call("POST", "/ath/protected/truth:report",
                    {"entries": [entry(依据=[])]}, token=self.token)
        self.assertEqual(s, 422)
        self.assertEqual(r.get("error"), "validation_failed")
        self.assertTrue(r.get("problems"))
        # 英文漂移拦截（CASE-05 口径）
        drifted = {"triv": "实", "层级": "实例层", "结论": "x",
                   "依据": ["y"], "来源": ["z"]}
        s, r = call("POST", "/ath/protected/truth:report",
                    {"entries": [drifted]}, token=self.token)
        self.assertEqual(s, 422)
        self.assertTrue(any("语义已漂移" in p for p in r.get("problems", [])))
        self.assertEqual(len(self.ledger_lines()), before)

    def test_valid_entry_200_ledger_written(self):
        before = len(self.ledger_lines())
        s, r = call("POST", "/ath/protected/truth:report",
                    {"entries": [entry(结论="网关真值上报联调结论")]}, token=self.token)
        self.assertEqual(s, 200)
        self.assertTrue(r.get("ok"))
        self.assertEqual(r.get("受理"), 1)
        self.assertFalse(r.get("须人工审批"))
        self.assertTrue(r.get("标识") and r["标识"][0].startswith("TRIV-"))
        lines = self.ledger_lines()
        self.assertEqual(len(lines), before + 1)
        rec = lines[-1]
        self.assertEqual(rec["结论"], "网关真值上报联调结论")
        self.assertTrue(rec["标识"].startswith("TRIV-"))
        self.assertTrue(rec.get("受理时间"))
        self.assertTrue(rec.get("上报方"))

    def test_rank_conflict_accepted_but_flagged(self):
        before = len(self.ledger_lines())
        s, r = call("POST", "/ath/protected/truth:report",
                    {"entries": [
                        entry(可信状态="实", 层级="实例层", 结论="系统层配置可持久"),
                        entry(可信状态="推", 层级="规则层", 结论="系统层配置可持久"),
                    ]}, token=self.token)
        self.assertEqual(s, 200)
        self.assertTrue(r.get("ok"))
        self.assertEqual(r.get("受理"), 2)
        self.assertTrue(r.get("须人工审批"))
        self.assertTrue(r.get("位阶冲突"))
        self.assertEqual(len(self.ledger_lines()), before + 2)

    def test_single_entry_direct(self):
        before = len(self.ledger_lines())
        s, r = call("POST", "/ath/protected/truth:report",
                    entry(结论="单条直传兼容结论"), token=self.token)
        self.assertEqual(s, 200)
        self.assertEqual(r.get("受理"), 1)
        self.assertEqual(self.ledger_lines()[before]["结论"], "单条直传兼容结论")


if __name__ == "__main__":
    unittest.main(verbosity=2)
