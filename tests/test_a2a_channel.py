#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""可信 A2A 记忆通道测试（2026-12-02 接缝闭环）。

覆盖：
- /a2a/report 无令牌拒绝（401）；
- X-ATH-DID 与令牌主体不一致即拒绝（401 identity_mismatch）——接缝校验本体；
- 缺 truth:report scope 拒绝（403）；
- 合法上报返回可信凭证（trusted=true，含链式哈希与 Merkle 路径）；
- 篡改记忆校验必 FAIL（memory_mismatch）；
- /merkle/proof 与凭证一致；/a2a/query 命中。

用法: python3 tests/test_a2a_channel.py（自足脚本，子进程起网关，隔离数据目录）
"""
import hashlib
import hmac
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GW = os.path.join(ROOT, "gateway", "ath_gateway.py")

REG_SECRET = "test-reg-" + os.urandom(8).hex()
CONFIRM_SECRET = "test-confirm-" + os.urandom(8).hex()
USER = "a2a-channel-test-user"

results = []


def check(name, cond, evidence=""):
    results.append((name, bool(cond), evidence))
    print(f"{'PASS' if cond else 'FAIL'}  {name}  {evidence}")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def call(base, method, path, body=None, token=None, did=None):
    req = urllib.request.Request(base + path, method=method)
    data = json.dumps(body).encode() if body is not None else None
    if data:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    if did:
        req.add_header("X-ATH-DID", did)
    try:
        with urllib.request.urlopen(req, data=data, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def register(base, name, scopes):
    proof = hmac.new(REG_SECRET.encode(), f"register:{name}".encode(), hashlib.sha256).hexdigest()
    status, resp = call(base, "POST", "/ath/agents/register",
                        {"name": name, "registration_proof": proof, "scopes": scopes})
    assert status == 200, resp
    return resp


def get_token(base, creds, scopes):
    """九步握手取令牌（确认凭证按协议现算 HMAC）。"""
    _, hs = call(base, "POST", "/ath/handshake/init",
                 {"client_did": creds["did"], "nonce": os.urandom(16).hex()})
    proof = hmac.new(creds["client_secret"].encode(), hs["nonce"].encode(), hashlib.sha256).hexdigest()
    _, ir = call(base, "POST", "/ath/handshake/verify",
                 {"hs_id": hs["hs_id"], "client_id": creds["client_id"], "proof": proof})
    assert ir.get("success"), ir
    _, ar = call(base, "POST", "/ath/auth/request",
                 {"hs_id": hs["hs_id"], "client_id": creds["client_id"],
                  "user_id": USER, "scopes": scopes})
    confirm = hmac.new(CONFIRM_SECRET.encode(),
                       f"confirm:{ar['request_id']}:{USER}".encode(), hashlib.sha256).hexdigest()
    _, pa = call(base, "POST", "/ath/auth/confirm",
                 {"request_id": ar["request_id"], "approved": True,
                  "scopes": scopes, "confirmation_proof": confirm})
    _, tr = call(base, "POST", "/ath/token", {"request_id": ar["request_id"]})
    return tr["access_token"]


def main():
    data_dir = tempfile.mkdtemp(prefix="ath-a2a-test-")
    port = free_port()
    env = dict(os.environ, ATH_DATA_DIR=data_dir,
               ATH_REGISTRATION_SECRET=REG_SECRET,
               ATH_USER_CONFIRM_SECRET=CONFIRM_SECRET,
               ATH_SEED_DEMO="0")
    proc = subprocess.Popen([sys.executable, GW, str(port)], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(50):
            try:
                call(base, "GET", "/health")
                break
            except Exception:
                time.sleep(0.2)
        else:
            raise RuntimeError("gateway did not start")

        # 无令牌上报 → 401
        code, resp = call(base, "POST", "/a2a/report", {"memory": {"subject": "s", "claim": "c"}})
        check("report_without_token_401", code == 401, str(resp))

        # 注册两个接入方：一个持 truth:report，一个只读
        writer = register(base, "a2a-writer", ["a2a:discover", "truth:report"])
        reader = register(base, "a2a-reader", ["a2a:discover"])
        w_token = get_token(base, writer, ["a2a:discover", "truth:report"])
        r_token = get_token(base, reader, ["a2a:discover"])

        # 身份头与令牌主体不一致 → 401 identity_mismatch（接缝校验本体）
        code, resp = call(base, "POST", "/a2a/report",
                          {"memory": {"subject": "s", "claim": "c"}},
                          token=w_token, did="did:ath:agent-spoofed")
        check("identity_mismatch_rejected", code == 401 and resp.get("error") == "identity_mismatch", str(resp))

        # 缺身份头同样拒绝
        code, resp = call(base, "POST", "/a2a/report",
                          {"memory": {"subject": "s", "claim": "c"}}, token=w_token)
        check("missing_did_header_rejected", code == 401 and resp.get("error") == "identity_mismatch", str(resp))

        # 只读接入方上报 → 403（缺 truth:report）
        code, resp = call(base, "POST", "/a2a/report",
                          {"memory": {"subject": "s", "claim": "c"}},
                          token=r_token, did=reader["did"])
        check("read_only_report_403", code == 403, str(resp))

        # 合法上报 → 可信凭证（先报两条，保证 Merkle 树 ≥2 叶、路径非空）
        mem0 = {"subject": "角色A", "claim": "29岁"}
        code, _ = call(base, "POST", "/a2a/report", {"memory": mem0, "trust_level": "observed"},
                       token=w_token, did=writer["did"])
        assert code == 200
        mem = {"subject": "角色B", "claim": "可信记忆"}
        code, cred = call(base, "POST", "/a2a/report", {"memory": mem, "trust_level": "verified"},
                          token=w_token, did=writer["did"])
        check("report_ok_trusted", code == 200 and cred.get("trusted") is True
              and cred.get("agent_did") == writer["did"], str(cred)[:120])
        check("credential_has_merkle", bool(cred.get("merkle_path")) and cred.get("merkle_root"), str(cred)[:80])

        # 合法校验 → valid
        code, v = call(base, "POST", "/a2a/verify", {"credential": cred, "memory": mem},
                       token=r_token, did=reader["did"])
        check("verify_ok", code == 200 and v.get("valid") is True, str(v))

        # 篡改记忆 → FAIL
        bad = dict(mem, claim="篡改后")
        code, v = call(base, "POST", "/a2a/verify", {"credential": cred, "memory": bad},
                       token=r_token, did=reader["did"])
        check("tamper_rejected", code == 200 and v.get("valid") is False
              and v.get("reason") == "memory_mismatch", str(v))

        # 篡改 Merkle 路径 → FAIL
        bad_cred = json.loads(json.dumps(cred))
        bad_cred["merkle_path"][0]["hash"] = "0" * 64
        code, v = call(base, "POST", "/a2a/verify", {"credential": bad_cred, "memory": mem},
                       token=r_token, did=reader["did"])
        check("merkle_tamper_rejected", code == 200 and v.get("valid") is False, str(v))

        # /merkle/proof 与凭证一致
        code, proof = call(base, "GET", f"/merkle/proof?memory_id={cred['memory_id']}",
                           token=r_token, did=reader["did"])
        check("merkle_proof_consistent", code == 200 and proof.get("merkle_root") == cred["merkle_root"], str(proof)[:100])

        # /a2a/query 命中
        code, q = call(base, "GET", "/a2a/query?subject=%E8%A7%92%E8%89%B2B",
                       token=r_token, did=reader["did"])
        check("query_hits", code == 200 and len(q.get("hits", [])) == 1, str(q)[:100])

        # 汇总
        failed = [n for n, ok, _ in results if not ok]
        print(f"\n{len(results) - len(failed)}/{len(results)} passed")
        return 0 if not failed else 1
    finally:
        proc.terminate()
        proc.wait(timeout=10)


if __name__ == "__main__":
    sys.exit(main())
