#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""did:oan 适配层测试（2026-12-02 工物所身份网络线接入）。

覆盖：
- 语法解析：规范形（5 位 base58 路由码 + 32 位后缀码）通过；语义码推断主体类型；
- 拒绝：错方法前缀、错长度、含 0/O/I/l 字符、非字符串；
- 归一化：大写路由码归一；
- 握手准入：did:oan 合法 DID 可发起握手（audit 留痕 handshake_init_oan）；
  语法非法的 did:oan 被拒（400）；did:ath: 原路径不受影响；
- 解析降级：官方端点不可达时按语法级文档降级，不抛异常。

用法: python3 tests/test_did_oan.py（自足脚本，子进程起网关，隔离数据目录）
"""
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
sys.path.insert(0, os.path.join(ROOT, "gateway"))
import did_oan  # noqa: E402

results = []


def check(name, cond, evidence=""):
    results.append((name, bool(cond), evidence))
    print(f"{'PASS' if cond else 'FAIL'}  {name}  {evidence}")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def call(base, method, path, body=None):
    req = urllib.request.Request(base + path, method=method)
    data = json.dumps(body).encode() if body is not None else None
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, data=data, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def main():
    # ---- 单元: 语法解析 ----
    # 构造规范形: 路由码 AGabc(5), 后缀码 32 位 base58
    routing, suffix = "AGabc", "123456789ABCDEFGHJKLMNPQRSTUVWXY"
    assert len(routing) == 5 and len(suffix) == 32
    did = f"did:oan:{routing}:{suffix}"
    parts = did_oan.parse_did_oan(did)
    check("parse_ok", parts["routing_code"] == routing and parts["suffix_code"] == suffix)
    check("subject_type_inferred", parts["subject_type"] == "agent_service", str(parts["subject_type"]))

    check("skill_code", did_oan.parse_did_oan(f"did:oan:SKabc:{suffix}")["subject_type"] == "skill")
    check("mcp_code", did_oan.parse_did_oan(f"did:oan:MCabc:{suffix}")["subject_type"] == "mcp_server")

    bad_cases = [
        ("wrong_method", "did:web:AGabc:" + suffix),
        ("short_routing", "did:oan:AGab:" + suffix),
        ("short_suffix", "did:oan:AGabc:" + suffix[:-1]),
        ("zero_char", "did:oan:AG0bc:" + suffix),
        ("upper_O", "did:oan:AGObc:" + suffix),
        ("not_string", None),
    ]
    for name, val in bad_cases:
        try:
            did_oan.parse_did_oan(val)
            check("reject_" + name, False, "no error raised")
        except did_oan.DidOanError:
            check("reject_" + name, True)

    check("normalize_upper", did_oan.normalize_did_oan("did:oan:AGABC:" + suffix)
          == f"did:oan:AGABC:{suffix}")
    check("valid_client_did_ath", did_oan.valid_client_did("did:ath:agent-12345678"))
    check("valid_client_did_oan", did_oan.valid_client_did(did))
    check("valid_client_did_bad", not did_oan.valid_client_did("did:oan:XX:" + suffix))
    check("valid_client_did_other", not did_oan.valid_client_did("did:web:example.com"))

    # ---- 解析降级: 官方端点不可达 ----
    doc, meta = did_oan.resolve_did_oan(did, endpoint="http://127.0.0.1:1")
    check("resolve_fallback", doc["id"] == did and meta["source"] == "syntax-fallback", meta["source"])

    # ---- 集成: 握手准入 ----
    data_dir = tempfile.mkdtemp(prefix="ath-oan-test-")
    port = free_port()
    env = dict(os.environ, ATH_DATA_DIR=data_dir, ATH_SEED_DEMO="0",
               OAN_RESOLVER_ENDPOINT="")  # 集成测试关闭远程解析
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

        # did:oan 合法 DID 握手准入
        code, resp = call(base, "POST", "/ath/handshake/init",
                          {"client_did": did, "nonce": os.urandom(16).hex()})
        check("handshake_oan_accepted", code == 200 and resp.get("hs_id"), f"{code} {resp}")

        # did:oan 语法非法被拒
        code, resp = call(base, "POST", "/ath/handshake/init",
                          {"client_did": "did:oan:bad:", "nonce": os.urandom(16).hex()})
        check("handshake_oan_bad_rejected", code == 400, f"{code}")

        # did:ath: 原路径不受影响
        code, resp = call(base, "POST", "/ath/handshake/init",
                          {"client_did": "did:ath:agent-test", "nonce": os.urandom(16).hex()})
        check("handshake_ath_unaffected", code == 200, f"{code}")

        # 审计留痕
        time.sleep(0.3)
        with open(os.path.join(data_dir, "audit.jsonl"), "r", encoding="utf-8") as f:
            audit_text = f.read()
        check("audit_oan_recorded", "handshake_init_oan" in audit_text)
    finally:
        proc.terminate()
        proc.wait(timeout=5)

    failed = [n for n, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} passed")
    if failed:
        print("FAILED:", ", ".join(failed))
        sys.exit(1)


if __name__ == "__main__":
    main()
