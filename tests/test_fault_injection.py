#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ATH 网关故障注入测试（R7 整改，2026-12-02）。

覆盖四类注入：重启恢复、账本损坏、并发重放、畸形输入与限流。
独立端口与数据目录，不与核对题相互影响。可直接运行，也可被 pytest 收集。

用法: python3 tests/test_fault_injection.py   或   pytest tests/test_fault_injection.py -v
"""

import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GW = os.path.join(ROOT, "gateway", "ath_gateway.py")
PORT = int(os.environ.get("FI_PORT", "19131"))
BASE = f"http://127.0.0.1:{PORT}"


def call(method, path, body=None, token=None, raw=None):
    req = urllib.request.Request(BASE + path, method=method)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, data=data, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {}


def start_gw(data_dir, port=PORT):
    env = dict(os.environ, ATH_DATA_DIR=data_dir, ATH_SEED_DEMO="1",
               ATH_RATE_LIMIT=os.environ.get("FI_RATE_LIMIT", "100000"))
    p = subprocess.Popen([sys.executable, GW, str(port)], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            call("GET", "/health")
            return p
        except Exception:
            time.sleep(0.2)
    raise RuntimeError("gateway did not start")


def stop_gw(p):
    p.send_signal(signal.SIGKILL)
    p.wait(timeout=10)


def get_demo_agent(data_dir):
    agents = json.load(open(os.path.join(data_dir, "agents.json"), encoding="utf-8"))
    cid = next(iter(agents))
    return agents[cid]


def _chain_append(ledger, rec):
    """按网关同款哈希链格式追加一条记录（测试注入用）。"""
    prev = "0" * 64
    if os.path.exists(ledger):
        for line in open(ledger, encoding="utf-8"):
            line = line.strip()
            if line:
                try:
                    prev = json.loads(line).get("hash", prev)
                except Exception:
                    pass
    rec["prev"] = prev
    import hashlib
    rec["hash"] = hashlib.sha256(
        json.dumps(rec, ensure_ascii=False, sort_keys=True).encode()).hexdigest()
    with open(ledger, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def fi1_restart_revocation_persist(tmp):
    """注入: 杀进程重启。预期: 内存握手态丢失(需重走握手); 吊销名单从账本恢复不丢。"""
    import base64
    import hashlib
    import hmac as _h

    p = start_gw(tmp)
    try:
        agent = get_demo_agent(tmp)
        did = agent["did"]
        # 造一个进行中的握手, 重启后应失效
        nonce = secrets.token_hex(16)
        s, r = call("POST", "/ath/handshake/init", {"client_did": did, "nonce": nonce})
        assert s == 200, f"握手失败 {s}"
        hs_id = r["hs_id"]
        # 自签一枚有效令牌并注入吊销事件 (不依赖完整授权链)
        keys = json.load(open(os.path.join(tmp, "keys.json"), encoding="utf-8"))
        server_secret = keys["server_secret"].encode()
        jti = secrets.token_hex(8)
        payload = {"agent_did": did, "user_id": "fi-user", "scopes": ["a2a:discover"],
                   "iat": int(time.time()), "exp": int(time.time()) + 3600, "jti": jti}
        body = base64.urlsafe_b64encode(
            json.dumps(payload, sort_keys=True).encode()).decode().rstrip("=")
        sig = _h.new(server_secret, body.encode(), hashlib.sha256).hexdigest()
        token = "ath_" + body + "." + sig
        s, _ = call("GET", "/ath/protected/discover", token=token)
        assert s == 200, f"自签令牌应可用, 实际 {s}"
        _chain_append(os.path.join(tmp, "audit.jsonl"),
                      {"ts": int(time.time()), "event": "token_revoked", "jti": jti})
        stop_gw(p)
        # 重启
        p2 = start_gw(tmp)
        try:
            s, r = call("POST", "/ath/handshake/verify", {"hs_id": hs_id, "proof": "x"})
            assert s == 401 and r.get("error") == "handshake_expired", \
                f"重启后进行中握手应失效, 实际 {s} {r}"
            s, r = call("GET", "/ath/protected/discover", token=token)
            assert s == 401 and r.get("detail") == "revoked", \
                f"重启后已吊销令牌应仍被拒, 实际 {s} {r}"
            return "重启后握手态失效需重走; 吊销名单账本恢复, 旧令牌 401 revoked"
        finally:
            stop_gw(p2)
    except Exception:
        stop_gw(p)
        raise


def fi2_ledger_tamper_detected(tmp):
    """注入: 向审计账本追加伪造行。预期: 验链可发现。"""
    p = start_gw(tmp)
    try:
        call("GET", "/health")
        call("GET", "/.well-known/ath.json")
    finally:
        stop_gw(p)
    ledger = os.path.join(tmp, "audit.jsonl")
    with open(ledger, "a", encoding="utf-8") as f:
        f.write(json.dumps({"ts": 0, "event": "forged_entry", "prev": "0" * 64,
                            "hash": "f" * 64}, ensure_ascii=False) + "\n")
    v = subprocess.run([sys.executable, GW, "--verify-audit", ledger],
                       capture_output=True, text=True)
    assert v.returncode != 0, "伪造行应被验链发现"
    res = json.loads(v.stdout.strip())
    assert res.get("intact") is False, f"验链结果异常: {res}"
    return f"账本篡改可发现 (行号 {res.get('line')})"


def fi3_concurrent_replay(tmp):
    """注入: 并发重放同一 nonce。预期: 仅一次受理, 其余 409。"""
    p = start_gw(tmp)
    try:
        agent = get_demo_agent(tmp)
        did = agent["did"]
        nonce = secrets.token_hex(16)
        results = []

        def fire():
            results.append(call("POST", "/ath/handshake/init",
                                {"client_did": did, "nonce": nonce})[0])

        threads = [threading.Thread(target=fire) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        ok = results.count(200)
        replayed = results.count(409)
        assert ok == 1 and replayed == len(results) - 1, \
            f"并发重放口径异常: {results}"
        return f"8 并发同 nonce: 1 受理 / {replayed} 拒绝"
    finally:
        stop_gw(p)


def fi4_malformed_and_ratelimit(tmp):
    """注入: 畸形请求 + 限流窗口。预期: 显式拒绝且服务不崩。"""
    env = dict(os.environ, ATH_DATA_DIR=tmp, ATH_SEED_DEMO="1", ATH_RATE_LIMIT="5")
    p = subprocess.Popen([sys.executable, GW, str(PORT)], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                call("GET", "/health"); break
            except Exception:
                time.sleep(0.2)
        # 畸形 JSON
        s, _ = call("POST", "/ath/handshake/init", raw=b"{not-json")
        assert s in (400, 413), f"畸形 JSON 应显式拒绝, 实际 {s}"
        # 超长字段
        s, _ = call("POST", "/ath/handshake/init",
                    {"client_did": "did:ath:" + "a" * 100000, "nonce": "x"})
        assert s in (400, 401, 413), f"超长字段应显式拒绝, 实际 {s}"
        # 服务仍健康
        s, _ = call("GET", "/health")
        assert s == 200, "畸形输入后服务应仍健康"
        # 限流: 连发超过窗口上限
        agent = get_demo_agent(tmp)
        did = agent["did"]
        codes = [call("POST", "/ath/handshake/init",
                      {"client_did": did, "nonce": secrets.token_hex(16)})[0]
                 for _ in range(10)]
        assert 429 in codes, f"限流未触发: {codes}"
        s, _ = call("GET", "/health")
        assert s == 200, "限流触发后健康检查应不受影响"
        return f"畸形输入显式拒绝; 限流触发 429 ({codes.count(429)}/10)"
    finally:
        stop_gw(p)


def fi5_expired_and_forged_token(tmp):
    """注入: 过期令牌 / 伪造签名令牌。预期: 401 显式拒绝, 服务不崩。"""
    import base64
    import hashlib
    import hmac as _h

    p = start_gw(tmp)
    try:
        agent = get_demo_agent(tmp)
        did = agent["did"]
        keys = json.load(open(os.path.join(tmp, "keys.json"), encoding="utf-8"))

        def _legacy(payload):
            body = base64.urlsafe_b64encode(
                json.dumps(payload, sort_keys=True).encode()).decode().rstrip("=")
            return "ath_" + body + "." + _h.new(
                keys["server_secret"].encode(), body.encode(), hashlib.sha256).hexdigest()

        now = int(time.time())
        expired = _legacy({"agent_did": did, "user_id": "u-exp",
                           "scopes": ["a2a:discover"], "iat": now - 7200,
                           "exp": now - 3600, "jti": secrets.token_hex(8)})
        s, r = call("GET", "/ath/protected/discover", token=expired)
        assert s == 401 and r.get("detail") == "expired", f"过期令牌应拒绝: {s} {r}"

        forged = _legacy({"agent_did": did, "user_id": "u-fg",
                          "scopes": ["a2a:discover"], "iat": now,
                          "exp": now + 3600, "jti": secrets.token_hex(8)})
        forged = forged[:-1] + ("0" if forged[-1] != "0" else "1")
        s, r = call("GET", "/ath/protected/discover", token=forged)
        assert s == 401 and r.get("detail") == "bad_signature", f"伪造签名应拒绝: {s} {r}"

        s, _ = call("GET", "/health")
        assert s == 200, "令牌拒绝后服务应仍健康"
        return "过期令牌 expired; 伪造签名 bad_signature; 服务健康"
    finally:
        stop_gw(p)


def fi6_serial_nonce_replay(tmp):
    """注入: 串行重放同一握手 nonce。预期: 首次受理, 二次 409 nonce_replayed。"""
    p = start_gw(tmp)
    try:
        agent = get_demo_agent(tmp)
        did = agent["did"]
        nonce = secrets.token_hex(16)
        s1, _ = call("POST", "/ath/handshake/init", {"client_did": did, "nonce": nonce})
        s2, r2 = call("POST", "/ath/handshake/init", {"client_did": did, "nonce": nonce})
        assert s1 == 200, f"首次受理应 200: {s1}"
        assert s2 == 409 and r2.get("error") == "nonce_replayed", f"串行重放应 409: {s2} {r2}"
        return "同 nonce 二次握手 409 nonce_replayed"
    finally:
        stop_gw(p)


CASES = [
    ("FI1 重启后吊销名单恢复", fi1_restart_revocation_persist),
    ("FI2 账本篡改可发现", fi2_ledger_tamper_detected),
    ("FI3 并发重放仅一次受理", fi3_concurrent_replay),
    ("FI4 畸形输入与限流", fi4_malformed_and_ratelimit),
    ("FI5 过期与伪造签名令牌拒绝", fi5_expired_and_forged_token),
    ("FI6 串行 nonce 重放拒绝", fi6_serial_nonce_replay),
]


def main():
    results = []
    for name, fn in CASES:
        tmp = tempfile.mkdtemp(prefix="ath-fi-")
        try:
            detail = fn(tmp)
            results.append((name, True, detail))
            print(f"PASS  {name}  {detail}")
        except AssertionError as e:
            results.append((name, False, str(e)))
            print(f"FAIL  {name}  {e}")
        except Exception as e:  # noqa: BLE001
            results.append((name, False, f"异常: {e}"))
            print(f"FAIL  {name}  异常: {e}")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c, _ in results if c)
    print(f"\n== 汇总: {ok}/{len(results)} ==")
    sys.exit(0 if ok == len(results) else 1)


def test_fault_injection_suite():
    """pytest 入口: 直接运行脚本并断言全过。"""
    r = subprocess.run([sys.executable, os.path.abspath(__file__)],
                       capture_output=True, text=True, timeout=600)
    assert r.returncode == 0, r.stdout[-2000:]


if __name__ == "__main__":
    main()
