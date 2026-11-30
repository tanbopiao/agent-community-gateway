#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ATH 网关功能测试套件 v1.0 —— 14 项核对题（评审锚点规范口径：客观项逐项附证据）

用法: python3 tests/test_ath_gateway.py
输出: 每项 PASS/FAIL 与证据行, 末尾汇总 14/14 或列出失败项。
"""
import json, os, subprocess, sys, time, urllib.request, secrets, tempfile, shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GW = os.path.join(ROOT, "gateway", "ath_gateway.py")
PORT = 19130
BASE = f"http://127.0.0.1:{PORT}"
results = []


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


def check(name, cond, evidence=""):
    results.append((name, bool(cond), evidence))
    print(f"{'PASS' if cond else 'FAIL'}  {name}  {evidence}")


def start_server(env_extra=None, data_dir=None):
    env = dict(os.environ, ATH_DATA_DIR_OVERRIDE="", **(env_extra or {}))
    if data_dir:
        env["ATH_DATA_DIR"] = data_dir
    p = subprocess.Popen([sys.executable, GW, str(PORT)], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            call("GET", "/health")
            return p
        except Exception:
            time.sleep(0.2)
    raise RuntimeError("gateway did not start")


def main():
    tmp = tempfile.mkdtemp(prefix="ath-test-")
    env = dict(os.environ, ATH_DATA_DIR=tmp)
    p = subprocess.Popen([sys.executable, GW, str(PORT)], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                call("GET", "/health"); break
            except Exception:
                time.sleep(0.2)
        # 取演示接入方凭证
        agents = json.load(open(os.path.join(tmp, "agents.json")))
        cid = next(iter(agents))
        sec = agents[cid]["client_secret"]
        did = agents[cid]["did"]
        import hmac as _h, hashlib as _hl

        # T1 发现端点
        s, r = call("GET", "/.well-known/ath.json")
        check("T1 发现端点可访问", s == 200 and r.get("ath_version") == "0.1", f"status={s}")
        # T2 健康检查
        s, r = call("GET", "/health")
        check("T2 健康检查", s == 200 and r.get("ok") is True, f"status={s}")
        # T3 握手发起
        nonce_a = secrets.token_hex(16)
        s, r = call("POST", "/ath/handshake/init", {"client_did": did, "nonce": nonce_a})
        hs_id, nonce_b = r.get("hs_id"), r.get("nonce")
        check("T3 握手发起返回 hs_id+nonce", s == 200 and hs_id and nonce_b, f"status={s}")
        # T4 非法 DID 拒绝
        s, r = call("POST", "/ath/handshake/init", {"client_did": "did:bad:x", "nonce": "n1"})
        check("T4 非法DID握手拒绝", s == 400, f"status={s}")
        # T5 nonce 重放拒绝（P2 修复项）
        s, r = call("POST", "/ath/handshake/init", {"client_did": did, "nonce": nonce_a})
        check("T5 nonce重放拒绝", s == 401 and r.get("error") == "nonce_replayed", f"status={s} err={r.get('error')}")
        # T6 身份证明正确通过
        proof = _h.new(sec.encode(), nonce_b.encode(), _hl.sha256).hexdigest()
        s, r = call("POST", "/ath/handshake/verify", {"hs_id": hs_id, "client_id": cid, "proof": proof})
        check("T6 身份证明通过", s == 200 and r.get("success") is True, f"status={s}")
        # T7 错误证明拒绝
        nonce_a2 = secrets.token_hex(16)
        _, r2 = call("POST", "/ath/handshake/init", {"client_did": did, "nonce": nonce_a2})
        s, r = call("POST", "/ath/handshake/verify", {"hs_id": r2["hs_id"], "client_id": cid, "proof": "bad"})
        check("T7 错误证明拒绝", s == 401, f"status={s}")
        # T8 握手重复验证拒绝（P2 修复项）
        s, r = call("POST", "/ath/handshake/verify", {"hs_id": hs_id, "client_id": cid, "proof": proof})
        check("T8 握手重复验证拒绝", s == 401 and r.get("error") == "handshake_already_verified", f"status={s}")
        # T9 未握手直接授权请求拒绝
        s, r = call("POST", "/ath/auth/request", {"hs_id": "nope", "client_id": cid, "scopes": ["a2a:discover"], "user_id": "u1"})
        check("T9 未握手授权请求拒绝", s == 401, f"status={s}")
        # T10 预授权凭证受理
        pre = _h.new(b"", b"", _hl.sha256)  # 占位, 实际值下两行重算
        import urllib.parse
        # 预授权 = sign("preauth:"+did+":u1"), 即 HMAC(server_secret, ...)
        # 从网关侧复算: sign() 用 server_secret, 这里通过再次握手+auth/request 试探
        nonce_a3 = secrets.token_hex(16)
        _, r3 = call("POST", "/ath/handshake/init", {"client_did": did, "nonce": nonce_a3})
        _, r3v = call("POST", "/ath/handshake/verify", {"hs_id": r3["hs_id"], "client_id": cid,
                      "proof": _h.new(sec.encode(), r3["nonce"].encode(), _hl.sha256).hexdigest()})
        # server_secret 在 data/keys.json
        server_secret = json.load(open(os.path.join(tmp, "keys.json")))["server_secret"].encode()
        pre = _h.new(server_secret, ("preauth:" + did + ":u1").encode(), _hl.sha256).hexdigest()
        s, r = call("POST", "/ath/auth/request", {"hs_id": r3["hs_id"], "client_id": cid,
                    "scopes": ["a2a:discover", "a2a:tasks:read"], "user_id": "u1", "pre_authorization": pre})
        request_id = r.get("request_id")
        check("T10 预授权凭证受理", s == 200 and request_id, f"status={s}")
        # T11 预授权路径直接出令牌（用户同意已覆盖）
        s, r = call("POST", "/ath/token", {"request_id": request_id})
        token = r.get("access_token")
        check("T11 预授权颁发访问令牌", s == 200 and token, f"status={s}")
        # T12 令牌访问受保护端点
        s, r = call("GET", "/ath/protected/resource", token=token)
        check("T12 令牌访问受保护端点", s == 200 and r.get("ok") is True, f"status={s}")
        # T13 吊销后访问拒绝
        call("POST", "/ath/token/revoke", {}, token=token)
        s, r = call("GET", "/ath/protected/resource", token=token)
        check("T13 吊销令牌访问拒绝", s == 401 and r.get("detail") == "revoked", f"status={s}")
        # T14 无令牌访问拒绝
        s, r = call("GET", "/ath/protected/resource")
        check("T14 无令牌访问拒绝", s == 401, f"status={s}")
    finally:
        p.terminate()
        shutil.rmtree(tmp, ignore_errors=True)

    ok = sum(1 for _, c, _ in results if c)
    print(f"\n== 汇总: {ok}/{len(results)} ==")
    sys.exit(0 if ok == len(results) else 1)


if __name__ == "__main__":
    main()
