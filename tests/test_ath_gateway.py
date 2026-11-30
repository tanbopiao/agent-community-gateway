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

        # ---- P3 整改核验 (2026-12-01): 注册凭证通道 + 用户确认凭证通道 ----
        # T15 注册通道未配置时关闭 (fail-closed)
        s, r = call("POST", "/ath/agents/register", {"name": "probe"})
        check("T15 注册通道未配置即关闭", s == 503 and r.get("error") == "registration_closed",
              f"status={s} err={r.get('error')}")
        # T16 确认通道未配置时关闭 (fail-closed, 原绕过路径封死)
        nonce_a4 = secrets.token_hex(16)
        _, r4 = call("POST", "/ath/handshake/init", {"client_did": did, "nonce": nonce_a4})
        call("POST", "/ath/handshake/verify", {"hs_id": r4["hs_id"], "client_id": cid,
             "proof": _h.new(sec.encode(), r4["nonce"].encode(), _hl.sha256).hexdigest()})
        _, r4a = call("POST", "/ath/auth/request", {"hs_id": r4["hs_id"], "client_id": cid,
                      "scopes": ["a2a:discover"], "user_id": "u2"})
        s, r = call("POST", "/ath/auth/confirm", {"request_id": r4a.get("request_id"), "approved": True})
        check("T16 确认通道未配置即关闭", s == 503 and r.get("error") == "confirmation_channel_not_configured",
              f"status={s} err={r.get('error')}")
    finally:
        p.terminate()
        shutil.rmtree(tmp, ignore_errors=True)

    # 第二实例: 配置注册与确认凭证通道
    PORT2 = 19131
    BASE2 = f"http://127.0.0.1:{PORT2}"
    env2 = dict(os.environ, ATH_DATA_DIR=tmp + "-2",
                ATH_REGISTRATION_SECRET="reg-secret-for-test",
                ATH_USER_CONFIRM_SECRET="confirm-secret-for-test")
    p2 = subprocess.Popen([sys.executable, GW, str(PORT2)], env=env2,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        def call2(method, path, body=None, token=None):
            req = urllib.request.Request(BASE2 + path, method=method)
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
        for _ in range(50):
            try:
                call2("GET", "/health"); break
            except Exception:
                time.sleep(0.2)

        # T17 注册凭证错误拒绝
        s, r = call2("POST", "/ath/agents/register", {"name": "eval-agent", "registration_proof": "bad"})
        check("T17 注册凭证错误拒绝", s == 403 and r.get("error") == "registration_proof_required",
              f"status={s} err={r.get('error')}")
        # T18 注册凭证正确, 发放 DID 与凭证 (client_secret 仅本次返回)
        reg_proof = _h.new(b"reg-secret-for-test", b"register:eval-agent", _hl.sha256).hexdigest()
        s, r = call2("POST", "/ath/agents/register", {"name": "eval-agent", "registration_proof": reg_proof,
                    "scopes": ["a2a:discover", "a2a:tasks:write"]})
        new_cid, new_sec, new_did = r.get("client_id"), r.get("client_secret"), r.get("did")
        check("T18 注册成功发放身份", s == 200 and new_cid and new_sec and
              (new_did or "").startswith("did:ath:agent-") and r.get("scopes") == ["a2a:discover", "a2a:tasks:write"],
              f"status={s} did={new_did}")
        # T19 新接入方握手后, 无确认凭证的 confirm 被拒 (原绕过路径封死)
        nonce_a5 = secrets.token_hex(16)
        _, r5 = call2("POST", "/ath/handshake/init", {"client_did": new_did, "nonce": nonce_a5})
        call2("POST", "/ath/handshake/verify", {"hs_id": r5["hs_id"], "client_id": new_cid,
              "proof": _h.new(new_sec.encode(), r5["nonce"].encode(), _hl.sha256).hexdigest()})
        _, r5a = call2("POST", "/ath/auth/request", {"hs_id": r5["hs_id"], "client_id": new_cid,
                      "scopes": ["a2a:discover", "a2a:tasks:write"], "user_id": "u9"})
        s, r = call2("POST", "/ath/auth/confirm", {"request_id": r5a.get("request_id"), "approved": True})
        check("T19 无确认凭证confirm被拒", s == 403 and r.get("error") == "confirm_proof_required",
              f"status={s} err={r.get('error')}")
        # T20 用户侧确认凭证正确, 三方交集生效
        cproof = _h.new(b"confirm-secret-for-test",
                        ("confirm:" + r5a["request_id"] + ":u9").encode(), _hl.sha256).hexdigest()
        s, r = call2("POST", "/ath/auth/confirm", {"request_id": r5a["request_id"], "approved": True,
                    "confirmation_proof": cproof})
        check("T20 确认凭证通过三方交集", s == 200 and r.get("granted_scopes") == ["a2a:discover", "a2a:tasks:write"],
              f"status={s} granted={r.get('granted_scopes')}")
        # T21 确认后令牌可访问受保护端点
        _, r = call2("POST", "/ath/token", {"request_id": r5a["request_id"]})
        token2 = r.get("access_token")
        s, r = call2("GET", "/ath/protected/resource", token=token2)
        check("T21 确认后令牌访问通过", s == 200 and r.get("ok") is True, f"status={s}")

        # ---- P4 整改核验 (2026-12-01): scope 强制 + 凭据文件权限 ----
        # T22 令牌未授予的 scope 访问被拒 (403, 不达后端)
        s, r = call2("GET", "/ath/protected/a2a:tasks:read", token=token2)
        check("T22 越权scope访问被拒", s == 403 and r.get("detail") == "scope_not_granted",
              f"status={s} detail={r.get('detail')}")
        # T23 令牌已授予的 scope 访问通过
        s, r = call2("GET", "/ath/protected/a2a:tasks:write", token=token2)
        check("T23 已授scope访问通过", s == 200 and r.get("ok") is True, f"status={s}")
        # T24 凭据文件受限权限 (0600)
        mode = oct(os.stat(os.path.join(tmp + "-2", "keys.json")).st_mode)[-3:]
        check("T24 凭据文件权限0600", mode == "600", f"keys.json mode={mode}")
    finally:
        p2.terminate()
        shutil.rmtree(tmp + "-2", ignore_errors=True)

    # 第三实例: 信任代理 + 低限流阈值, 验证限流按 X-Forwarded-For 分桶
    PORT3 = 19132
    BASE3 = f"http://127.0.0.1:{PORT3}"
    env3 = dict(os.environ, ATH_DATA_DIR=tmp + "-3",
                ATH_TRUST_PROXY="1", ATH_RATE_LIMIT="2")
    p3 = subprocess.Popen([sys.executable, GW, str(PORT3)], env=env3,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        def call3(path, xff=None):
            req = urllib.request.Request(BASE3 + path, method="POST", data=b"{}")
            req.add_header("Content-Type", "application/json")
            if xff:
                req.add_header("X-Forwarded-For", xff)
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    return r.status
            except urllib.error.HTTPError as e:
                return e.code
        for _ in range(50):
            try:
                urllib.request.urlopen(BASE3 + "/health", timeout=10); break
            except Exception:
                time.sleep(0.2)
        # T25 限流按 XFF 分桶: 同一来源第 3 次触发 429, 换来源不受影响
        s1, s2, s3 = call3("/ath/handshake/init", "203.0.113.7"), call3("/ath/handshake/init", "203.0.113.7"), call3("/ath/handshake/init", "203.0.113.7")
        s_other = call3("/ath/handshake/init", "198.51.100.9")
        check("T25 限流按真实来源分桶", s3 == 429 and s_other != 429,
              f"same-ip 3rd={s3}, other-ip={s_other}")
    finally:
        p3.terminate()
        shutil.rmtree(tmp + "-3", ignore_errors=True)

    ok = sum(1 for _, c, _ in results if c)
    print(f"\n== 汇总: {ok}/{len(results)} ==")
    sys.exit(0 if ok == len(results) else 1)


if __name__ == "__main__":
    main()
