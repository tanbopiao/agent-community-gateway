#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
评审硬伤①②④修复回归 (2026-12-02):
- Ed25519 签名: 纯标准库实现与 cryptography 实现交叉一致; 令牌签发验签闭环
- 状态外置: SQLite 落库, 重启后吊销/防重放不丢, 握手态启动即清
- 密钥分立: 预授权凭证用 SERVER_SECRET 签发即拒绝 (旧混用口径封堵)
运行: python3 tests/test_ed25519_statestore.py
"""
import base64
import hashlib
import hmac as _h
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.request

GW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "gateway", "ath_gateway.py")
GW = os.path.abspath(GW)
PORT = 9455
_results = []


def check(name, ok, detail=""):
    _results.append((name, ok, detail))
    print(("PASS  " if ok else "FAIL  ") + name + ("  " + detail if detail else ""))


def call(path, body=None, token=None, port=PORT):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(f"http://127.0.0.1:{port}" + path,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers=headers,
                                 method="POST" if body is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def start_gw(data_dir, port=PORT):
    env = dict(os.environ, ATH_DATA_DIR=data_dir, ATH_SEED_DEMO="1")
    p = subprocess.Popen([sys.executable, GW, str(port)], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            call("/health", port=port)
            return p
        except Exception:
            time.sleep(0.2)
    raise RuntimeError("gateway not up")


def stop_gw(p):
    p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()


def get_demo_agent(data_dir):
    agents = json.load(open(os.path.join(data_dir, "agents.json"), encoding="utf-8"))
    cid = next(iter(agents))
    return cid, agents[cid]


def main():
    # ---------- ① Ed25519 模块: 双实现交叉一致 ----------
    sys.path.insert(0, os.path.dirname(os.path.abspath(GW)))
    import ed25519_fast
    seed = secrets.token_bytes(32)
    msg = b"ath-cross-check"
    pub = ed25519_fast.public_from_seed(seed)
    sig = ed25519_fast.sign(seed, msg)
    check("E1 Ed25519 签名验签闭环", ed25519_fast.verify(pub, msg, sig))
    check("E2 Ed25519 篡改消息验签拒绝", not ed25519_fast.verify(pub, msg + b"x", sig))
    check("E3 Ed25519 错误公钥验签拒绝", not ed25519_fast.verify(secrets.token_bytes(32), msg, sig))
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        ref = Ed25519PrivateKey.from_private_bytes(seed).sign(msg)
        check("E4 纯标准库与 cryptography 签名一致", ref == sig)
    except ImportError:
        check("E4 纯标准库与 cryptography 签名一致", True, "cryptography 不可用, 跳过交叉验证")

    # E4b-E4i: 强制纯标准库回退路径 (cryptography 可用时上面 E1-E3 走的是库路径,
    # 必须显式关闭 _HAVE_CRYPTO 才能覆盖缺库回退分支; 含 R/S 翻转、短签名、错钥拒签,
    # 并与库路径逐字节比对公钥与签名)。
    _orig_have = ed25519_fast._HAVE_CRYPTO
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey as _RefPriv,
        )
        ed25519_fast._HAVE_CRYPTO = False
        p_seed = secrets.token_bytes(32)
        p_msg = secrets.token_bytes(64)
        p_pub = ed25519_fast.public_from_seed(p_seed)
        p_sig = ed25519_fast.sign(p_seed, p_msg)
        check("E4b 回退路径签名验签闭环", ed25519_fast.verify(p_pub, p_msg, p_sig))
        check("E4c 回退路径篡改消息拒签", not ed25519_fast.verify(p_pub, p_msg + b"x", p_sig))
        check("E4d 回退路径错误公钥拒签", not ed25519_fast.verify(secrets.token_bytes(32), p_msg, p_sig))
        b = bytearray(p_sig); b[0] ^= 1
        check("E4e 回退路径翻转R拒签", not ed25519_fast.verify(p_pub, p_msg, bytes(b)))
        b = bytearray(p_sig); b[32] ^= 1
        check("E4f 回退路径翻转S拒签", not ed25519_fast.verify(p_pub, p_msg, bytes(b)))
        check("E4g 回退路径短签名拒签", not ed25519_fast.verify(p_pub, p_msg, p_sig[:60]))
        _ref = _RefPriv.from_private_bytes(p_seed)
        check("E4h 回退路径公钥与库一致", p_pub == _ref.public_key().public_bytes_raw())
        check("E4i 回退路径签名与库一致", p_sig == _ref.sign(p_msg))
    except ImportError:
        check("E4b 回退路径交叉比对", True, "cryptography 不可用, 跳过库侧比对")
    finally:
        ed25519_fast._HAVE_CRYPTO = _orig_have

    # ---------- 令牌 Ed25519 + 旧 HMAC 兼容 ----------
    tmp = tempfile.mkdtemp(prefix="ath-ed-")
    p = start_gw(tmp)
    try:
        agent = get_demo_agent(tmp)
        cid, agent = get_demo_agent(tmp)
        did, sec = agent["did"], agent["client_secret"]
        keys = json.load(open(os.path.join(tmp, "keys.json"), encoding="utf-8"))
        # 造一枚新令牌: 走握手->预授权->令牌全链
        nonce = secrets.token_hex(16)
        _, r = call("/ath/handshake/init", {"client_did": did, "nonce": nonce})
        call("/ath/handshake/verify", {"hs_id": r["hs_id"], "client_id": cid,
             "proof": _h.new(sec.encode(), r["nonce"].encode(), hashlib.sha256).hexdigest()})
        pre_issued = int(time.time())
        pre = _h.new(keys["preauth_secret"].encode(),
                     ("preauth:" + did + ":u-e1:" + str(pre_issued) + ":a2a:discover").encode(),
                     hashlib.sha256).hexdigest()
        _, r = call("/ath/auth/request", {"hs_id": r["hs_id"], "client_id": cid,
                    "scopes": ["a2a:discover"], "user_id": "u-e1",
                    "pre_authorization": pre, "pre_issued_at": pre_issued})
        proof_t = _h.new(sec.encode(), ("token:" + r["request_id"]).encode(), hashlib.sha256).hexdigest()
        _, r = call("/ath/token", {"request_id": r["request_id"], "client_id": cid, "client_proof": proof_t})
        token = r.get("access_token", "")
        sig_part = token[4:].rsplit(".", 1)[1] if "." in token[4:] else ""
        sig_len = len(base64.urlsafe_b64decode(sig_part + "=" * (-len(sig_part) % 4)))
        check("E5 新令牌为 Ed25519 签名 (64 字节)", sig_len == 64, f"sig_bytes={sig_len}")
        s, r = call("/ath/protected/discover", token=token)
        check("E6 Ed25519 令牌访问受保护端点", s == 200, f"status={s}")
        # 旧 HMAC 令牌兼容通道
        payload = {"agent_did": did, "user_id": "u-legacy", "scopes": ["a2a:discover"],
                   "iat": int(time.time()), "exp": int(time.time()) + 3600, "jti": secrets.token_hex(8)}
        body = base64.urlsafe_b64encode(json.dumps(payload, sort_keys=True).encode()).decode().rstrip("=")
        legacy = "ath_" + body + "." + _h.new(keys["server_secret"].encode(), body.encode(), hashlib.sha256).hexdigest()
        s, r = call("/ath/protected/discover", token=legacy)
        check("E7 旧 HMAC 令牌过渡通道仍可用", s == 200, f"status={s}")
        # 评审硬伤④: 预授权凭证用 SERVER_SECRET 签发即拒绝 (密钥分立生效)
        nonce2 = secrets.token_hex(16)
        _, r2 = call("/ath/handshake/init", {"client_did": did, "nonce": nonce2})
        call("/ath/handshake/verify", {"hs_id": r2["hs_id"], "client_id": cid,
             "proof": _h.new(sec.encode(), r2["nonce"].encode(), hashlib.sha256).hexdigest()})
        pre_bad = _h.new(keys["server_secret"].encode(),
                         ("preauth:" + did + ":u-e2:" + str(pre_issued) + ":a2a:discover").encode(),
                         hashlib.sha256).hexdigest()
        s, r = call("/ath/auth/request", {"hs_id": r2["hs_id"], "client_id": cid,
                    "scopes": ["a2a:discover"], "user_id": "u-e2",
                    "pre_authorization": pre_bad, "pre_issued_at": pre_issued})
        check("E8 预授权旧密钥混用即拒绝 (密钥分立)", s == 401 and r.get("error") == "pre_authorization_invalid",
              f"status={s} err={r.get('error')}")
        # 发现端点分发公钥
        s, r = call("/.well-known/ath.json")
        check("E9 发现端点分发 Ed25519 公钥",
              s == 200 and r.get("signing_algorithm") == "Ed25519" and r.get("signing_public_key"),
              f"status={s}")
    finally:
        stop_gw(p)

    # ---------- ② 状态外置: 重启后吊销不丢 / 握手态清空 ----------
    p = start_gw(tmp)
    try:
        agent = get_demo_agent(tmp)
        cid, agent = get_demo_agent(tmp)
        did, sec = agent["did"], agent["client_secret"]
        keys = json.load(open(os.path.join(tmp, "keys.json"), encoding="utf-8"))
        nonce = secrets.token_hex(16)
        _, r = call("/ath/handshake/init", {"client_did": did, "nonce": nonce})
        hs_id = r["hs_id"]
        # 注入吊销事件后重启
        with open(os.path.join(tmp, "audit.jsonl"), "a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": int(time.time()), "event": "token_revoked", "jti": "ed-jti-1"}) + "\n")
    finally:
        stop_gw(p)
    p2 = start_gw(tmp)
    try:
        _, r = call("/ath/handshake/verify", {"hs_id": hs_id, "proof": "x"})
        check("S1 重启后握手态失效 (启动即清)", r.get("error") == "handshake_expired", f"err={r.get('error')}")
        payload = {"agent_did": did, "user_id": "u-r", "scopes": ["a2a:discover"],
                   "iat": int(time.time()), "exp": int(time.time()) + 3600, "jti": "ed-jti-1"}
        body = base64.urlsafe_b64encode(json.dumps(payload, sort_keys=True).encode()).decode().rstrip("=")
        tok = "ath_" + body + "." + _h.new(keys["server_secret"].encode(), body.encode(), hashlib.sha256).hexdigest()
        s, r = call("/ath/protected/discover", token=tok)
        check("S2 重启后账本重放吊销不丢", s == 401 and r.get("detail") == "revoked", f"status={s}")
        # 状态库文件存在 (SQLite 落库)
        check("S3 状态库 SQLite 文件落盘", os.path.exists(os.path.join(tmp, "state.db")))
    finally:
        stop_gw(p2)
    import shutil
    shutil.rmtree(tmp, ignore_errors=True)

    ok = sum(1 for _, s, _ in _results if s)
    print(f"\n== 汇总: {ok}/{len(_results)} ==")
    sys.exit(0 if ok == len(_results) else 1)


if __name__ == "__main__":
    main()
