#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ATH 网关功能测试套件 v1.9 —— 73 项核对题（评审锚点规范口径：客观项逐项附证据）

用法: python3 tests/test_ath_gateway.py
输出: 每项 PASS/FAIL 与证据行, 末尾汇总 73/73 或列出失败项。
v1.9 (2026-12-04): N22 整改核验——T76 演示账号注册强制只读 scope。
v1.8 (2026-12-03): S1 整改核验并入 A 系列后重编——S 系列新增 T64a 轮转后启动
验链不拒启、T73 多次轮转跨段验链、T74 轮转锚记录、T75 轮转后锚定值验链
（原编号与 A 系列及 HMAC 线冲突, 顺延重编）。
"""
import json, os, subprocess, sys, time, urllib.request, secrets, tempfile, shutil, threading, hashlib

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
    env = dict(os.environ, ATH_DATA_DIR=tmp, ATH_SEED_DEMO="1")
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
        check("T1 发现端点可访问", s == 200 and r.get("ath_version") == "0.2", f"status={s}")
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
        # T5 nonce 重放拒绝（P2 修复项；2026-12-02 收紧 401→409）
        s, r = call("POST", "/ath/handshake/init", {"client_did": did, "nonce": nonce_a})
        check("T5 nonce重放拒绝", s == 409 and r.get("error") == "nonce_replayed", f"status={s} err={r.get('error')}")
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
        # T10 预授权凭证受理 (P5 整改: 凭证带 pre_issued_at, 服务端校验有效期)
        # 预授权路径需先完成一次握手; server_secret 在 data/keys.json
        nonce_a3 = secrets.token_hex(16)
        _, r3 = call("POST", "/ath/handshake/init", {"client_did": did, "nonce": nonce_a3})
        call("POST", "/ath/handshake/verify", {"hs_id": r3["hs_id"], "client_id": cid,
             "proof": _h.new(sec.encode(), r3["nonce"].encode(), _hl.sha256).hexdigest()})
        preauth_secret = json.load(open(os.path.join(tmp, "keys.json")))["preauth_secret"].encode()  # 评审硬伤④: 预授权密钥分立
        pre_issued = int(time.time())
        pre = _h.new(preauth_secret, ("preauth:" + did + ":u1:" + str(pre_issued) + ":a2a:discover,a2a:tasks:read").encode(), _hl.sha256).hexdigest()
        s, r = call("POST", "/ath/auth/request", {"hs_id": r3["hs_id"], "client_id": cid,
                    "scopes": ["a2a:discover", "a2a:tasks:read"], "user_id": "u1",
                    "pre_authorization": pre, "pre_issued_at": pre_issued})
        request_id = r.get("request_id")
        check("T10 预授权凭证受理", s == 200 and request_id, f"status={s}")
        # T11 预授权路径直接出令牌（用户同意已覆盖; P7 整改: 令牌端点须客户端绑定证明）
        s, r = call("POST", "/ath/token", {"request_id": request_id})
        check("T48 令牌端点无客户端证明拒绝", s == 401 and r.get("error") == "client_verification_failed", f"status={s} err={r.get('error')}")
        proof_t = _h.new(sec.encode(), ("token:" + request_id).encode(), _hl.sha256).hexdigest()
        s, r = call("POST", "/ath/token", {"request_id": request_id, "client_id": cid, "client_proof": proof_t})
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

        # ---- P6 整改核验 (2026-12-01): 审计账本哈希链 ----
        # T36 账本离线验链通过
        audit_path = os.path.join(tmp, "audit.jsonl")
        v = subprocess.run([sys.executable, GW, "--verify-audit", audit_path],
                           env=dict(os.environ, ATH_DATA_DIR=tmp), capture_output=True, text=True)
        vres = json.loads(v.stdout.strip())
        check("T36 审计账本验链通过", v.returncode == 0 and vres.get("intact") is True
              and vres.get("verified", 0) > 0, f"intact={vres.get('intact')} verified={vres.get('verified')}")
        # T37 篡改历史记录可发现
        lines = open(audit_path, encoding="utf-8").read().splitlines()
        rec = json.loads(lines[2])
        rec["event"] = "tampered"
        lines[2] = json.dumps(rec, ensure_ascii=False)
        tampered = audit_path + ".tampered"
        open(tampered, "w", encoding="utf-8").write("\n".join(lines) + "\n")
        v = subprocess.run([sys.executable, GW, "--verify-audit", tampered],
                           env=dict(os.environ, ATH_DATA_DIR=tmp), capture_output=True, text=True)
        vres = json.loads(v.stdout.strip())
        os.remove(tampered)
        check("T37 篡改记录验链发现", v.returncode != 0 and vres.get("intact") is False,
              f"intact={vres.get('intact')} bad_line={vres.get('bad_line')}")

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

        # ---- ATH 2.0 对照项核验 (2026-12-01): 吊销名单账本重放 ----
        # T44 同数据目录重启, 已吊销令牌仍拒绝 (重启不丢吊销状态, 无需人工确认)
        p.terminate()
        p.wait(timeout=5)
        p = subprocess.Popen([sys.executable, GW, str(PORT)], env=env,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                call("GET", "/health"); break
            except Exception:
                time.sleep(0.2)
        s, r = call("GET", "/ath/protected/resource", token=token)
        check("T44 重启后吊销名单重放恢复", s == 401 and r.get("detail") == "revoked",
              f"status={s} detail={r.get('detail')}")

        # ---- M2/M4 整改核验 (2026-12-02): 验签健壮性 + 降级审计留痕 ----
        # T45 签名有效但缺字段/非 JSON 的令牌 → 401 malformed, 不再 500/断连
        keys = json.load(open(os.path.join(tmp, "keys.json"), encoding="utf-8"))
        sec = keys["server_secret"].encode()

        def _mk(body_str):
            body = __import__("base64").urlsafe_b64encode(body_str.encode()).decode().rstrip("=")
            return "ath_" + body + "." + __import__("hmac").new(
                sec, body.encode(), hashlib.sha256).hexdigest()

        s, r = call("GET", "/ath/protected/resource", token=_mk('{"agent_did": "x"}'))
        check("T45a 缺字段令牌返回 401 非 500", s == 401 and r.get("error") == "unauthorized",
              f"status={s} err={r.get('error')}")
        s, r = call("GET", "/ath/protected/resource", token=_mk('not-json'))
        check("T45b 非 JSON 体令牌返回 401 非 500", s == 401 and r.get("error") == "unauthorized",
              f"status={s} err={r.get('error')}")
        # T46 oan 握手降级路径审计留痕 (默认不强制在线解析, 不新增出站请求)
        oan_did = "did:oan:" + "3" * 5 + ":" + "a" * 32
        s, r = call("POST", "/ath/handshake/init", {"client_did": oan_did, "nonce": secrets.token_hex(16)})
        audit_events = [json.loads(l).get("event") for l in open(os.path.join(tmp, "audit.jsonl"), encoding="utf-8")]
        check("T46 oan 降级握手放行且审计留痕", s == 200 and "did_oan_syntax_fallback" in audit_events,
              f"status={s} fallback_audited={'did_oan_syntax_fallback' in audit_events}")
        # T47 强制在线解析模式: 解析不可达即拒绝 (fail-closed)
        p.terminate()
        p.wait(timeout=5)
        env47 = dict(env, ATH_DID_OAN_REQUIRE_RESOLVE="1", OAN_RESOLVER_ENDPOINT="http://127.0.0.1:1")
        p = subprocess.Popen([sys.executable, GW, str(PORT)], env=env47,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                call("GET", "/health"); break
            except Exception:
                time.sleep(0.2)
        s, r = call("POST", "/ath/handshake/init", {"client_did": oan_did, "nonce": secrets.token_hex(16)})
        check("T47 强制在线解析时降级即拒绝", s == 401 and r.get("detail") == "did_oan_resolution_required",
              f"status={s} detail={r.get('detail')}")
    finally:
        p.terminate()
        shutil.rmtree(tmp, ignore_errors=True)

    # 第二实例: 配置注册与确认凭证通道
    PORT2 = 19131
    BASE2 = f"http://127.0.0.1:{PORT2}"
    env2 = dict(os.environ, ATH_DATA_DIR=tmp + "-2",
                ATH_REGISTRATION_SECRET="reg-secret-for-test",
                ATH_DEMO_REGISTRATION_SECRET="demo-reg-secret-for-test",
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

        # T17 注册凭证错误拒绝 (K2 整改: 凭证加时间戳, 坏证明带齐字段仍 403)
        s, r = call2("POST", "/ath/agents/register", {"name": "eval-agent", "registration_proof": "bad",
                    "registered_at": int(time.time())})
        check("T17 注册凭证错误拒绝", s == 403 and r.get("error") == "registration_proof_required",
              f"status={s} err={r.get('error')}")
        # T18 注册凭证正确, 发放 DID 与凭证 (client_secret 仅本次返回; K2 整改: 凭证加时间戳)
        reg_at = int(time.time())
        reg_proof = _h.new(b"reg-secret-for-test", ("register:eval-agent:" + str(reg_at)).encode(), _hl.sha256).hexdigest()
        s, r = call2("POST", "/ath/agents/register", {"name": "eval-agent", "registration_proof": reg_proof,
                    "registered_at": reg_at, "scopes": ["a2a:discover", "a2a:tasks:write"]})
        new_cid, new_sec, new_did = r.get("client_id"), r.get("client_secret"), r.get("did")
        check("T18 注册成功发放身份", s == 200 and new_cid and new_sec and
              (new_did or "").startswith("did:ath:agent-") and r.get("scopes") == ["a2a:discover", "a2a:tasks:write"],
              f"status={s} did={new_did}")
        # T60 注册凭证重放拒绝 (K2 整改: 同一 (name, registered_at) 单次有效)
        s, r = call2("POST", "/ath/agents/register", {"name": "eval-agent", "registration_proof": reg_proof,
                    "registered_at": reg_at, "scopes": ["a2a:discover"]})
        check("T60 注册凭证重放拒绝", s == 409 and r.get("error") == "registration_replayed",
              f"status={s} err={r.get('error')}")
        # T51 注册凭证缺 registered_at / 超窗拒绝 (K2 整改: fail-closed)
        s, r = call2("POST", "/ath/agents/register", {"name": "eval-agent2", "registration_proof": "x"})
        check("T61a 注册缺registered_at拒绝", s == 400 and r.get("detail") == "registered_at required",
              f"status={s} err={r.get('error')}")
        reg_at_old = int(time.time()) - 2 * 3600
        reg_proof_old = _h.new(b"reg-secret-for-test", ("register:eval-agent3:" + str(reg_at_old)).encode(), _hl.sha256).hexdigest()
        s, r = call2("POST", "/ath/agents/register", {"name": "eval-agent3", "registration_proof": reg_proof_old,
                    "registered_at": reg_at_old, "scopes": ["a2a:discover"]})
        check("T61b 注册凭证超窗拒绝", s == 401 and r.get("error") == "registration_expired",
              f"status={s} err={r.get('error')}")
        # T76 演示账号 scope 限幅 (N22 整改: 公开密钥以演示账号名义注册全策略 scope 仍只发放只读)
        reg_at76 = int(time.time())
        reg_proof76 = _h.new(b"demo-reg-secret-for-test", ("register:caict-eval-demo:" + str(reg_at76)).encode(), _hl.sha256).hexdigest()
        s, r = call2("POST", "/ath/agents/register", {"name": "caict-eval-demo", "registration_proof": reg_proof76,
                    "registered_at": reg_at76, "scopes": ["a2a:discover", "a2a:tasks:write", "truth:report"]})
        check("T76 演示账号强制只读scope", s == 200 and r.get("scopes") == ["a2a:discover"],
              f"status={s} scopes={r.get('scopes')}")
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
        # T21 确认后令牌可访问受保护端点 (P7 整改: 令牌端点须客户端绑定证明)
        proof_t2 = _h.new(new_sec.encode(), ("token:" + r5a["request_id"]).encode(), _hl.sha256).hexdigest()
        _, r = call2("POST", "/ath/token", {"request_id": r5a["request_id"],
                    "client_id": new_cid, "client_proof": proof_t2})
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

        # ---- P5 整改核验 (2026-12-01): verify TOCTOU + 预授权有效期 ----
        # T26 并发重复 verify 仅一次通过 (TOCTOU 已消除)
        nonce_a6 = secrets.token_hex(16)
        _, r6 = call2("POST", "/ath/handshake/init", {"client_did": new_did, "nonce": nonce_a6})
        proof6 = _h.new(new_sec.encode(), r6["nonce"].encode(), _hl.sha256).hexdigest()
        statuses6 = []
        def _verify_once():
            try:
                statuses6.append(call2("POST", "/ath/handshake/verify",
                                       {"hs_id": r6["hs_id"], "client_id": new_cid, "proof": proof6})[0])
            except Exception as e:
                statuses6.append(str(e))
        t1, t2 = threading.Thread(target=_verify_once), threading.Thread(target=_verify_once)
        t1.start(); t2.start(); t1.join(); t2.join()
        check("T26 并发重复验证仅一次通过", sorted(statuses6) == [200, 401], f"statuses={statuses6}")
        # T27 过期预授权拒绝 (fail-closed)
        preauth_secret2 = json.load(open(os.path.join(tmp + "-2", "keys.json")))["preauth_secret"].encode()  # 评审硬伤④: 预授权密钥分立
        nonce_a7 = secrets.token_hex(16)
        _, r7 = call2("POST", "/ath/handshake/init", {"client_did": new_did, "nonce": nonce_a7})
        call2("POST", "/ath/handshake/verify", {"hs_id": r7["hs_id"], "client_id": new_cid,
             "proof": _h.new(new_sec.encode(), r7["nonce"].encode(), _hl.sha256).hexdigest()})
        issued_old = int(time.time()) - 2 * 86400
        pre_old = _h.new(preauth_secret2, ("preauth:" + new_did + ":u7:" + str(issued_old) + ":a2a:discover").encode(), _hl.sha256).hexdigest()
        s, r = call2("POST", "/ath/auth/request", {"hs_id": r7["hs_id"], "client_id": new_cid,
                    "scopes": ["a2a:discover"], "user_id": "u7",
                    "pre_authorization": pre_old, "pre_issued_at": issued_old})
        check("T27 过期预授权拒绝", s == 401 and r.get("error") == "pre_authorization_expired",
              f"status={s} err={r.get('error')}")
        # T28 预授权缺 pre_issued_at 拒绝
        pre_nots = _h.new(preauth_secret2, ("preauth:" + new_did + ":u8:x").encode(), _hl.sha256).hexdigest()
        s, r = call2("POST", "/ath/auth/request", {"hs_id": r7["hs_id"], "client_id": new_cid,
                    "scopes": ["a2a:discover"], "user_id": "u8", "pre_authorization": pre_nots})
        check("T28 预授权缺签发时间拒绝", s == 400 and r.get("error") == "invalid_pre_authorization",
              f"status={s} err={r.get('error')}")
        # T29 有效预授权受理并直接出令牌
        issued_now = int(time.time())
        pre_ok = _h.new(preauth_secret2, ("preauth:" + new_did + ":u9:" + str(issued_now) + ":a2a:discover,a2a:tasks:write").encode(), _hl.sha256).hexdigest()
        nonce_a8 = secrets.token_hex(16)
        _, r8 = call2("POST", "/ath/handshake/init", {"client_did": new_did, "nonce": nonce_a8})
        call2("POST", "/ath/handshake/verify", {"hs_id": r8["hs_id"], "client_id": new_cid,
             "proof": _h.new(new_sec.encode(), r8["nonce"].encode(), _hl.sha256).hexdigest()})
        s, r = call2("POST", "/ath/auth/request", {"hs_id": r8["hs_id"], "client_id": new_cid,
                    "scopes": ["a2a:discover", "a2a:tasks:write"], "user_id": "u9",
                    "pre_authorization": pre_ok, "pre_issued_at": issued_now})
        request_id9 = r.get("request_id")
        check("T29 有效预授权受理", s == 200 and request_id9, f"status={s}")
        proof_t3 = _h.new(new_sec.encode(), ("token:" + request_id9).encode(), _hl.sha256).hexdigest()
        s, r = call2("POST", "/ath/token", {"request_id": request_id9,
                    "client_id": new_cid, "client_proof": proof_t3})
        check("T30 预授权路径出令牌", s == 200 and r.get("access_token"), f"status={s}")
        # T49 预授权重放拒绝 (P8 整改: 预授权凭证单次有效)
        nonce_a9 = secrets.token_hex(16)
        _, r9 = call2("POST", "/ath/handshake/init", {"client_did": new_did, "nonce": nonce_a9})
        call2("POST", "/ath/handshake/verify", {"hs_id": r9["hs_id"], "client_id": new_cid,
             "proof": _h.new(new_sec.encode(), r9["nonce"].encode(), _hl.sha256).hexdigest()})
        s, r = call2("POST", "/ath/auth/request", {"hs_id": r9["hs_id"], "client_id": new_cid,
                    "scopes": ["a2a:discover", "a2a:tasks:write"], "user_id": "u9",
                    "pre_authorization": pre_ok, "pre_issued_at": issued_now})
        check("T49 预授权重放拒绝", s == 409 and r.get("error") == "pre_authorization_replayed",
              f"status={s} err={r.get('error')}")

        # ---- K8 整改核验 (2026-12-02): 令牌并发重复颁发仅一次 ----
        # T53: 同一 request_id 并发两个合法令牌请求, 仅一个 200, 另一个 409
        nonce_a10 = secrets.token_hex(16)
        _, r10 = call2("POST", "/ath/handshake/init", {"client_did": new_did, "nonce": nonce_a10})
        call2("POST", "/ath/handshake/verify", {"hs_id": r10["hs_id"], "client_id": new_cid,
              "proof": _h.new(new_sec.encode(), r10["nonce"].encode(), _hl.sha256).hexdigest()})
        _, r10a = call2("POST", "/ath/auth/request", {"hs_id": r10["hs_id"], "client_id": new_cid,
                       "scopes": ["a2a:discover"], "user_id": "u10"})
        cproof10 = _h.new(b"confirm-secret-for-test",
                          ("confirm:" + r10a["request_id"] + ":u10").encode(), _hl.sha256).hexdigest()
        call2("POST", "/ath/auth/confirm", {"request_id": r10a["request_id"], "approved": True,
              "confirmation_proof": cproof10})
        proof_t10 = _h.new(new_sec.encode(), ("token:" + r10a["request_id"]).encode(), _hl.sha256).hexdigest()
        statuses10 = []
        def _token_once():
            s, r = call2("POST", "/ath/token", {"request_id": r10a["request_id"],
                         "client_id": new_cid, "client_proof": proof_t10})
            statuses10.append((s, r))
        t1, t2 = threading.Thread(target=_token_once), threading.Thread(target=_token_once)
        t1.start(); t2.start(); t1.join(); t2.join()
        codes10 = sorted(s for s, _ in statuses10)
        check("T63 令牌并发重复颁发仅一次", codes10 == [200, 409]
              and any(r.get("error") == "token_already_issued" for _, r in statuses10),
              f"statuses={[(s, r.get('error')) for s, r in statuses10]}")
        token10 = next((r.get("access_token") for s, r in statuses10 if s == 200), None)

        # ---- K5 整改核验 (2026-12-02): 接入方级吊销 ----
        # T62a 持本人令牌吊销自己的接入方凭证
        s, r = call2("POST", "/ath/agents/revoke", {}, token=token10)
        check("T62a 接入方自助吊销受理", s == 200 and r.get("ok") is True, f"status={s}")
        # T62b 吊销后握手被拒 (401 agent_revoked)
        nonce_a11 = secrets.token_hex(16)
        _, r11 = call2("POST", "/ath/handshake/init", {"client_did": new_did, "nonce": nonce_a11})
        s, r = call2("POST", "/ath/handshake/verify", {"hs_id": r11["hs_id"], "client_id": new_cid,
                     "proof": _h.new(new_sec.encode(), r11["nonce"].encode(), _hl.sha256).hexdigest()})
        check("T62b 吊销后握手拒绝", s == 401 and r.get("error") == "agent_revoked",
              f"status={s} err={r.get('error')}")
        # T68 A2 整改核验 (2026-12-02, 深扫): 接入方吊销即时失效存量令牌——
        # 吊销前颁发的未过期令牌访问受保护端点即拒, 不再有 1 小时剩余有效期窗口
        s, r = call2("GET", "/ath/protected/a2a:discover", token=token10)
        check("T68 吊销后存量令牌即时失效", s == 401 and r.get("detail") == "agent_revoked",
              f"status={s} detail={r.get('detail')}")
        # T62c 吊销入账, 重启重放不丢 (同数据目录重启后仍拒绝)
        p2.terminate(); p2.wait(timeout=5)
        p2 = subprocess.Popen([sys.executable, GW, str(PORT2)], env=env2,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                call2("GET", "/health"); break
            except Exception:
                time.sleep(0.2)
        nonce_a12 = secrets.token_hex(16)
        _, r12 = call2("POST", "/ath/handshake/init", {"client_did": new_did, "nonce": nonce_a12})
        s, r = call2("POST", "/ath/handshake/verify", {"hs_id": r12["hs_id"], "client_id": new_cid,
                     "proof": _h.new(new_sec.encode(), r12["nonce"].encode(), _hl.sha256).hexdigest()})
        check("T62c 重启后吊销名单重放恢复", s == 401 and r.get("error") == "agent_revoked",
              f"status={s} err={r.get('error')}")
    finally:
        p2.terminate()
        shutil.rmtree(tmp + "-2", ignore_errors=True)

    # 第五实例: A1 整改核验 (2026-12-02, 深扫)——账本轮转+重启后吊销状态跨段重放
    tmp69 = tempfile.mkdtemp(prefix="ath-t69-")
    PORT69 = 19134
    BASE69 = f"http://127.0.0.1:{PORT69}"
    env69 = dict(os.environ, ATH_DATA_DIR=tmp69,
                 ATH_REGISTRATION_SECRET="reg-secret-for-test",
                 ATH_USER_CONFIRM_SECRET="confirm-secret-for-test",
                 ATH_AUDIT_MAX_BYTES="6000")
    p69 = subprocess.Popen([sys.executable, GW, str(PORT69)], env=env69,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        def call69(method, path, body=None, token=None):
            req = urllib.request.Request(BASE69 + path, method=method)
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
                call69("GET", "/health"); break
            except Exception:
                time.sleep(0.2)
        # 注册接入方并领取令牌
        reg_at69 = int(time.time())
        reg_proof69 = _h.new(b"reg-secret-for-test", ("register:rot-agent:" + str(reg_at69)).encode(), _hl.sha256).hexdigest()
        s, r = call69("POST", "/ath/agents/register", {"name": "rot-agent", "registration_proof": reg_proof69,
                      "registered_at": reg_at69, "scopes": ["a2a:discover"]})
        cid69, sec69, did69 = r.get("client_id"), r.get("client_secret"), r.get("did")
        nonce69 = secrets.token_hex(16)
        _, r69 = call69("POST", "/ath/handshake/init", {"client_did": did69, "nonce": nonce69})
        call69("POST", "/ath/handshake/verify", {"hs_id": r69["hs_id"], "client_id": cid69,
               "proof": _h.new(sec69.encode(), r69["nonce"].encode(), _hl.sha256).hexdigest()})
        _, r69a = call69("POST", "/ath/auth/request", {"hs_id": r69["hs_id"], "client_id": cid69,
                        "scopes": ["a2a:discover"], "user_id": "uR"})
        cp69 = _h.new(b"confirm-secret-for-test", ("confirm:" + r69a["request_id"] + ":uR").encode(), _hl.sha256).hexdigest()
        call69("POST", "/ath/auth/confirm", {"request_id": r69a["request_id"], "approved": True,
               "confirmation_proof": cp69})
        pt69 = _h.new(sec69.encode(), ("token:" + r69a["request_id"]).encode(), _hl.sha256).hexdigest()
        _, r69t = call69("POST", "/ath/token", {"request_id": r69a["request_id"],
                        "client_id": cid69, "client_proof": pt69})
        token69 = r69t.get("access_token")
        # 吊销接入方 (吊销事件写入当前段)
        call69("POST", "/ath/agents/revoke", {}, token=token69)
        # 灌量触发账本轮转: 小批量逐步灌, 确保恰好一次轮转且吊销事件保留在上一代段 .1 中
        # (K6 仅保留一代 .1, 多次轮转会覆盖上一代段, 跨代验证边界为一代)
        rotated69 = False
        led1 = os.path.join(tmp69, "audit.jsonl.1")
        for _batch in range(40):
            for _ in range(5):
                call69("POST", "/ath/handshake/init", {"client_did": "did:ath:bad", "nonce": secrets.token_hex(16)})
            if os.path.exists(led1):
                seg_lines = open(led1, encoding="utf-8").read().splitlines()
                # 上一代段须从创世起链且含吊销事件 (恰好一次轮转的窗口内)
                if seg_lines and json.loads(seg_lines[0]).get("prev") == "0" * 64 \
                        and any('"event": "agent_revoked"' in l for l in seg_lines):
                    rotated69 = True
                    break
        # T70 A1b 跨段验链: 轮转后整链仍完整 (新段首条 prev 接旧段链尾, 单段验链不再误判裂)
        v = subprocess.run([sys.executable, GW, "--verify-audit", os.path.join(tmp69, "audit.jsonl")],
                           env=dict(os.environ, ATH_DATA_DIR=tmp69), capture_output=True, text=True)
        vres = json.loads(v.stdout.strip())
        check("T70 轮转后跨段验链完整", rotated69 and v.returncode == 0 and vres.get("intact") is True,
              f"rotated={rotated69} intact={vres.get('intact')} verified={vres.get('verified')}")
        # T69 A1a 同数据目录重启: 上一代段中的吊销事件重放恢复——
        # 已吊销接入方重新握手被拒, 存量令牌同样不放行
        p69.terminate(); p69.wait(timeout=5)
        p69 = subprocess.Popen([sys.executable, GW, str(PORT69)], env=env69,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                call69("GET", "/health"); break
            except Exception:
                time.sleep(0.2)
        nonce69b = secrets.token_hex(16)
        _, r69b = call69("POST", "/ath/handshake/init", {"client_did": did69, "nonce": nonce69b})
        s, r = call69("POST", "/ath/handshake/verify", {"hs_id": r69b["hs_id"], "client_id": cid69,
                     "proof": _h.new(sec69.encode(), r69b["nonce"].encode(), _hl.sha256).hexdigest()})
        s2, r2 = call69("GET", "/ath/protected/a2a:discover", token=token69)
        check("T69 轮转+重启后吊销重放不丢",
              s == 401 and r.get("error") == "agent_revoked" and s2 == 401 and r2.get("detail") == "agent_revoked",
              f"handshake={s}/{r.get('error')} token={s2}/{r2.get('detail')}")
    finally:
        p69.terminate()
        shutil.rmtree(tmp69, ignore_errors=True)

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

    # 第四实例: L3 靶场网关, 验证节点凭证型签名鉴权 (P5 整改)
    tmp4 = tempfile.mkdtemp(prefix="l3-test-")
    reg4 = os.path.join(tmp4, "registry.json")
    json.dump({"nodes": {"node-eval-001": {"name": "评测节点", "status": "active",
                                           "node_secret": "l3-node-secret-for-test"}}}, open(reg4, "w"))
    PORT4 = 19133
    BASE4 = f"http://127.0.0.1:{PORT4}"
    L3 = os.path.join(ROOT, "gateway", "l3_gateway.py")
    env4 = dict(os.environ, L3_REGISTRY=reg4, L3_PORT=str(PORT4),
                L3_BASE=tmp4, L3_GATE_URL="http://127.0.0.1:1/")
    p4 = subprocess.Popen([sys.executable, L3], env=env4,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        def l3_call(method, path, body=None, node=None, ts=None, sig=None,
                    secret="l3-node-secret-for-test"):
            req = urllib.request.Request(BASE4 + path, method=method)
            data = json.dumps(body).encode() if body is not None else None
            if data:
                req.add_header("Content-Type", "application/json")
            if node:
                req.add_header("X-Node-Id", node)
                ts_s = str(int(time.time())) if ts is None else str(ts)
                req.add_header("X-Node-Timestamp", ts_s)
                if sig != "omit":
                    if sig is None:
                        msg = f"{node}\n{ts_s}\n{method}\n{path}\n".encode() + (data or b"")
                        sig = _h.new(secret.encode(), msg, _hl.sha256).hexdigest()
                    req.add_header("X-Node-Signature", sig)
            try:
                with urllib.request.urlopen(req, data=data, timeout=10) as r:
                    return r.status, json.loads(r.read())
            except urllib.error.HTTPError as e:
                return e.code, json.loads(e.read() or b"{}")
        for _ in range(50):
            try:
                urllib.request.urlopen(BASE4 + "/l3/health", timeout=10); break
            except Exception:
                time.sleep(0.2)
        # T31 无签名预约拒绝 (仅凭 X-Node-Id 不再放行)
        s, r = l3_call("POST", "/l3/book", {"utterances": ["x"]}, node="node-eval-001", sig="omit")
        check("T31 L3无签名预约拒绝", s == 403, f"status={s}")
        # T32 错误签名拒绝
        s, r = l3_call("POST", "/l3/book", {"utterances": ["x"]}, node="node-eval-001", sig="deadbeef")
        check("T32 L3错误签名拒绝", s == 403, f"status={s}")
        # T33 超时间窗签名拒绝 (防重放)
        s, r = l3_call("POST", "/l3/book", {"utterances": ["x"]}, node="node-eval-001",
                       ts=int(time.time()) - 400)
        check("T33 L3超时间窗拒绝", s == 403, f"status={s}")
        # T34 正确签名预约受理
        s, r = l3_call("POST", "/l3/book", {"utterances": ["x"]}, node="node-eval-001")
        check("T34 L3正确签名预约受理", s == 200 and r.get("booking_id"), f"status={s}")
        # T35 未注册节点拒绝
        s, r = l3_call("POST", "/l3/book", {"utterances": ["x"]}, node="node-ghost", sig="omit")
        check("T35 L3未注册节点拒绝", s == 403, f"status={s}")
        # T67 时间窗内签名重放拒绝 (R4 整改: 同一 (node, sig) 只放行一次)
        ts_fix = int(time.time()) + 5  # 偏移避免与 T34 同秒签名撞车, 仍在 ±300s 窗内
        s1, _ = l3_call("POST", "/l3/book", {"utterances": ["x"]}, node="node-eval-001", ts=ts_fix)
        s2, r2 = l3_call("POST", "/l3/book", {"utterances": ["x"]}, node="node-eval-001", ts=ts_fix)
        check("T67 L3签名重放拒绝", s1 == 200 and s2 == 403 and r2.get("error") == "signature replayed",
              f"first={s1}, replay={s2}, err={r2.get('error')}")
    finally:
        p4.terminate()
        shutil.rmtree(tmp4, ignore_errors=True)

    # ---- K6 整改核验 (2026-12-02): 账本轮转 ----
    # S1 整改核验 (2026-12-03): 轮转后开启启动验链不再拒启 (轮转×验链交互修复)
    tmp54 = tempfile.mkdtemp(prefix="ath-t54-")
    p54 = start_server(env_extra={"ATH_DATA_DIR": tmp54, "ATH_AUDIT_MAX_BYTES": "1500"},
                       data_dir=tmp54)
    try:
        for _ in range(30):
            call("POST", "/ath/handshake/init", {"client_did": "did:ath:bad", "nonce": secrets.token_hex(16)})
        rotated = os.path.exists(os.path.join(tmp54, "audit.jsonl.1"))
        check("T64 账本超限轮转", rotated, f"rotated={rotated}")
    finally:
        p54.terminate()
        p54.wait(timeout=5)
    if rotated:
        env54v = dict(os.environ, ATH_DATA_DIR=tmp54, ATH_AUDIT_VERIFY_ON_START="1")
        p54v = subprocess.Popen([sys.executable, GW, str(PORT)], env=env54v,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            started54 = False
            for _ in range(50):
                try:
                    call("GET", "/health"); started54 = True; break
                except Exception:
                    if p54v.poll() is not None:
                        break
                    time.sleep(0.2)
            check("T64a 轮转后启动验链不拒启", started54 and p54v.poll() is None,
                  f"started={started54} exit={p54v.poll()}")
        finally:
            p54v.terminate()
            p54v.wait(timeout=5)
    shutil.rmtree(tmp54, ignore_errors=True)

    # ---- S1 整改核验 (2026-12-03): 轮转段链式接力——多次轮转后跨段验链完整、
    # 轮转锚记录携带上一段链尾、轮转后锚定值验链通过 ----
    tmp67 = tempfile.mkdtemp(prefix="ath-t67-")
    p67 = start_server(env_extra={"ATH_DATA_DIR": tmp67, "ATH_AUDIT_MAX_BYTES": "1500",
                                  "ATH_AUDIT_MAX_SEGMENTS": "3"},
                       data_dir=tmp67)
    try:
        for _ in range(60):  # 足量请求触发多次轮转
            call("POST", "/ath/handshake/init", {"client_did": "did:ath:bad", "nonce": secrets.token_hex(16)})
    finally:
        p67.terminate()
        p67.wait(timeout=5)
    env67 = dict(os.environ, ATH_DATA_DIR=tmp67)
    ledger67 = os.path.join(tmp67, "audit.jsonl")
    segs67 = sorted(
        (os.path.join(tmp67, f) for f in os.listdir(tmp67)
         if f.startswith("audit.jsonl.") and f[len("audit.jsonl."):].isdigit()),
        key=lambda p: -int(p.rsplit(".", 1)[1]))  # 旧→新
    n_rotations = len(segs67)
    v67 = subprocess.run([sys.executable, GW, "--verify-audit", ledger67],
                         env=env67, capture_output=True, text=True)
    v67res = json.loads(v67.stdout.strip())
    check("T73 多次轮转跨段验链完整",
          n_rotations >= 2 and v67res.get("intact") is True and v67res.get("verified", 0) > 0,
          f"segments={n_rotations} intact={v67res.get('intact')} verified={v67res.get('verified')}")
    # T74 轮转锚记录: 轮转后新段的链首条为 audit_rotated 且携带上一段链尾
    anchor_ok = False
    for seg68 in segs67 + [ledger67]:
        first_chain = None
        for line68 in open(seg68, encoding="utf-8"):
            r68 = json.loads(line68)
            if "hash" in r68:
                first_chain = r68
                break
        if first_chain and first_chain.get("event") == "audit_rotated" \
                and first_chain.get("prev_segment_tail") == first_chain.get("prev"):
            anchor_ok = True
            break
    check("T74 轮转锚记录携带上一段链尾", anchor_ok, f"segments={n_rotations}")
    # T75 轮转后锚定值验链通过 (跨段验链 + 期望链尾一致)
    a69 = subprocess.run([sys.executable, GW, "--anchor-audit", ledger67],
                         env=env67, capture_output=True, text=True)
    a69res = json.loads(a69.stdout.strip())
    v69 = subprocess.run([sys.executable, GW, "--verify-audit", ledger67, a69res["tail"]],
                         env=env67, capture_output=True, text=True)
    v69res = json.loads(v69.stdout.strip())
    check("T75 轮转后锚定值验链通过",
          v69.returncode == 0 and v69res.get("anchored") is True,
          f"anchored={v69res.get('anchored')} tail_records={a69res.get('chained_records')}")
    shutil.rmtree(tmp67, ignore_errors=True)

    # ---- K9 整改核验 (2026-12-02): 启动验链 fail-closed ----
    tmp55 = tempfile.mkdtemp(prefix="ath-t55-")
    env55 = dict(os.environ, ATH_DATA_DIR=tmp55, ATH_AUDIT_VERIFY_ON_START="1")
    p55 = subprocess.Popen([sys.executable, GW, str(PORT)], env=env55,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                call("GET", "/health"); break
            except Exception:
                time.sleep(0.2)
        p55.terminate(); p55.wait(timeout=5)
        ap = os.path.join(tmp55, "audit.jsonl")
        lines = open(ap, encoding="utf-8").read().splitlines()
        rec55 = json.loads(lines[0]); rec55["event"] = "tampered"
        lines[0] = json.dumps(rec55, ensure_ascii=False)
        open(ap, "w", encoding="utf-8").write("\n".join(lines) + "\n")
        p55b = subprocess.Popen([sys.executable, GW, str(PORT)], env=env55,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        rc55 = p55b.wait(timeout=10)
        check("T65 启动验链损坏即拒绝启动", rc55 != 0, f"exit={rc55}")
    finally:
        p55.terminate()
        shutil.rmtree(tmp55, ignore_errors=True)

    # ---- K3 整改核验 (2026-12-02): 并发上限——占满槽位后新请求 503 ----
    import socket as _socket
    tmp56 = tempfile.mkdtemp(prefix="ath-t56-")
    p56 = start_server(env_extra={"ATH_DATA_DIR": tmp56, "ATH_MAX_CONCURRENT": "2",
                                  "ATH_HANDLER_TIMEOUT": "5"}, data_dir=tmp56)
    socks = []
    try:
        partial = (b"POST /ath/handshake/init HTTP/1.1\r\nHost: t\r\n"
                   b"Content-Type: application/json\r\nContent-Length: 1000\r\n\r\n{")
        for _ in range(2):  # 两个声明大体积但只发部分体的连接, 占满并发槽位
            sck = _socket.create_connection(("127.0.0.1", PORT))
            sck.sendall(partial)
            socks.append(sck)
        time.sleep(0.5)
        s, r = call("GET", "/health")
        check("T66 并发超限返回503", s == 503 and r.get("error") == "server_busy",
              f"status={s} err={r.get('error')}")
    finally:
        for sck in socks:
            sck.close()
        p56.terminate()
        shutil.rmtree(tmp56, ignore_errors=True)

    # T38 非对象 JSON 体统一 400 (P3 整改: 防未捕获异常断连)
    tmp38 = tempfile.mkdtemp(prefix="ath-t38-")
    p38 = start_server(env_extra={"ATH_DATA_DIR": tmp38}, data_dir=tmp38)
    try:
        req = urllib.request.Request(BASE + "/ath/handshake/init", method="POST",
                                     data=b"[1,2,3]", headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                s38, body38 = r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            s38, body38 = e.code, json.loads(e.read() or b"{}")
        check("T38 非对象JSON体拒绝", s38 == 400 and body38.get("error") == "bad_json",
              f"status={s38}")
    finally:
        p38.terminate()
        shutil.rmtree(tmp38, ignore_errors=True)

    # T39 限流窗口过期清理 (P3 整改: State.rate 不按 IP 无限累积)
    import importlib.util
    tmp39 = tempfile.mkdtemp(prefix="ath-t39-")
    _env_bak = os.environ.get("ATH_DATA_DIR")
    os.environ["ATH_DATA_DIR"] = tmp39
    try:
        spec = importlib.util.spec_from_file_location("ath_gw_mod_t39", GW)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        now39 = int(time.time())
        # 评审硬伤②修复: 状态外置 SQLite, 清理口径改为校验库内过期行
        _c = mod.STORE._conn
        with mod.STORE._lock:
            _c.execute("INSERT INTO rate_events VALUES ('1.2.3.4', ?)",
                       (now39 - mod.RATE_WINDOW - 1,))
            _c.execute("INSERT INTO rate_events VALUES ('5.6.7.8', ?)", (now39,))
            _c.commit()
        mod.gc_state()
        _rows = set(r[0] for r in _c.execute("SELECT ip FROM rate_events").fetchall())
        check("T39 限流窗口过期清理",
              "1.2.3.4" not in _rows and "5.6.7.8" in _rows,
              f"rate_ips={sorted(_rows)}")
    finally:
        if _env_bak is None:
            os.environ.pop("ATH_DATA_DIR", None)
        else:
            os.environ["ATH_DATA_DIR"] = _env_bak
        shutil.rmtree(tmp39, ignore_errors=True)

    # T40 ATH_SEED_DEMO=0 关闭示例播种 (P3 整改: 生产部署可关闭演示接入方)
    tmp40 = tempfile.mkdtemp(prefix="ath-t40-")
    p40 = start_server(env_extra={"ATH_SEED_DEMO": "0", "ATH_DATA_DIR": tmp40}, data_dir=tmp40)
    try:
        time.sleep(0.5)
        seeded = os.path.exists(os.path.join(tmp40, "agents.json"))
        check("T40 播种开关生效", not seeded, f"agents_json_exists={seeded}")
    finally:
        p40.terminate()
        shutil.rmtree(tmp40, ignore_errors=True)

    # T41–T43 N4 整改核验 (2026-12-01): 链尾锚定——整本重写重算全链在无锚定时放行, 带锚定可发现
    tmp41 = tempfile.mkdtemp(prefix="ath-t41-")
    p41 = start_server(env_extra={"ATH_DATA_DIR": tmp41}, data_dir=tmp41)
    time.sleep(0.3)
    p41.terminate()
    try:
        ledger41 = os.path.join(tmp41, "audit.jsonl")
        env41 = dict(os.environ, ATH_DATA_DIR=tmp41)
        # T41 链尾锚定值导出
        a = subprocess.run([sys.executable, GW, "--anchor-audit", ledger41],
                           env=env41, capture_output=True, text=True)
        ares = json.loads(a.stdout.strip())
        last_hash = json.loads(open(ledger41, encoding="utf-8").read().splitlines()[-1])["hash"]
        check("T41 链尾锚定值导出",
              a.returncode == 0 and ares.get("tail") == last_hash and ares.get("chained_records", 0) > 0,
              f"tail_match={ares.get('tail') == last_hash} records={ares.get('chained_records')}")
        # T42 带期望链尾验链通过
        v = subprocess.run([sys.executable, GW, "--verify-audit", ledger41, ares["tail"]],
                           env=env41, capture_output=True, text=True)
        vres = json.loads(v.stdout.strip())
        check("T42 期望链尾验链通过", v.returncode == 0 and vres.get("anchored") is True,
              f"anchored={vres.get('anchored')}")
        # T43 整本重写重算全链: 无锚定验链放行(intact=true), 带锚定发现(anchored=false, 退出码非 0)
        lines = [json.loads(l) for l in open(ledger41, encoding="utf-8").read().splitlines() if l.strip()]
        prev43 = "0" * 64
        for r in lines:
            r["event"] = str(r.get("event", "")) + "_rewritten"
            r["prev"] = prev43
            r.pop("hash", None)
            r["hash"] = hashlib.sha256(json.dumps(r, ensure_ascii=False, sort_keys=True).encode()).hexdigest()
            prev43 = r["hash"]
        rewritten = ledger41 + ".rewritten"
        open(rewritten, "w", encoding="utf-8").write("\n".join(json.dumps(r, ensure_ascii=False) for r in lines) + "\n")
        v1 = subprocess.run([sys.executable, GW, "--verify-audit", rewritten],
                            env=env41, capture_output=True, text=True)
        v1res = json.loads(v1.stdout.strip())
        v2 = subprocess.run([sys.executable, GW, "--verify-audit", rewritten, ares["tail"]],
                            env=env41, capture_output=True, text=True)
        v2res = json.loads(v2.stdout.strip())
        os.remove(rewritten)
        check("T43 整本重写带锚定可发现",
              v1res.get("intact") is True and v2res.get("anchored") is False and v2.returncode != 0,
              f"intact={v1res.get('intact')} anchored={v2res.get('anchored')} rc={v2.returncode}")
    finally:
        shutil.rmtree(tmp41, ignore_errors=True)

    # T51 R1 整改核验 (2026-12-02): 限流拒绝审计采样——每 IP 每窗口仅首条超限写 rate_limited,
    # 后续静默拒绝, 防止打满限流刷账本膨胀
    tmp51 = tempfile.mkdtemp(prefix="ath-t51-")
    p51 = start_server(env_extra={"ATH_RATE_LIMIT": "3", "ATH_DATA_DIR": tmp51}, data_dir=tmp51)
    try:
        time.sleep(0.3)
        for _ in range(10):
            call("POST", "/health", body={})  # 404 路径, 仅用于触发限流
        ledger51 = os.path.join(tmp51, "audit.jsonl")
        rl = [json.loads(l) for l in open(ledger51, encoding="utf-8").read().splitlines()
              if l.strip() and json.loads(l).get("event") == "rate_limited"]
        check("T51 限流拒绝审计采样", len(rl) == 1,
              f"rate_limited_lines={len(rl)} (10 请求限 3, 期望仅首条超限记审计)")
    finally:
        p51.terminate()
        shutil.rmtree(tmp51, ignore_errors=True)

    # T52 R3 整改核验 (2026-12-02): 混合格式账本链尾恢复——旧格式记录在尾部时,
    # 新记录仍接在最后一条带 hash 记录之后, 验链不断裂
    tmp52 = tempfile.mkdtemp(prefix="ath-t52-")
    try:
        p52 = start_server(env_extra={"ATH_DATA_DIR": tmp52}, data_dir=tmp52)
        time.sleep(0.3)
        p52.terminate()
        ledger52 = os.path.join(tmp52, "audit.jsonl")
        with open(ledger52, "a", encoding="utf-8") as f:  # 追加旧格式记录(无 hash)至尾部
            f.write(json.dumps({"ts": int(time.time()), "event": "legacy_tail"}, ensure_ascii=False) + "\n")
        env52 = dict(os.environ, ATH_DATA_DIR=tmp52)
        p52b = subprocess.Popen([sys.executable, GW, "19139"], env=env52,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(0.8)
        finally:
            p52b.terminate()
            p52b.wait(timeout=5)
        v = subprocess.run([sys.executable, GW, "--verify-audit", ledger52],
                           env=env52, capture_output=True, text=True)
        vres = json.loads(v.stdout.strip())
        check("T52 混合格式账本链尾恢复", vres.get("intact") is True,
              f"intact={vres.get('intact')} verified={vres.get('verified')} bad_line={vres.get('bad_line')}")
    finally:
        shutil.rmtree(tmp52, ignore_errors=True)

    # T71 A5 整改核验 (2026-12-02, 深扫): 含坏行账本验链不中断 (与 R3 容错口径一致),
    # 篡改 hash 记录仍可发现
    tmp71 = tempfile.mkdtemp(prefix="ath-t71-")
    try:
        led71 = os.path.join(tmp71, "audit.jsonl")

        def _mk_rec(event, prev):
            rec = {"ts": int(time.time()), "event": event, "prev": prev}
            rec["hash"] = hashlib.sha256(
                json.dumps(rec, ensure_ascii=False, sort_keys=True).encode()).hexdigest()
            return rec

        r71a = _mk_rec("e1", "0" * 64)
        r71b = _mk_rec("e2", r71a["hash"])
        with open(led71, "w", encoding="utf-8") as f:
            f.write(json.dumps(r71a, ensure_ascii=False) + "\n")
            f.write("not-json-corrupted-line\n")  # 坏行
            f.write(json.dumps(r71b, ensure_ascii=False) + "\n")
        env71 = dict(os.environ, ATH_DATA_DIR=tmp71)
        v = subprocess.run([sys.executable, GW, "--verify-audit", led71],
                           env=env71, capture_output=True, text=True)
        vres = json.loads(v.stdout.strip())
        # 篡改最后一条记录的 event (hash 不再匹配), 仍应检出
        lines71 = open(led71, encoding="utf-8").read().splitlines()
        rec71 = json.loads(lines71[2])
        rec71["event"] = "tampered"
        lines71[2] = json.dumps(rec71, ensure_ascii=False)
        led71b = led71 + ".tampered"
        open(led71b, "w", encoding="utf-8").write("\n".join(lines71) + "\n")
        v2 = subprocess.run([sys.executable, GW, "--verify-audit", led71b],
                            env=env71, capture_output=True, text=True)
        v2res = json.loads(v2.stdout.strip())
        os.remove(led71b)
        check("T71 含坏行账本验链容错且篡改可发现",
              v.returncode == 0 and vres.get("intact") is True and vres.get("verified") == 2
              and v2.returncode != 0 and v2res.get("intact") is False,
              f"intact={vres.get('intact')} verified={vres.get('verified')} "
              f"tampered_intact={v2res.get('intact')}")
    finally:
        shutil.rmtree(tmp71, ignore_errors=True)

    # T72 A4 整改核验 (2026-12-02, 深扫): POST 未预期异常统一兜底 400, 不再无响应断连
    tmp72 = tempfile.mkdtemp(prefix="ath-t72-")
    p72 = start_server(env_extra={"ATH_DATA_DIR": tmp72,
                                  "ATH_REGISTRATION_SECRET": "reg-secret-for-test"},
                       data_dir=tmp72)
    try:
        reg_at72 = int(time.time())
        proof72 = _h.new(b"reg-secret-for-test", ("register:scope5:" + str(reg_at72)).encode(), _hl.sha256).hexdigest()
        s, r = call("POST", "/ath/agents/register", {"name": "scope5", "registration_proof": proof72,
                    "registered_at": reg_at72, "scopes": 5})  # scopes 类型畸形 → intersect 抛 TypeError
        check("T72 POST未预期异常兜底400", s == 400 and r.get("error") == "invalid_request",
              f"status={s} err={r.get('error')}")
    finally:
        p72.terminate()
        shutil.rmtree(tmp72, ignore_errors=True)

    # ---------- B 系列整改核验 (2026-12-02, 认证对齐: 不申报, 但整改) ----------
    sys.path.insert(0, os.path.join(ROOT, "gateway"))
    import ed25519_fast as _edf  # noqa: E402
    import base64 as _b64m  # noqa: E402

    def _b64e(b):
        return _b64m.urlsafe_b64encode(b).decode().rstrip("=")

    def _b64d(s):
        return _b64m.urlsafe_b64decode(s + "==")

    GW_DID = "did:ath:hub-local"  # 测试未设 ATH_GATEWAY_DID, 与网关默认一致

    def _mk_att(seed, agent_id, jti, iat=None, exp=None, aud=GW_DID, sub=None):
        """构造 Ed25519 签名身份证明 (header.payload.sig, b64url JSON 三段)。"""
        header = _b64e(json.dumps({"alg": "Ed25519", "typ": "JWT"}, sort_keys=True).encode())
        now_i = int(time.time())
        payload = _b64e(json.dumps({"sub": sub or agent_id, "aud": aud, "iat": iat or now_i,
                                    "exp": exp or (now_i + 600), "jti": jti},
                                   sort_keys=True).encode())
        sig = _edf.sign(seed, (header + "." + payload).encode())
        return header + "." + payload + "." + _b64e(sig)

    # T73 B1 整改核验: attestation 合格受理 / 篡改拒绝 / 过期拒绝 / jti 重放拒绝
    tmp73 = tempfile.mkdtemp(prefix="ath-t73-")
    p73 = start_server(env_extra={"ATH_DATA_DIR": tmp73,
                                  "ATH_REGISTRATION_SECRET": "reg-secret-for-test"},
                       data_dir=tmp73)
    try:
        seed73 = os.urandom(32)
        pub73 = _edf.public_from_seed(seed73)
        agent_uri = "https://agents.example.org/scope-att"
        reg_at73 = int(time.time())
        proof73 = _h.new(b"reg-secret-for-test", ("register:attest1:" + str(reg_at73)).encode(),
                         _hl.sha256).hexdigest()
        att_ok = _mk_att(seed73, agent_uri, "jti-t73-1")
        s, r = call("POST", "/ath/agents/register", {
            "name": "attest1", "registration_proof": proof73, "registered_at": reg_at73,
            "agent_id": agent_uri, "attestation": att_ok,
            "identity": {"public_key": {"kty": "OKP", "crv": "Ed25519", "x": _b64e(pub73)}}})
        ok_accept = s == 200 and r.get("agent_id") == agent_uri
        # 篡改: 换 payload 段 (sub 不符) → 403
        reg_at73b = reg_at73 + 1
        proof73b = _h.new(b"reg-secret-for-test", ("register:attest2:" + str(reg_at73b)).encode(),
                          _hl.sha256).hexdigest()
        att_bad = _mk_att(seed73, agent_uri, "jti-t73-2", sub="https://evil.example.org/x")
        s2, r2 = call("POST", "/ath/agents/register", {
            "name": "attest2", "registration_proof": proof73b, "registered_at": reg_at73b,
            "agent_id": agent_uri, "attestation": att_bad,
            "identity": {"public_key": {"kty": "OKP", "crv": "Ed25519", "x": _b64e(pub73)}}})
        ok_tamper = s2 == 403 and r2.get("error") == "identity_verification_failed"
        # 过期: exp 在过去 → 403
        reg_at73c = reg_at73 + 2
        proof73c = _h.new(b"reg-secret-for-test", ("register:attest3:" + str(reg_at73c)).encode(),
                          _hl.sha256).hexdigest()
        att_exp = _mk_att(seed73, agent_uri, "jti-t73-3", exp=reg_at73c - 10)
        s3, r3 = call("POST", "/ath/agents/register", {
            "name": "attest3", "registration_proof": proof73c, "registered_at": reg_at73c,
            "agent_id": agent_uri, "attestation": att_exp,
            "identity": {"public_key": {"kty": "OKP", "crv": "Ed25519", "x": _b64e(pub73)}}})
        ok_expired = s3 == 403 and r3.get("error") == "identity_verification_failed"
        # jti 重放: 同一合格 attestation 第二次提交 → 403 (新注册凭证, 旧 jti)
        reg_at73d = reg_at73 + 3
        proof73d = _h.new(b"reg-secret-for-test", ("register:attest4:" + str(reg_at73d)).encode(),
                          _hl.sha256).hexdigest()
        s4, r4 = call("POST", "/ath/agents/register", {
            "name": "attest4", "registration_proof": proof73d, "registered_at": reg_at73d,
            "agent_id": agent_uri, "attestation": att_ok,
            "identity": {"public_key": {"kty": "OKP", "crv": "Ed25519", "x": _b64e(pub73)}}})
        ok_replay = s4 == 403 and r4.get("error") == "identity_verification_failed"
        check("T73 B1 attestation合格受理/篡改拒绝/过期拒绝/jti重放拒绝",
              ok_accept and ok_tamper and ok_expired and ok_replay,
              f"accept={ok_accept} tamper={ok_tamper}({s2}) expired={ok_expired}({s3}) replay={ok_replay}({s4})")
    finally:
        p73.terminate()
        shutil.rmtree(tmp73, ignore_errors=True)

    # T74 B2 整改核验: 发现文档公钥验签握手响应通过 / 篡改失败
    tmp74 = tempfile.mkdtemp(prefix="ath-t74-")
    p74 = start_server(env_extra={"ATH_DATA_DIR": tmp74}, data_dir=tmp74)
    try:
        _, disc = call("GET", "/.well-known/ath.json")
        gw_pub = _b64d(disc.get("signing_public_key", ""))
        did74 = "did:ath:agent-t74verify"  # 握手发起仅校验 DID 语法, 无需注册
        nonce74 = secrets.token_hex(16)
        _, hr = call("POST", "/ath/handshake/init", {"client_did": did74, "nonce": nonce74})
        sig_msg = (nonce74 + "." + did74 + "." + hr["nonce"] + "." + hr["version"]).encode()
        ok_verify = (disc.get("signing_algorithm") == "Ed25519"
                     and hr.get("signature_alg") == "Ed25519"
                     and _edf.verify(gw_pub, sig_msg, _b64d(hr["signature"])))
        ok_tampered = not _edf.verify(gw_pub, sig_msg + b"x", _b64d(hr["signature"]))
        check("T74 B2 发现文档公钥验签握手响应通过/篡改失败",
              ok_verify and ok_tampered and disc.get("versions") == ["0.2"],
              f"verify={ok_verify} tamper_rejected={ok_tampered} versions={disc.get('versions')}")
    finally:
        p74.terminate()
        shutil.rmtree(tmp74, ignore_errors=True)

    # T75 B3 整改核验: 版本协商受理 / 不支持版本拒绝
    tmp75 = tempfile.mkdtemp(prefix="ath-t75-")
    p75 = start_server(env_extra={"ATH_DATA_DIR": tmp75}, data_dir=tmp75)
    try:
        did75 = "did:ath:agent-t75negotiate"  # 握手发起仅校验 DID 语法, 无需注册
        _, r75a = call("POST", "/ath/handshake/init",
                       {"client_did": did75, "nonce": secrets.token_hex(16),
                        "versions": ["0.2"]})
        ok_neg = r75a.get("version") == "0.2"
        _, r75b = call("POST", "/ath/handshake/init",
                       {"client_did": did75, "nonce": secrets.token_hex(16),
                        "versions": ["9.9", "0.1"]})
        ok_rej = r75b.get("error") == "version_not_supported"
        check("T75 B3 版本协商受理/不支持版本拒绝",
              ok_neg and ok_rej, f"negotiated={r75a.get('version')} rejected={r75b.get('error')}")
    finally:
        p75.terminate()
        shutil.rmtree(tmp75, ignore_errors=True)

    # T76 B4 整改核验: 令牌含 provider_id / 服务方不符 403 provider_mismatch
    tmp76 = tempfile.mkdtemp(prefix="ath-t76-")
    p76 = start_server(env_extra={"ATH_DATA_DIR": tmp76,
                                  "ATH_REGISTRATION_SECRET": "reg-secret-for-test",
                                  "ATH_USER_CONFIRM_SECRET": "confirm-secret-for-test"},
                       data_dir=tmp76)
    try:
        reg_at76 = int(time.time())
        proof76 = _h.new(b"reg-secret-for-test", ("register:prov1:" + str(reg_at76)).encode(),
                         _hl.sha256).hexdigest()
        _, reg76 = call("POST", "/ath/agents/register", {
            "name": "prov1", "registration_proof": proof76, "registered_at": reg_at76})
        cid76, sec76, did76 = reg76["client_id"], reg76["client_secret"], reg76["did"]
        _, hr76 = call("POST", "/ath/handshake/init", {"client_did": did76, "nonce": secrets.token_hex(16)})
        call("POST", "/ath/handshake/verify", {"hs_id": hr76["hs_id"], "client_id": cid76,
             "proof": _h.new(sec76.encode(), hr76["nonce"].encode(), _hl.sha256).hexdigest()})
        # 未知 provider 显式拒绝
        _, ar76b = call("POST", "/ath/auth/request", {"hs_id": hr76["hs_id"], "client_id": cid76,
                        "scopes": ["a2a:discover"], "user_id": "u1", "provider_id": "other-prov"})
        ok_unknown = ar76b.get("error") == "unknown_provider"
        # 正常流程: 默认 provider_id 入绑令牌
        _, ar76 = call("POST", "/ath/auth/request", {"hs_id": hr76["hs_id"], "client_id": cid76,
                       "scopes": ["a2a:discover"], "user_id": "u1"})
        _, conf76 = call("POST", "/ath/auth/confirm", {"request_id": ar76["request_id"], "approved": True,
                        "confirmation_proof": _h.new(b"confirm-secret-for-test",
                            ("confirm:" + ar76["request_id"] + ":u1").encode(), _hl.sha256).hexdigest()})
        cp76 = _h.new(sec76.encode(), ("token:" + ar76["request_id"]).encode(), _hl.sha256).hexdigest()
        _, tok76 = call("POST", "/ath/token", {"request_id": ar76["request_id"], "client_id": cid76,
                        "client_proof": cp76})
        body76 = json.loads(_b64d(tok76["access_token"][4:].rsplit(".", 1)[0]))
        ok_bound = body76.get("provider_id") == "hub-local"
        _, prot76 = call("GET", "/ath/protected/a2a:discover", token=tok76["access_token"])
        ok_access = prot76.get("ok") is True
        # 伪造 provider_id="other" 的令牌 (Ed25519 签名, 密钥取自 keys.json) → 403 provider_mismatch
        keys76 = json.load(open(os.path.join(tmp76, "keys.json")))
        seed76 = bytes.fromhex(keys76["ed25519_seed"])
        forged76 = {"agent_did": did76, "user_id": "u1", "scopes": ["a2a:discover"],
                    "provider_id": "other-prov", "iat": int(time.time()),
                    "exp": int(time.time()) + 600, "jti": "forged-t76", "kid": keys76.get("kid", "x")}
        fb76 = _b64e(json.dumps(forged76, sort_keys=True).encode())
        fsig76 = _b64e(_edf.sign(seed76, fb76.encode()))
        _, prot76b = call("GET", "/ath/protected/a2a:discover", token="ath_" + fb76 + "." + fsig76)
        ok_mismatch = prot76b.get("error") == "forbidden" and prot76b.get("detail") == "provider_mismatch"
        check("T76 B4 令牌含provider_id/未知provider拒绝/不符403",
              ok_unknown and ok_bound and ok_access and ok_mismatch,
              f"unknown={ok_unknown} bound={ok_bound} access={ok_access} mismatch={ok_mismatch}")
    finally:
        p76.terminate()
        shutil.rmtree(tmp76, ignore_errors=True)

    ok = sum(1 for _, c, _ in results if c)
    print(f"\n== 汇总: {ok}/{len(results)} ==")
    sys.exit(0 if ok == len(results) else 1)


if __name__ == "__main__":
    main()
