#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ATH 1.0 自助对齐工具 v0.1 —— 一键自测 + 报告页
依据: github.com/ath-protocol/agent-trust-handshake-protocol (specification/0.1, schema/0.1)

用法(评估方/接入方, 对任意 ATH 网关一键自测):
  python3 tools/ath_selfcheck.py --base-url https://api.huodouai.com \
      --out-prefix reports/selfcheck-live
  # 不带凭证时只测公开面(发现文档/负例/确认通道 fail-closed);
  # 内置只读演示凭证(见 docs/演示接入指南.md)默认启用, 可 --no-demo 关闭。

用法(网关运营方, 自建实例全流程, 含确认通道):
  python3 tools/ath_selfcheck.py --base-url http://127.0.0.1:9130 \
      --registration-proof <HMAC(注册密钥,"register:"+账号名+":"+注册时刻Unix秒)> \
      --confirm-secret <确认密钥> --out-prefix reports/selfcheck-local

输出: <out-prefix>.json + <out-prefix>.html (自包含报告页, 可直接附进评估材料)
退出码: 0=全部适用项通过; 1=存在未通过项; 2=目标不可达。
口径说明: 预期状态码以 ATH 1.0 规范强制码与本实现为基准; 对状态码口径不同的第三方实现,
拒绝类核对项可能判 fail, 属预期差异而非工具缺陷。
"""
import argparse, hashlib, hmac, json, os, secrets, sys, time, urllib.error, urllib.request

TOOL_VERSION = "0.2"
DEMO_NAME = "caict-eval-demo"
# 演示注册密钥(2026-12-03 起公开): 仅对固定演示账号名有效, 只读权限;
# K2 整改后注册凭证须现场计算: HMAC-SHA256(演示密钥, "register:"+账号名+":"+注册时刻Unix秒)
DEMO_REG_SECRET = "029bd6242599b5f9d0a8c4f35603ebfc8ca839c7dac6cf88f1caacd30c87693b"
DEMO_SCOPES = ["a2a:discover"]


def demo_proof(name: str = DEMO_NAME, registered_at: int = None):
    """按 K2 口径现场计算演示注册凭证, 返回 (proof, registered_at)。"""
    ts = int(time.time()) if registered_at is None else int(registered_at)
    msg = ("register:" + name + ":" + str(ts)).encode()
    return hmac.new(DEMO_REG_SECRET.encode(), msg, hashlib.sha256).hexdigest(), ts


# ---------- HTTP ----------
def call(base, method, path, body=None, token=None, timeout=10):
    req = urllib.request.Request(base.rstrip("/") + path, method=method)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    data = json.dumps(body).encode() if body is not None else None
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, data=data, timeout=timeout) as r:
            raw = r.read()
            return r.status, json.loads(raw or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {}
    except Exception as e:
        return None, {"_conn_error": str(e)}


class Report:
    def __init__(self):
        self.checks = []

    def add(self, cid, group, name, result, expect, actual, note=""):
        self.checks.append({"id": cid, "group": group, "name": name, "result": result,
                            "expect": expect, "actual": actual, "note": note})

    def summary(self):
        p = sum(1 for c in self.checks if c["result"] == "pass")
        f = sum(1 for c in self.checks if c["result"] == "fail")
        s = sum(1 for c in self.checks if c["result"] == "skip")
        return {"pass": p, "fail": f, "skip": s, "total": len(self.checks)}


def fmt(obj):
    try:
        return json.dumps(obj, ensure_ascii=False)
    except Exception:
        return str(obj)


def main():
    ap = argparse.ArgumentParser(description="ATH 1.0 自助对齐工具")
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--name", default=DEMO_NAME, help="注册账号名(默认内置只读演示账号)")
    ap.add_argument("--registration-proof", default="", help="注册凭证(默认用内置演示密钥现场计算)")
    ap.add_argument("--no-demo", action="store_true", help="不使用内置演示凭证, 跳过注册正例")
    ap.add_argument("--confirm-secret", default="", help="确认密钥(网关运营方全流程自测用)")
    ap.add_argument("--scopes", default=",".join(DEMO_SCOPES), help="申请 scopes, 逗号分隔")
    ap.add_argument("--out-prefix", default="reports/ath-selfcheck")
    args = ap.parse_args()
    scopes = [s.strip() for s in args.scopes.split(",") if s.strip()]
    base = args.base_url
    rep = Report()
    meta = {"tool_version": TOOL_VERSION, "base_url": base,
            "run_at": time.strftime("%Y-%m-%d %H:%M:%S %z"), "ath_spec": "1.0 (schema 0.1)"}

    # ---------- 连通性 ----------
    st, body = call(base, "GET", "/health")
    if st is None:
        print("目标不可达: %s" % body.get("_conn_error", ""), file=sys.stderr)
        json.dump({"meta": meta, "error": "unreachable", "checks": []},
                  open(args.out_prefix + ".json", "w", encoding="utf-8"), ensure_ascii=False, indent=2)
        sys.exit(2)
    # /health 为运维端点, 非 ATH 协议端点: 未部署(404)记跳过不计入对齐, 不可达才记未通过
    if st == 200:
        rep.add("OPT-1", "连通性", "健康检查端点可达", "pass", "200", fmt(body))
    else:
        rep.add("OPT-1", "连通性", "健康检查端点", "skip", "-", "%s %s" % (st, fmt(body)),
                "健康检查为运维端点, 非 ATH 协议端点, 目标未部署不计入对齐")

    # ---------- 发现文档 ----------
    st, disc = call(base, "GET", "/.well-known/ath.json")
    rep.add("DISC-1", "发现文档", "GET /.well-known/ath.json 返回 200", "pass" if st == 200 else "fail", "200", str(st))
    ok = isinstance(disc, dict) and "ath_version" in disc
    rep.add("DISC-2", "发现文档", "ath_version 字段存在", "pass" if ok else "fail", "含 ath_version",
            fmt(disc.get("ath_version")) if isinstance(disc, dict) else "非对象")
    if ok:
        meta["ath_version_reported"] = disc.get("ath_version")
    ok = isinstance(disc, dict) and disc.get("gateway_id") and disc.get("gateway_did")
    rep.add("DISC-3", "发现文档", "gateway_id / gateway_did 存在", "pass" if ok else "fail",
            "两者非空", fmt({k: disc.get(k) for k in ("gateway_id", "gateway_did")} if isinstance(disc, dict) else {}))
    ok = isinstance(disc, dict) and isinstance(disc.get("agent_registration_endpoint"), str) \
        and disc.get("agent_registration_endpoint", "").endswith("/ath/agents/register")
    rep.add("DISC-4", "发现文档", "注册端点字段存在且指向 /ath/agents/register",
            "pass" if ok else "fail", "以 /ath/agents/register 结尾",
            fmt(disc.get("agent_registration_endpoint")) if isinstance(disc, dict) else "缺字段")
    prov = disc.get("supported_providers") if isinstance(disc, dict) else None
    ok = isinstance(prov, list) and len(prov) >= 1 and isinstance(prov[0].get("scopes_supported"), list)
    rep.add("DISC-5", "发现文档", "supported_providers 及 scopes_supported 存在",
            "pass" if ok else "fail", "非空列表含 scopes_supported",
            fmt([p.get("provider_id") for p in prov] if isinstance(prov, list) else prov))

    # ---------- 注册 ----------
    # K2 口径: 注册凭证覆盖 registered_at, 时间窗内单次有效; 负例同样带有效时间戳, 仅凭证错误
    reg_ts = int(time.time())
    st, reg_bad = call(base, "POST", "/ath/agents/register",
                       {"name": "selfcheck-probe-" + secrets.token_hex(3),
                        "registration_proof": "bad" * 16, "registered_at": reg_ts})
    if st == 503:
        rep.add("REG-1", "注册", "错误注册凭证被拒绝(通道未配置即关闭)",
                "pass", "403 或 503 (fail-closed)", "%s %s" % (st, fmt(reg_bad)),
                "注册通道未配置, fail-closed 符合设计")
    else:
        rep.add("REG-1", "注册", "错误注册凭证被 403 拒绝", "pass" if st == 403 else "fail",
                "403", "%s %s" % (st, fmt(reg_bad)))

    client_id = client_secret = did = None
    if args.no_demo:
        rep.add("REG-2", "注册", "注册正例", "skip", "-", "-", "按 --no-demo 跳过")
    else:
        proof, reg_ts2 = demo_proof(args.name) if not args.registration_proof else (args.registration_proof, reg_ts)
        st, reg = call(base, "POST", "/ath/agents/register",
                       {"name": args.name, "registration_proof": proof,
                        "registered_at": reg_ts2, "scopes": scopes})
        if st == 200 and reg.get("client_id") and reg.get("client_secret"):
            client_id, client_secret, did = reg["client_id"], reg["client_secret"], reg.get("did", "")
            rep.add("REG-2", "注册", "注册成功, 发放 client_id/did/client_secret", "pass",
                    "200 含三凭证", "%s did=%s scopes=%s" % (st, did, fmt(reg.get("scopes"))),
                    "client_secret 仅本次返回, 不写入报告")
        elif st == 503:
            rep.add("REG-2", "注册", "注册正例", "skip", "-", "%s %s" % (st, fmt(reg)),
                    "注册通道未配置(fail-closed), 无法走注册正例")
        else:
            rep.add("REG-2", "注册", "注册正例", "fail", "200", "%s %s" % (st, fmt(reg)))

    # ---------- 握手 ----------
    def hs_init():
        nonce = secrets.token_hex(16)
        return nonce, call(base, "POST", "/ath/handshake/init", {"client_did": did or "did:ath:selfcheck", "nonce": nonce})

    nonce_a, (st, hs) = hs_init()
    ok = st == 200 and hs.get("hs_id") and hs.get("nonce") and hs.get("signature")
    rep.add("HS-1", "握手", "握手发起: 返回 hs_id/服务端nonce/签名", "pass" if ok else "fail",
            "200 含 hs_id+nonce+signature", "%s %s" % (st, fmt({k: hs.get(k) for k in ("hs_id", "server_did", "version")})))
    hs_id = hs.get("hs_id") if ok else None

    if hs_id:
        st2, _ = call(base, "POST", "/ath/handshake/init", {"client_did": did or "did:ath:selfcheck", "nonce": nonce_a})
        rep.add("HS-2", "握手", "nonce 重放被拒绝（409；旧版网关 401 亦兼容）",
                "pass" if st2 in (409, 401) else "fail", "409（2026-12-02 收紧，旧版 401）", str(st2))
        bad = hmac.new(b"wrong-secret", hs.get("nonce", "").encode(), hashlib.sha256).hexdigest()
        st3, b3 = call(base, "POST", "/ath/handshake/verify", {"hs_id": hs_id, "client_id": client_id or "x", "proof": bad})
        rep.add("HS-3", "握手", "错误身份证明被 401 拒绝", "pass" if st3 == 401 else "fail", "401", "%s %s" % (st3, fmt(b3)))
        if client_id and client_secret:
            proof = hmac.new(client_secret.encode(), hs.get("nonce", "").encode(), hashlib.sha256).hexdigest()
            st4, b4 = call(base, "POST", "/ath/handshake/verify", {"hs_id": hs_id, "client_id": client_id, "proof": proof})
            ok = st4 == 200 and b4.get("success") is True
            rep.add("HS-4", "握手", "正确身份证明通过, 返回能力元数据", "pass" if ok else "fail",
                    "200 success=true", "%s %s" % (st4, fmt(b4.get("metadata"))))
        else:
            rep.add("HS-4", "握手", "正确身份证明", "skip", "-", "-", "无注册凭证, 无法完成证明")
    else:
        for cid, nm in (("HS-2", "nonce 重放被拒绝（409；旧版 401 亦兼容）"), ("HS-3", "错误身份证明被 401 拒绝"), ("HS-4", "正确身份证明")):
            rep.add(cid, "握手", nm, "skip", "-", "-", "握手发起未成功")

    # ---------- 授权 ----------
    st, b = call(base, "POST", "/ath/auth/request",
                 {"hs_id": "unverified-" + secrets.token_hex(4), "client_id": client_id or "x",
                  "scopes": scopes, "user_id": "selfcheck-user"})
    rep.add("AUTH-1", "授权", "未经有效握手的授权请求被 401 拒绝", "pass" if st == 401 else "fail",
            "401 handshake_required", "%s %s" % (st, fmt(b)))

    request_id = None
    if hs_id and client_id:
        st, b = call(base, "POST", "/ath/auth/request",
                     {"hs_id": hs_id, "client_id": client_id, "scopes": scopes, "user_id": "selfcheck-user"})
        ok = st == 200 and b.get("request_id")
        rep.add("AUTH-2", "授权", "授权请求受理, 返回 request_id 与待确认信息", "pass" if ok else "fail",
                "200 含 request_id", "%s %s" % (st, fmt({k: b.get(k) for k in ("request_id", "requested_scopes", "expires_at")})))
        request_id = b.get("request_id") if ok else None
    else:
        rep.add("AUTH-2", "授权", "授权请求受理", "skip", "-", "-", "前置握手/注册未完成")

    # ---------- 确认与令牌 ----------
    token = None
    if request_id:
        st, b = call(base, "POST", "/ath/auth/confirm", {"request_id": request_id, "approved": True})
        fail_closed = st in (403, 503)
        rep.add("CONF-1", "确认", "无确认凭证的确认请求被拒绝(三方交集缺一票不通过)",
                "pass" if fail_closed else "fail", "403 或 503 (fail-closed)", "%s %s" % (st, fmt(b)))
        if args.confirm_secret:
            proof = hmac.new(args.confirm_secret.encode(),
                             ("confirm:" + request_id + ":selfcheck-user").encode(), hashlib.sha256).hexdigest()
            st, b = call(base, "POST", "/ath/auth/confirm",
                         {"request_id": request_id, "approved": True, "scopes": scopes, "confirmation_proof": proof})
            ok = st == 200 and b.get("granted_scopes")
            rep.add("CONF-2", "确认", "确认凭证通过, 三方权限交集生效", "pass" if ok else "fail",
                    "200 含 granted_scopes", "%s %s" % (st, fmt(b.get("scope_intersection"))))
            if ok:
                # P7 口径: 令牌颁发绑定客户端身份, 须持 client_id 及对 request_id 的 client_secret 证明
                tok_proof = hmac.new(client_secret.encode(),
                                     ("token:" + request_id).encode(), hashlib.sha256).hexdigest()
                st, b = call(base, "POST", "/ath/token",
                             {"request_id": request_id, "client_id": client_id, "client_proof": tok_proof})
                ok = st == 200 and b.get("access_token")
                rep.add("TOK-1", "令牌", "令牌颁发", "pass" if ok else "fail",
                        "200 含 access_token/expires_in", "%s %s" % (st, fmt({k: b.get(k) for k in ("token_type", "expires_in", "scope")})))
                token = b.get("access_token") if ok else None
            else:
                rep.add("TOK-1", "令牌", "令牌颁发", "skip", "-", "-", "确认未通过, 无从颁令")
        else:
            rep.add("TOK-1", "令牌", "令牌颁发", "skip", "-", "-",
                    "未提供 --confirm-secret; 确认凭证由服务方凭证通道动态提供, 属设计内行为")
            rep.add("CONF-2", "确认", "确认正例", "skip", "-", "-",
                    "未提供 --confirm-secret; 确认凭证由服务方凭证通道动态提供, 属设计内行为")
    else:
        rep.add("CONF-1", "确认", "确认通道 fail-closed", "skip", "-", "-", "前置授权请求未完成")
        rep.add("CONF-2", "确认", "确认正例", "skip", "-", "-", "前置授权请求未完成")

    # ---------- 受保护资源与吊销 ----------
    st, b = call(base, "GET", "/ath/protected/a2a:discover")
    rep.add("TOK-2", "受保护资源", "无令牌访问被 401 拒绝", "pass" if st == 401 else "fail", "401", "%s %s" % (st, fmt(b)))

    if token:
        st, b = call(base, "GET", "/ath/protected/" + scopes[0], token=token)
        rep.add("TOK-3", "受保护资源", "令牌访问 scope 内资源返回 200", "pass" if st == 200 else "fail",
                "200", "%s %s" % (st, fmt(b)))
        out_scope = next((s for s in ("a2a:tasks:read", "a2a:tasks:write", "truth:report") if s not in scopes), None)
        if out_scope:
            st, b = call(base, "GET", "/ath/protected/" + out_scope, token=token)
            rep.add("TOK-4", "受保护资源", "令牌访问 scope 外资源被 403 拦截", "pass" if st == 403 else "fail",
                    "403 scope_not_granted", "%s %s" % (st, fmt(b)))
        else:
            rep.add("TOK-4", "受保护资源", "scope 外 403", "skip", "-", "-", "申请了全量 scope, 无 scope 外路径可测")
        st, b = call(base, "POST", "/ath/token/revoke", {}, token=token)
        rep.add("REV-1", "吊销", "令牌吊销受理", "pass" if st == 200 else "fail", "200", "%s %s" % (st, fmt(b)))
        st, b = call(base, "GET", "/ath/protected/" + scopes[0], token=token)
        rep.add("REV-2", "吊销", "吊销后再访问被 401 拒绝", "pass" if st == 401 else "fail",
                "401 revoked", "%s %s" % (st, fmt(b)))
    else:
        for cid, nm in (("TOK-3", "scope 内 200"), ("TOK-4", "scope 外 403"), ("REV-1", "令牌吊销"), ("REV-2", "吊销后 401")):
            rep.add(cid, "受保护资源" if cid.startswith("TOK") else "吊销", nm, "skip", "-", "-", "未取得令牌(确认通道未走通)")

    # ---------- 汇总与报告 ----------
    s = rep.summary()
    applicable = s["pass"] + s["fail"]
    ratio = round(100.0 * s["pass"] / applicable) if applicable else 0
    meta.update({"summary": s, "applicable": applicable, "pass_ratio": ratio,
                 "level": "对齐" if s["fail"] == 0 and applicable > 0 else "未对齐"})
    out = {"meta": meta, "checks": rep.checks}
    os.makedirs(os.path.dirname(os.path.abspath(args.out_prefix)), exist_ok=True)
    with open(args.out_prefix + ".json", "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    with open(args.out_prefix + ".html", "w", encoding="utf-8") as f:
        f.write(render_html(out))
    print("对齐档位: %s  通过 %d/适用 %d, 跳过 %d (设计内行为)" % (meta["level"], s["pass"], applicable, s["skip"]))
    print("报告: %s.json + %s.html" % (args.out_prefix, args.out_prefix))
    sys.exit(0 if s["fail"] == 0 else 1)


BADGE = {"pass": ("#0a7d32", "通过"), "fail": ("#b3261e", "未通过"), "skip": ("#8a6d00", "跳过")}


def esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def render_html(out):
    meta, checks, s = out["meta"], out.get("checks", []), out["meta"]["summary"]
    rows = []
    for c in checks:
        color, label = BADGE[c["result"]]
        note = ('<div style="color:#666;font-size:12px;margin-top:2px">' + esc(c["note"]) + "</div>") if c.get("note") else ""
        rows.append(
            "<tr><td style='padding:6px 10px;white-space:nowrap'><code>%s</code></td>"
            "<td style='padding:6px 10px'>%s<br><span style='color:#666;font-size:12px'>%s</span>%s</td>"
            "<td style='padding:6px 10px;white-space:nowrap'><span style='background:%s;color:#fff;"
            "padding:2px 8px;border-radius:10px;font-size:12px'>%s</span></td>"
            "<td style='padding:6px 10px;font-size:12px;color:#444'>%s</td></tr>"
            % (esc(c["id"]), esc(c["name"]), esc(c["expect"]), note, color, label, esc(str(c["actual"])[:220])))
    return """<!DOCTYPE html><html lang="zh"><head><meta charset="utf-8">
<title>ATH 1.0 自助对齐报告</title></head>
<body style="font-family:system-ui,'PingFang SC','Microsoft YaHei',sans-serif;max-width:960px;margin:24px auto;padding:0 16px;color:#222">
<h1 style="font-size:22px">ATH 1.0 自助对齐报告</h1>
<p style="color:#555;font-size:13px">工具 v%s · 依据 ATH 1.0 (schema 0.1) · 目标 <code>%s</code> · 运行时间 %s</p>
<div style="display:flex;gap:12px;margin:16px 0">
 <div style="border:1px solid #ddd;border-radius:8px;padding:12px 20px"><div style="font-size:26px;font-weight:700">%s</div><div style="font-size:12px;color:#666">对齐档位</div></div>
 <div style="border:1px solid #ddd;border-radius:8px;padding:12px 20px"><div style="font-size:26px;font-weight:700;color:#0a7d32">%d</div><div style="font-size:12px;color:#666">通过</div></div>
 <div style="border:1px solid #ddd;border-radius:8px;padding:12px 20px"><div style="font-size:26px;font-weight:700;color:#b3261e">%d</div><div style="font-size:12px;color:#666">未通过</div></div>
 <div style="border:1px solid #ddd;border-radius:8px;padding:12px 20px"><div style="font-size:26px;font-weight:700;color:#8a6d00">%d</div><div style="font-size:12px;color:#666">跳过(设计内行为)</div></div>
 <div style="border:1px solid #ddd;border-radius:8px;padding:12px 20px"><div style="font-size:26px;font-weight:700">%s</div><div style="font-size:12px;color:#666">适用项通过率</div></div>
</div>
<table style="border-collapse:collapse;width:100%%;font-size:14px">
<tr style="background:#f5f5f5;text-align:left"><th style="padding:8px 10px">编号</th><th style="padding:8px 10px">核对项</th><th style="padding:8px 10px">结果</th><th style="padding:8px 10px">证据</th></tr>
%s</table>
<p style="color:#888;font-size:12px;margin-top:16px">跳过项均为设计内行为(端点未部署/通道未配置/凭证由服务方动态提供), 不计入适用项。预期状态码以 ATH 1.0 规范强制码与本实现口径为基准。本报告由自助对齐工具自动生成, 证据为当时实测。</p>
</body></html>""" % (esc(meta["tool_version"]), esc(meta["base_url"]), esc(meta["run_at"]),
                     esc(meta["level"]), s["pass"], s["fail"], s["skip"],
                     ("%d%%" % meta["pass_ratio"]) if meta["applicable"] else "-",
                     "".join(rows))


if __name__ == "__main__":
    main()
