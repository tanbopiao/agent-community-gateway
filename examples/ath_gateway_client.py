#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ATH 网关对接示例客户端 v0.1 —— 官方套件缺口的对接侧补齐
依据: github.com/ath-protocol/agent-trust-handshake-protocol (specification/0.1, schema/0.1)

定位: 官方仓 demo/ 为单机模拟演示(进程内对象交互, 无网络层, 无错误处理)。
本示例补齐「对接真实网关」所需的客户端侧处理:
  1. 全流程走真实 HTTP/JSON(发现 -> 注册 -> 九步握手 -> 授权 -> 确认 -> 令牌 -> 受保护访问 -> 吊销);
  2. 网关对接主流程的重点错误逐类翻译成接入方该做的动作, 重点两类:
     - 503 confirmation_channel_not_configured: 网关未配置用户确认通道(fail-closed, 设计内行为)。
       接入方应提示: 该网关当前无法完成用户确认, 联系服务方开通, 或改用预授权凭证路径(见下);
     - 403 confirm_proof_required: 确认凭证由服务方凭证通道按 request_id 动态提供。
       接入方应将 request_id 与 user_id 经服务方指定渠道申请, 取得凭证后重试确认;
  3. 预授权凭证替代路径(指引说明, 本示例未内置对应参数): 确认通道不可用时, 服务方可发放预授权凭证
     (pre_authorization + pre_issued_at, 有效期见网关配置), 授权请求带上即视为用户已同意。

用法:
  python3 examples/ath_gateway_client.py --base-url https://api.huodouai.com
  # 内置只读演示凭证(见 docs/演示接入指南.md), 全流程演示含确认环节的真实处理;
  # 自备凭证: --name <账号名> --registration-proof <注册凭证> [--confirm-secret <确认密钥>]
  # 自建网关全流程(含确认通道)加 --confirm-secret; 不加则演示 503/403 两条处理路径。

退出码: 0=流程走通(含按设计终止); 1=遇到未预期错误。
"""
import argparse, hashlib, hmac, json, secrets, sys, time, urllib.error, urllib.request


def http(base, method, path, body=None, token=None, timeout=10):
    """发请求并返回 (状态码, 响应对象)。网络异常返回 (None, {"_conn": str})。"""
    req = urllib.request.Request(base.rstrip("/") + path, method=method)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    data = json.dumps(body).encode() if body is not None else None
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, data=data, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {}
    except Exception as e:
        return None, {"_conn": str(e)}


def say(step, msg):
    print("[{}] {}".format(step, msg))


class GatewayClosed(Exception):
    """网关按设计关闭某通道(fail-closed)。携带 error/detail 与接入方指引。"""

    def __init__(self, status, error, detail, guidance):
        super().__init__(guidance)
        self.status, self.error, self.detail, self.guidance = status, error, detail, guidance


# ---------- 错误分类: 每类给接入方一条可执行指引 ----------
def classify_confirm(status, body):
    """确认环节错误分类。返回 guidance 字符串; 正常放行返回 None。"""
    error = body.get("error", "")
    if status == 503 and error == "confirmation_channel_not_configured":
        return ("网关未配置用户确认通道(fail-closed, 设计内行为)。两个选择: "
                "①联系服务方开通确认通道; ②改用预授权凭证路径——服务方发放 "
                "pre_authorization 凭证后, 授权请求带 pre_authorization + pre_issued_at 即视为用户已同意。")
    if status == 403 and error == "confirm_proof_required":
        return ("确认凭证由服务方凭证通道按 request_id 动态提供(三方权限交集: 用户同意这一票必须由"
                "用户侧凭证通道投出)。请将 request_id 与 user_id 经服务方指定渠道(如申请邮箱)提交, "
                "取得确认凭证后重试 /ath/auth/confirm。")
    if status == 401 and error == "request_expired":
        return ("授权请求已过期(默认 600 秒)。请重新走握手与授权请求, 再发确认。")
    return None


def classify_register(status, body):
    error = body.get("error", "")
    if status == 503 and error == "registration_closed":
        raise GatewayClosed(status, error, body.get("detail", ""),
                            "网关注册通道未配置(fail-closed)。请联系服务方获取注册凭证, 或使用服务方公布的演示凭证。")
    if status == 403 and error == "registration_proof_required":
        raise GatewayClosed(status, error, body.get("detail", ""),
                            "注册凭证不符。K2 口径: 注册凭证 = HMAC-SHA256(注册密钥, \"register:\" + 账号名 + \":\" + 注册时刻Unix秒), "
                            "时间窗内单次有效; 请核对账号名与凭证, 或向服务方申请。")
    return None


def run_flow(base, name, registration_proof, scopes, confirm_secret=None, user_id="demo-user"):
    """全流程对接演示。每步打印动作与结果; 网关按设计拒绝时给出指引而非报错中断。"""
    # 0. 发现文档
    st, disc = http(base, "GET", "/.well-known/ath.json")
    if st != 200:
        say("发现", "失败: HTTP {} {}".format(st, disc)); return 1
    say("发现", "ath_version={} gateway_id={} 注册端点={}".format(
        disc.get("ath_version"), disc.get("gateway_id"), disc.get("agent_registration_endpoint")))

    # 1. 注册(需注册凭证; 未配置通道的网关返回 503, 按指引处理)
    # K2 口径: 注册凭证覆盖 registered_at(Unix秒), 时间窗内单次有效
    reg_ts = int(time.time())
    st, reg = http(base, "POST", "/ath/agents/register",
                   {"name": name, "registration_proof": registration_proof,
                    "registered_at": reg_ts, "scopes": scopes})
    g = classify_register(st, reg)
    if g:
        say("注册", "网关按设计关闭: {}".format(g)); return 0
    if st != 200 or not reg.get("client_id"):
        say("注册", "未预期响应: HTTP {} {}".format(st, reg)); return 1
    client_id, client_secret = reg["client_id"], reg["client_secret"]
    did = reg.get("did", "")
    say("注册", "成功 client_id={} did={} (client_secret 仅本次返回, 接入方须妥善保存)".format(client_id, did))

    # 2-4. 九步握手: init -> verify
    nonce = secrets.token_hex(16)
    st, hs = http(base, "POST", "/ath/handshake/init", {"client_did": did, "nonce": nonce})
    if st != 200 or not hs.get("hs_id"):
        say("握手", "发起失败: HTTP {} {}".format(st, hs)); return 1
    hs_id, server_nonce = hs["hs_id"], hs["nonce"]
    say("握手", "发起成功 hs_id={} 服务端nonce已收到".format(hs_id))

    proof = hmac.new(client_secret.encode(), server_nonce.encode(), hashlib.sha256).hexdigest()
    st, ver = http(base, "POST", "/ath/handshake/verify",
                   {"hs_id": hs_id, "client_id": client_id, "proof": proof})
    if st != 200 or not ver.get("success"):
        say("握手", "身份证明失败: HTTP {} {}".format(st, ver)); return 1
    say("握手", "身份验证通过, 支持服务={}".format(ver.get("metadata", {}).get("scopes_supported")))

    # 5-6. 授权请求
    st, auth = http(base, "POST", "/ath/auth/request",
                    {"hs_id": hs_id, "client_id": client_id, "scopes": scopes, "user_id": user_id})
    if st != 200 or not auth.get("request_id"):
        say("授权", "请求失败: HTTP {} {}".format(st, auth)); return 1
    request_id = auth["request_id"]
    say("授权", "受理 request_id={} 待确认 scopes={}".format(request_id, auth.get("requested_scopes")))

    # 7-8. 用户确认: 两条设计内路径都在这里处理
    if confirm_secret:
        cproof = hmac.new(confirm_secret.encode(),
                          ("confirm:" + request_id + ":" + user_id).encode(), hashlib.sha256).hexdigest()
        st, conf = http(base, "POST", "/ath/auth/confirm",
                        {"request_id": request_id, "approved": True, "scopes": scopes, "confirmation_proof": cproof})
    else:
        st, conf = http(base, "POST", "/ath/auth/confirm", {"request_id": request_id, "approved": True})
    g = classify_confirm(st, conf)
    if g:
        say("确认", "按设计处理: {}".format(g)); return 0
    granted = conf.get("granted_scopes")
    if not granted:
        say("确认", "未通过: HTTP {} {}".format(st, conf)); return 1
    say("确认", "三方权限交集生效, 最终授予={}".format(granted))

    # 9. 令牌 + 受保护访问 + 吊销
    st, tok = http(base, "POST", "/ath/token", {"request_id": request_id})
    if st != 200 or not tok.get("access_token"):
        say("令牌", "颁发失败: HTTP {} {}".format(st, tok)); return 1
    token = tok["access_token"]
    say("令牌", "颁发成功 type={} expires_in={}s".format(tok.get("token_type"), tok.get("expires_in")))

    st, res = http(base, "GET", "/ath/protected/" + scopes[0], token=token)
    say("访问", "scope 内资源: HTTP {} {}".format(st, res if st != 200 else "ok"))
    st, _ = http(base, "POST", "/ath/token/revoke", {}, token=token)
    say("吊销", "受理: HTTP {}".format(st))
    st, res = http(base, "GET", "/ath/protected/" + scopes[0], token=token)
    say("复访", "吊销后再访问: HTTP {} (401=吊销生效)".format(st))
    return 0


def main():
    ap = argparse.ArgumentParser(description="ATH 网关对接示例客户端")
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--name", default="caict-eval-demo", help="注册账号名(默认内置只读演示账号)")
    ap.add_argument("--registration-proof",
                    default="8bc722ea2faf0f7533eb5fbc2dda1efaad8d2c3d959a4c41037dd33c3237c3a4")
    ap.add_argument("--confirm-secret", default="", help="确认密钥(自建网关全流程用; 不加则演示确认环节设计内处理)")
    ap.add_argument("--scopes", default="a2a:discover")
    args = ap.parse_args()
    scopes = [s.strip() for s in args.scopes.split(",") if s.strip()]
    try:
        sys.exit(run_flow(args.base_url, args.name, args.registration_proof, scopes, args.confirm_secret or None))
    except GatewayClosed as e:
        say("终止", str(e))
        sys.exit(0)


if __name__ == "__main__":
    main()
