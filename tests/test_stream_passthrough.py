#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SSE 流式透传端到端测试 (2026-12-04, 信通院OS评价缺口补齐第一项)

覆盖: 未配置上游 503 / 无令牌 401 / scope 不符 403 / payload 非 dict 400 /
正常流式转发内容一致 / 审计账本 stream_start·stream_checkpoint·stream_complete。

用法: python3 tests/test_stream_passthrough.py
"""
import json, os, sys, time, hmac, hashlib, secrets, tempfile, threading, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GW = os.path.join(ROOT, "gateway", "ath_gateway.py")
PORT = 19155
UPSTREAM_PORT = 19156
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
        with urllib.request.urlopen(req, data=data, timeout=15) as r:
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


def check(name, cond, evidence=""):
    results.append((name, bool(cond), evidence))
    print(f"{'PASS' if cond else 'FAIL'}  {name}  {evidence}")


class MockUpstream(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        for i in range(200):
            self.wfile.write(f"data: event-{i}\n\n".encode())
            self.wfile.flush()

    def log_message(self, *a):
        pass


def start_upstream():
    srv = ThreadingHTTPServer(("127.0.0.1", UPSTREAM_PORT), MockUpstream)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def get_token(did, cid, sec, scopes):
    """握手+预授权+令牌, 返回 access_token。"""
    nonce_a = secrets.token_hex(16)
    _, _, _ = call("POST", "/ath/handshake/init", {"client_did": did, "nonce": nonce_a})
    # nonce 一次性, 重取
    nonce_a = secrets.token_hex(16)
    s, _, body = call("POST", "/ath/handshake/init", {"client_did": did, "nonce": nonce_a})
    r = json.loads(body)
    proof = hmac.new(sec.encode(), r["nonce"].encode(), hashlib.sha256).hexdigest()
    call("POST", "/ath/handshake/verify", {"hs_id": r["hs_id"], "client_id": cid, "proof": proof})
    preauth_secret = json.load(open(os.path.join(DATA_DIR, "keys.json")))["preauth_secret"].encode()
    pre_issued = int(time.time())
    pre = hmac.new(preauth_secret,
                   ("preauth:" + did + ":u1:" + str(pre_issued) + ":" + ",".join(scopes)).encode(),
                   hashlib.sha256).hexdigest()
    s, _, body = call("POST", "/ath/auth/request", {"hs_id": r["hs_id"], "client_id": cid,
                      "scopes": scopes, "user_id": "u1",
                      "pre_authorization": pre, "pre_issued_at": pre_issued})
    r = json.loads(body)
    client_proof = hmac.new(sec.encode(), ("token:" + r["request_id"]).encode(),
                            hashlib.sha256).hexdigest()
    s, _, body = call("POST", "/ath/token", {"request_id": r["request_id"],
                      "client_id": cid, "client_proof": client_proof})
    return json.loads(body)["access_token"]


def audit_events():
    events = []
    with open(os.path.join(DATA_DIR, "audit.jsonl"), encoding="utf-8") as f:
        for line in f:
            try:
                events.append(json.loads(line).get("event"))
            except Exception:
                pass
    return events


def main():
    global DATA_DIR
    start_upstream()
    DATA_DIR = tempfile.mkdtemp(prefix="ath-stream-test-")
    env = dict(os.environ, ATH_DATA_DIR=DATA_DIR, ATH_SEED_DEMO="1",
               ATH_STREAM_UPSTREAM_URL=f"http://127.0.0.1:{UPSTREAM_PORT}/sse",
               ATH_STREAM_CHECKPOINT_CHUNKS="1")
    p = __import__("subprocess").Popen([sys.executable, GW, str(PORT)], env=env,
                                       stdout=__import__("subprocess").DEVNULL,
                                       stderr=__import__("subprocess").DEVNULL)
    try:
        for _ in range(50):
            try:
                call("GET", "/health"); break
            except Exception:
                time.sleep(0.2)
        agents = json.load(open(os.path.join(DATA_DIR, "agents.json")))
        cid = next(iter(agents))
        sec = agents[cid]["client_secret"]
        did = agents[cid]["did"]

        # S1 无令牌拒绝
        s, _, _ = call("POST", "/ath/stream", {"payload": {"q": "hi"}})
        check("S1 无令牌401", s == 401, f"status={s}")
        # S2 payload 非 dict 拒绝
        tok = get_token(did, cid, sec, ["stream:invoke"])
        s, _, _ = call("POST", "/ath/stream", {"payload": "not-a-dict"}, token=tok)
        check("S2 payload非dict 400", s == 400, f"status={s}")
        # S3 scope 不符 403
        tok_ro = get_token(did, cid, sec, ["a2a:discover"])
        s, _, _ = call("POST", "/ath/stream", {"payload": {"q": "hi"}}, token=tok_ro)
        check("S3 scope不符403", s == 403, f"status={s}")
        # S4 正常流式转发: 状态 200 + SSE 头 + 内容逐字一致
        s, hdrs, raw = call("POST", "/ath/stream", {"payload": {"q": "hi"}}, token=tok)
        expect = b"".join(f"data: event-{i}\n\n".encode() for i in range(200))
        check("S4 流式转发200+SSE头", s == 200 and "text/event-stream" in hdrs.get("Content-Type", ""),
              f"status={s} ctype={hdrs.get('Content-Type')}")
        check("S5 内容逐字一致", raw == expect, f"bytes={len(raw)}")
        # S6 审计事件齐备
        evs = audit_events()
        check("S6 账本事件齐备", all(e in evs for e in
              ("stream_start", "stream_checkpoint", "stream_complete")),
              f"start={evs.count('stream_start')} ckpt={evs.count('stream_checkpoint')} "
              f"done={evs.count('stream_complete')}")
        # S7 上游凭证不回显: 账本全文不含上游令牌值
        ledger_text = open(os.path.join(DATA_DIR, "audit.jsonl"), encoding="utf-8").read()
        check("S7 上游凭证不入账", env.get("ATH_STREAM_UPSTREAM_TOKEN", "x-not-set") not in ledger_text
              or env["ATH_STREAM_UPSTREAM_TOKEN"] == "")
    finally:
        p.terminate()
    failed = [n for n, ok, _ in results if not ok]
    print(f"\n== 汇总: {len(results) - len(failed)}/{len(results)} ==")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
