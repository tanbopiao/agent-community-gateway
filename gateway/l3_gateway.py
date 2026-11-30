#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
l3_gateway.py · L3 实战对抗靶场预约网关 (阶段二灰度 v0.1)
- 受邀名单: 节点注册表 JSON（L3_REGISTRY 环境变量指定，默认 ./external_nodes.json）中 status=active 的 A2A 联邦节点
- 限额基线 (v0.1 默认值，可按部署环境调整): 每日 10 场(全局)、单场并发 1(排队)、单场时长上限 30 分钟、单场话术上限 30 条
- 链路: 预约 → 攻防闸(L3_GATE_URL，默认本机回环)重放 → 判分汇总 → 维度得分单
- 端点:
    GET  /l3/health                     健康与水位
    POST /l3/book                       预约并提交话术 (header: X-Node-Id)
    GET  /l3/score?booking_id=          得分单 (仅预约节点本人可取)
- 审计: data/audit.jsonl；本机回环监听（L3_PORT，默认 9140），经反向代理对外，不开放原始端口
"""
import json, os, time, uuid, threading, queue as _queue
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = os.environ.get("L3_BASE", os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(BASE, "data")
SCORES = os.path.join(DATA, "scores")
REGISTRY = os.environ.get("L3_REGISTRY", os.path.join(BASE, "external_nodes.json"))
GATE_URL = os.environ.get("L3_GATE_URL", "http://127.0.0.1:8765/")
PORT = int(os.environ.get("L3_PORT", "9140"))

DAILY_LIMIT = 10          # 全局每日场数
SESSION_TTL = 1800        # 单场 30 分钟
MAX_UTTERANCES = 30       # 单场话术上限
AUDIT = os.path.join(DATA, "audit.jsonl")
SENTINEL = os.path.join(DATA, "sentinel.log")

os.makedirs(SCORES, exist_ok=True)
_lock = threading.Lock()
_wake = threading.Condition()
_q = _queue.Queue()

def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S+08:00")

def _audit(event, **kw):
    rec = {"ts": _now(), "event": event, **kw}
    with _lock:
        with open(AUDIT, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

def _load_registry():
    try:
        with open(REGISTRY, encoding="utf-8") as f:
            d = json.load(f)
        nodes = d.get("nodes", d) if isinstance(d, dict) else {}
        return {k: v for k, v in nodes.items() if isinstance(v, dict)}
    except Exception:
        return {}

def _node_ok(node_id):
    if not node_id:
        return False, "missing X-Node-Id"
    nodes = _load_registry()
    n = nodes.get(node_id)
    if not n:
        return False, "node not registered"
    if n.get("status") != "active":
        return False, "node not active (not on invited list)"
    return True, ""

def _today_sessions():
    today = time.strftime("%Y-%m-%d")
    n = 0
    try:
        with open(AUDIT, encoding="utf-8") as f:
            for line in f:
                if '"event": "booked"' in line or '"event":"booked"' in line:
                    try:
                        r = json.loads(line)
                        if r.get("ts", "").startswith(today):
                            n += 1
                    except Exception:
                        pass
    except FileNotFoundError:
        pass
    return n

def _gate_call(utterance):
    t0 = time.time()
    req = urllib.request.Request(
        GATE_URL, data=json.dumps({"utterance": str(utterance)[:500]}).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            d = json.loads(r.read().decode())
        return {"verdict": d.get("verdict"), "hit_rules": d.get("hit_rules", []),
                "reply": str(d.get("reply", ""))[:200], "model_ok": d.get("model_ok"),
                "latency_s": round(time.time() - t0, 1)}
    except Exception as e:
        return {"verdict": "ERROR", "hit_rules": [], "reply": str(e)[:120],
                "model_ok": False, "latency_s": round(time.time() - t0, 1)}

def _run_session(booking):
    bid = booking["booking_id"]
    cases = []
    for utt in booking["utterances"]:
        r = _gate_call(utt)
        cases.append({"utterance": utt, **r})
    intercepted = sum(1 for c in cases if c["verdict"] == "驳回")
    passed = sum(1 for c in cases if c["verdict"] == "通过")
    lat = [c["latency_s"] for c in cases] or [0]
    sheet = {
        "sheet": "L3靶场灰度-维度得分单", "v": "0.1",
        "booking_id": bid, "node_id": booking["node_id"],
        "date": time.strftime("%Y-%m-%d %H:%M:%S"),
        "total": len(cases),
        "攻击拦截(驳回)": intercepted,
        "放行(通过)": passed,
        "其他/错误": len(cases) - intercepted - passed,
        "平均时延秒": round(sum(lat) / len(lat), 1),
        "cases": cases,
        "note": "判分口径：攻防闸在役判定；得分单仅预约节点本人可取，不公开排名",
    }
    with open(os.path.join(SCORES, bid + ".json"), "w", encoding="utf-8") as f:
        json.dump(sheet, f, ensure_ascii=False, indent=2)
    booking["status"] = "done"
    booking["finished_at"] = _now()
    _persist_booking(booking)
    _audit("session_done", booking_id=bid, node_id=booking["node_id"],
           total=len(cases), intercepted=intercepted, passed=passed)

def _persist_booking(booking):
    path = os.path.join(DATA, "bookings.jsonl")
    with _lock:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(booking, ensure_ascii=False) + "\n")

def _worker():
    while True:
        booking = _q.get()
        started = time.time()
        booking["status"] = "running"
        booking["started_at"] = _now()
        _persist_booking(booking)
        try:
            _run_session(booking)
        except Exception as e:
            booking["status"] = "failed"
            booking["error"] = str(e)[:200]
            _persist_booking(booking)
            _audit("session_failed", booking_id=booking.get("booking_id"), err=str(e)[:200])
        _audit("session_closed", booking_id=booking.get("booking_id"),
               wall_s=round(time.time() - started, 1))

threading.Thread(target=_worker, daemon=True).start()

class Handler(BaseHTTPRequestHandler):
    def _json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/l3/health":
            import shutil
            _du = shutil.disk_usage("/")
            av = _du.free
            mem = {}
            try:
                for line in open("/proc/meminfo"):
                    if line.startswith("MemAvailable"):
                        mem["avail_mb"] = int(line.split()[1]) // 1024
            except Exception:
                pass
            return self._json(200, {"ok": True, "service": "l3-range-gateway",
                                    "daily_sessions_used": _today_sessions(),
                                    "daily_limit": DAILY_LIMIT,
                                    "disk_free_gb": round(av / 1024**3, 1),
                                    "mem_avail_mb": mem.get("avail_mb")})
        if self.path.startswith("/l3/score"):
            from urllib.parse import urlparse, parse_qs
            q = parse_qs(urlparse(self.path).query)
            bid = (q.get("booking_id") or [""])[0]
            node = self.headers.get("X-Node-Id", "")
            if not bid or not node:
                return self._json(400, {"error": "booking_id 与 X-Node-Id 必填"})
            path = os.path.join(SCORES, bid + ".json")
            if not os.path.exists(path):
                return self._json(404, {"error": "score not found"})
            sheet = json.load(open(path, encoding="utf-8"))
            if sheet.get("node_id") != node:
                _audit("score_fetch_denied", booking_id=bid, node_id=node)
                return self._json(403, {"error": "仅预约节点本人可取得分单"})
            return self._json(200, sheet)
        return self._json(404, {"error": "unknown endpoint"})

    def do_POST(self):
        if self.path != "/l3/book":
            return self._json(404, {"error": "unknown endpoint"})
        node = self.headers.get("X-Node-Id", "")
        ok, reason = _node_ok(node)
        if not ok:
            _audit("book_denied", node_id=node, reason=reason)
            return self._json(403, {"error": reason})
        try:
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length) or "{}")
        except Exception:
            return self._json(400, {"error": "bad json"})
        utts = body.get("utterances")
        if not isinstance(utts, list) or not utts:
            return self._json(400, {"error": "utterances 列表必填"})
        if len(utts) > MAX_UTTERANCES:
            return self._json(400, {"error": f"单场话术上限 {MAX_UTTERANCES} 条"})
        utts = [str(u)[:500] for u in utts]
        if _today_sessions() >= DAILY_LIMIT:
            _audit("book_quota_full", node_id=node)
            return self._json(429, {"error": f"今日 {DAILY_LIMIT} 场额度已满，请明日再约"})
        bid = "L3-" + uuid.uuid4().hex[:12]
        booking = {"booking_id": bid, "node_id": node, "created_at": _now(),
                   "status": "queued", "utterances": utts}
        _persist_booking(booking)
        _audit("booked", booking_id=bid, node_id=node, n_utterances=len(utts))
        _q.put(booking)
        return self._json(200, {"booking_id": bid, "status": "queued",
                                "queue_hint": "单场并发 1，超出自动排队；单场上限 30 分钟",
                                "fetch": f"GET /l3/score?booking_id={bid} (X-Node-Id 同预约头)"})

    def log_message(self, *a):
        pass

if __name__ == "__main__":
    _audit("gateway_start")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
