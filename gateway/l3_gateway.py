#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
l3_gateway.py · L3 实战对抗靶场预约网关 (阶段二灰度 v0.1)
- 受邀名单: 节点注册表 JSON（L3_REGISTRY 环境变量指定，默认 ./external_nodes.json）中 status=active 的 A2A 联邦节点
- 节点鉴权 (P5 整改): 凭证型签名——节点注册表须含 node_secret, 请求带 X-Node-Id/X-Node-Timestamp/X-Node-Signature
  (HMAC-SHA256(node_secret, node_id\\nts\\nMETHOD\\npath\\nbody)), 时间窗 ±300 秒
- 限额基线 (v0.1 默认值，可按部署环境调整): 每日 10 场(全局)、单场并发 1(排队)、单场时长上限 30 分钟、单场话术上限 30 条
- 链路: 预约 → 攻防闸(L3_GATE_URL，默认本机回环)重放 → 判分汇总 → 维度得分单
- 端点:
    GET  /l3/health                     健康与水位
    POST /l3/book                       预约并提交话术 (header: X-Node-Id)
    GET  /l3/score?booking_id=          得分单 (仅预约节点本人可取)
- 审计: data/audit.jsonl；本机回环监听（L3_PORT，默认 9140），经反向代理对外，不开放原始端口
"""
import json, os, re, time, uuid, threading, queue as _queue, hmac, hashlib
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Tuple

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
AUDIT_MAX_BYTES = 10 * 1024 * 1024  # A7 整改(2026-12-02, 深扫): L3 审计账本轮转上限
SENTINEL = os.path.join(DATA, "sentinel.log")

os.makedirs(SCORES, exist_ok=True)
_lock = threading.Lock()
_wake = threading.Condition()
_q = _queue.Queue()

def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S+08:00")

def _audit(event: str, **kw: Any) -> None:
    rec = {"ts": _now(), "event": event, **kw}
    with _lock:
        # A7 整改(2026-12-02, 深扫): 账本轮转, 防单文件无限膨胀 (与主网关 K6 同口径)
        try:
            if os.path.getsize(AUDIT) > AUDIT_MAX_BYTES:
                os.replace(AUDIT, AUDIT + ".1")
        except OSError:
            pass
        with open(AUDIT, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

def _load_registry() -> Dict[str, dict]:
    try:
        with open(REGISTRY, encoding="utf-8") as f:
            d = json.load(f)
        nodes = d.get("nodes", d) if isinstance(d, dict) else {}
        return {k: v for k, v in nodes.items() if isinstance(v, dict)}
    except Exception:
        return {}

SIGN_WINDOW = 300  # P5 整改: 节点签名时间窗(秒), 超窗拒绝防重放

# R4 整改(2026-12-02): 签名防重放登记——时间窗内同一 (node, sig) 只放行一次,
# 命中即拒绝; 超过 2×SIGN_WINDOW 的登记过期清理, 防内存膨胀。
_seen_sigs = {}      # (node_id, sig) -> first_seen_ts
_seen_lock = threading.Lock()

def _sig_replayed(node: str, sig: str) -> bool:
    now = time.time()
    with _seen_lock:
        for k, t0 in list(_seen_sigs.items()):
            if now - t0 > 2 * SIGN_WINDOW:
                del _seen_sigs[k]
        key = (node, sig)
        if key in _seen_sigs:
            return True
        _seen_sigs[key] = now
        return False

try:
    os.chmod(REGISTRY, 0o600)  # P5 整改: 注册表含节点密钥, 受限权限
except OSError:
    pass

def _node_auth(handler: BaseHTTPRequestHandler, body_bytes: bytes = b"") -> Tuple[bool, str]:
    """P5 整改: 节点鉴权从知识型(X-Node-Id)升级为凭证型——
    注册表节点须配置 node_secret, 请求携带 X-Node-Timestamp 与
    X-Node-Signature = HMAC-SHA256(node_secret, node_id\\nts\\nMETHOD\\npath\\nbody)。
    时间窗 ±SIGN_WINDOW 秒, 签名不符/超窗/未配置密钥一律拒绝 (fail-closed)。
    R4 整改(2026-12-02): 验签通过后做防重放登记——时间窗内同一 (node, sig)
    只放行一次, 重放返回 "signature replayed" (单次登记, 原子判定)。"""
    node = handler.headers.get("X-Node-Id", "")
    ts = handler.headers.get("X-Node-Timestamp", "")
    sig = handler.headers.get("X-Node-Signature", "")
    if not node:
        return False, "missing X-Node-Id"
    if not ts or not sig:
        return False, "missing node credentials (X-Node-Timestamp/X-Node-Signature)"
    try:
        ts_i = int(ts)
    except ValueError:
        return False, "bad X-Node-Timestamp"
    if abs(time.time() - ts_i) > SIGN_WINDOW:
        return False, "timestamp out of window"
    nodes = _load_registry()
    n = nodes.get(node)
    if not n:
        return False, "node not registered"
    if n.get("status") != "active":
        return False, "node not active (not on invited list)"
    secret = n.get("node_secret", "")
    if not secret:
        return False, "node secret not configured"
    msg = f"{node}\n{ts_i}\n{handler.command}\n{handler.path}\n".encode() + body_bytes
    expect = hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expect, sig):
        return False, "signature mismatch"
    if _sig_replayed(node, sig):  # R4 整改: 时间窗内签名重放拒绝
        return False, "signature replayed"
    return True, ""

def _today_sessions() -> int:
    today = time.strftime("%Y-%m-%d")
    n = 0
    # A7 整改(2026-12-02, 深扫): 轮转后上一代段 .1 同样参与每日限额统计, 防轮转绕过限额
    for seg in [AUDIT + ".1", AUDIT]:
        try:
            with open(seg, encoding="utf-8") as f:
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

def _gate_call(utterance: str) -> dict:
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

def _run_session(booking: dict) -> None:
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

def _persist_booking(booking: dict) -> None:
    path = os.path.join(DATA, "bookings.jsonl")
    with _lock:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(booking, ensure_ascii=False) + "\n")

def _worker() -> None:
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

# K3 整改(2026-12-02): Handler 超时与并发上限——慢连接不再无限占用线程 (与主网关同修)
L3_HANDLER_TIMEOUT = int(os.environ.get("L3_HANDLER_TIMEOUT", "30"))
L3_MAX_CONCURRENT = int(os.environ.get("L3_MAX_CONCURRENT", "64"))
_L3_CONN_SEM = threading.BoundedSemaphore(L3_MAX_CONCURRENT)

class Handler(BaseHTTPRequestHandler):
    timeout = L3_HANDLER_TIMEOUT  # K3 整改: socket 超时, 慢连接超时断开

    def _json(self, code: int, obj: dict) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        # K3 整改: 并发上限, 超限即 503
        if not _L3_CONN_SEM.acquire(blocking=False):
            try:
                return self._json(503, {"error": "server_busy"})
            except Exception:
                return
        try:
            return self._do_get_impl()
        finally:
            _L3_CONN_SEM.release()

    def _do_get_impl(self) -> None:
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
            ok, reason = _node_auth(self)  # P5 整改: 取分单同样须节点签名
            if not ok:
                _audit("score_fetch_denied", booking_id=bid, node_id=node, reason=reason)
                return self._json(403, {"error": reason})
            if not re.match(r"^[A-Za-z0-9-]+$", bid):  # P6 整改: booking_id 白名单, 阻断路径穿越探测
                return self._json(400, {"error": "booking_id 格式非法"})
            path = os.path.join(SCORES, bid + ".json")
            if not os.path.exists(path):
                return self._json(404, {"error": "score not found"})
            sheet = json.load(open(path, encoding="utf-8"))
            if sheet.get("node_id") != node:
                _audit("score_fetch_denied", booking_id=bid, node_id=node)
                return self._json(403, {"error": "仅预约节点本人可取得分单"})
            return self._json(200, sheet)
        return self._json(404, {"error": "unknown endpoint"})

    def do_POST(self) -> None:
        # K3 整改: 并发上限, 超限即 503
        if not _L3_CONN_SEM.acquire(blocking=False):
            try:
                return self._json(503, {"error": "server_busy"})
            except Exception:
                return
        try:
            return self._do_post_impl()
        finally:
            _L3_CONN_SEM.release()

    def _do_post_impl(self) -> None:
        if self.path != "/l3/book":
            return self._json(404, {"error": "unknown endpoint"})
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length > 65536:  # P6 整改: 请求体上限 64KB, 与主网关对齐
                return self._json(413, {"error": "request body too large"})
            body_bytes = self.rfile.read(length) or b"{}"
            body = json.loads(body_bytes)
        except Exception:
            return self._json(400, {"error": "bad json"})
        node = self.headers.get("X-Node-Id", "")
        ok, reason = _node_auth(self, body_bytes)  # P5 整改: 预约须节点签名, 覆盖请求体
        if not ok:
            _audit("book_denied", node_id=node, reason=reason)
            return self._json(403, {"error": reason})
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

    def log_message(self, *a: Any) -> None:
        pass

if __name__ == "__main__":
    _audit("gateway_start")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
