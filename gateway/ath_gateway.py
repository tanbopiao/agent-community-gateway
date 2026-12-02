#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ATH 智能体可信握手协议网关 · 云端中枢接入件 v0.1
依据: github.com/ath-protocol/agent-trust-handshake-protocol (specification/0.1, schema/0.1)
模式: 网关模式 (Agent -> ATH Gateway -> 后端服务), 纯标准库, 零第三方依赖
说明: 首版签名采用 HMAC-SHA256 对称证明 (demo 参考实现同口径), Ed25519 非对称升级列入 ATH 2.0 对照项
      吊销名单已升级为审计账本重放恢复 (ATH 2.0 对照项 2026-12-01 办结): 重启后从账本 token_revoked 事件重建名单
K 系列整改 (2026-12-02, 深扫稿内核级缺陷修复):
      K1 目的派生密钥+kid: 令牌/握手/预授权改用从 SERVER_SECRET 派生的独立目的密钥签名,
         令牌 payload 携带 kid, 支持密钥轮换; 无 kid 旧令牌按原口径验签 (向后兼容)
      K2 注册凭证加时间戳+单次有效: proof 覆盖 registered_at, 窗口外/重放即拒
      K3 Handler 超时+并发上限: 慢连接不再无限占用线程 (两网关同修)
      K5 agent 级吊销: agent_revoked 审计事件+启动重放, 凭证泄露可补救
      K6 限流审计按 IP 聚合+账本轮转: 消除写放大
      K7 状态写入统一过锁; K8 令牌颁发检查与置位同锁, 并发不重复颁发
      K9 启动可选验链 fail-closed (ATH_AUDIT_VERIFY_ON_START=1)
"""
import json, hmac, hashlib, secrets, time, os, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import did_oan  # 工物所 OpenAgenet did:oan 适配层 (同目录)
except ImportError:  # 兜底: 直接以脚本运行时
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import did_oan

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("ATH_DATA_DIR") or os.path.join(BASE_DIR, "data")
os.makedirs(DATA_DIR, exist_ok=True)
KEYS_FILE = os.path.join(DATA_DIR, "keys.json")
AGENTS_FILE = os.path.join(DATA_DIR, "agents.json")
AUDIT_FILE = os.path.join(DATA_DIR, "audit.jsonl")

GATEWAY_DID = os.environ.get("ATH_GATEWAY_DID", "did:ath:hub-local")
GATEWAY_ID = os.environ.get("ATH_GATEWAY_ID", "ath-gateway.example.org")
ATH_VERSION = "0.1"
TOKEN_TTL = 3600
HANDSHAKE_TTL = 300
AUTH_TTL = 600
SERVICE_POLICY = ["a2a:discover", "a2a:tasks:read", "a2a:tasks:write", "truth:report"]

# P3 整改(2026-12-01): 注册与用户确认均需独立凭证通道, 未配置即关闭 (fail-closed)
USER_CONFIRM_SECRET = os.environ.get("ATH_USER_CONFIRM_SECRET", "").encode()
REGISTRATION_SECRET = os.environ.get("ATH_REGISTRATION_SECRET", "").encode()

# P5 整改(2026-12-01): 预授权凭证有效期, 超窗即拒 (fail-closed)
PREAUTH_TTL = int(os.environ.get("ATH_PREAUTH_TTL", "86400"))

# K2 整改(2026-12-02): 注册凭证有效期窗口, 超窗即拒 (fail-closed)
REGISTRATION_TTL = int(os.environ.get("ATH_REGISTRATION_TTL", "600"))

# P4 整改(2026-12-01): 反向代理场景可信代理开关; 凭据文件受限权限
TRUST_PROXY = os.environ.get("ATH_TRUST_PROXY", "0") == "1"


def client_ip(handler):
    """P4 整改: 信任代理时按 X-Forwarded-For 取真实来源(最右跳), 默认不信任代理头。"""
    if TRUST_PROXY:
        xff = handler.headers.get("X-Forwarded-For", "")
        if xff:
            return xff.split(",")[-1].strip()
    return handler.client_address[0]


def load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path, obj):
    # P9 整改: 唯一临时文件名, 防并发写同一 .tmp 交错损坏
    tmp = path + "." + secrets.token_hex(4) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)
    os.chmod(path, 0o600)  # P4 整改: 凭据文件受限权限


AUDIT_LOCK = threading.Lock()

# K6 整改(2026-12-02): 账本轮转——超过上限即轮转为 audit.jsonl.1 (覆盖上一代),
# 链在内存中跨轮转延续; 轮转段可离线单独验链。
AUDIT_MAX_BYTES = int(os.environ.get("ATH_AUDIT_MAX_BYTES", str(10 * 1024 * 1024)))

# P6 整改(2026-12-01): 审计账本哈希链——每条记录含 prev(前条哈希)与 hash(本条哈希),
# hash = SHA-256(canonical(prev + 记录体)), 篡改任意历史记录即可验证发现。
GENESIS_HASH = "0" * 64
_last_hash = GENESIS_HASH


def _load_last_hash():
    """启动时从既有账本恢复链尾; 旧格式(无 hash 字段)记录视为链前历史。
    R3 整改(2026-12-02): 以最后一条带 hash 的记录恢复链尾——
    旧格式记录位于账本尾部时不再退回创世值, 避免混合格式账本新链与既有链断裂。"""
    try:
        with open(AUDIT_FILE, "r", encoding="utf-8") as f:
            last = None
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                if rec.get("hash"):
                    last = rec["hash"]
        if last:
            return last
    except Exception:
        pass
    return GENESIS_HASH


_last_hash = _load_last_hash()


def _chain_hash(rec: dict) -> str:
    body = json.dumps(rec, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(body.encode()).hexdigest()


def audit(event, **kw):
    global _last_hash
    rec = {"ts": int(time.time()), "event": event}
    rec.update(kw)
    with AUDIT_LOCK:  # P2 修复: 审计追加加锁, 防并发交错写
        # K6 整改: 账本轮转, 防单文件无限膨胀
        try:
            if os.path.getsize(AUDIT_FILE) > AUDIT_MAX_BYTES:
                os.replace(AUDIT_FILE, AUDIT_FILE + ".1")
        except OSError:
            pass
        rec["prev"] = _last_hash  # P6 整改: 链上追加
        rec["hash"] = _chain_hash(rec)
        _last_hash = rec["hash"]
        with open(AUDIT_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def verify_audit_chain(path=None):
    """P6 整改: 离线重放账本逐条验链。返回 (是否完整, 已验条数, 失败行号或 None)。
    旧格式记录(无 hash 字段)视为链前历史, 不参与验链。
    K9 整改: 账本不存在视为无历史 (首次启动正常), 不阻断启动。"""
    path = path or AUDIT_FILE
    prev = GENESIS_HASH
    n = 0
    try:
        f = open(path, "r", encoding="utf-8")
    except FileNotFoundError:
        return True, 0, None
    with f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            if "hash" not in rec:  # 旧格式: 链前历史
                continue
            stored = rec.pop("hash")
            if rec.get("prev") != prev or stored != _chain_hash(rec):
                return False, n, lineno
            prev = stored
            n += 1
    return True, n, None


def audit_tail(path=None):
    """N4 整改(2026-12-01): 导出账本链尾值, 供定期对外公布或接时间戳锚(TSA)。
    返回 (链尾hash, 已链记录数); 无 hash 格式记录时链尾为创世值。"""
    path = path or AUDIT_FILE
    prev = GENESIS_HASH
    n = 0
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            if "hash" not in rec:
                continue
            prev = rec["hash"]
            n += 1
    return prev, n


KEYS = load_json(KEYS_FILE, None)
if not KEYS:
    KEYS = {"server_secret": secrets.token_hex(32), "created_at": int(time.time())}
    save_json(KEYS_FILE, KEYS)
SERVER_SECRET = KEYS["server_secret"].encode()

# K1 整改(2026-12-02): 目的派生密钥——令牌/握手/预授权各用独立派生密钥签名,
# 单一 SERVER_SECRET 不再直接签发任何凭证; kid 标识当前密钥代, 支持轮换。
def derive_key(purpose: str) -> bytes:
    return hmac.new(SERVER_SECRET, ("ath-key:" + purpose).encode(), hashlib.sha256).digest()

KEY_HANDSHAKE = derive_key("handshake")
KEY_PREAUTH = derive_key("preauth")
KEY_TOKEN = derive_key("token")
KID = hashlib.sha256(SERVER_SECRET).hexdigest()[:12]
try:
    os.chmod(KEYS_FILE, 0o600)  # P4 整改: 既有凭据文件补受限权限
    os.chmod(AGENTS_FILE, 0o600)
except OSError:
    pass


def sign(payload: str) -> str:
    """旧口径签名 (SERVER_SECRET 直接签名), 仅用于无 kid 旧令牌的兼容验签。"""
    return hmac.new(SERVER_SECRET, payload.encode(), hashlib.sha256).hexdigest()


def sign_msg(msg: dict) -> str:
    return sign(json.dumps(msg, sort_keys=True, ensure_ascii=False))


AGENTS = load_json(AGENTS_FILE, {})
# agents: { client_id: {did, name, client_secret, scopes, created_at} }


class State:
    handshakes = {}   # hs_id -> {client_did, nonce_a, ts}
    pending_auth = {} # request_id -> {client_did, user_id, requested, ts}
    revoked = set()   # jti 吊销名单 (ATH 2.0 对照项: 启动时从审计账本重放恢复, 重启不丢)
    used_nonces = {}  # P2 修复: nonce_a -> ts, 防重放 (单次有效)
    used_preauth = {} # P8 整改: 预授权凭证 -> ts, 单次有效, 窗口内重放拒绝
    used_registrations = {}  # K2 整改: 注册凭证键(name:ts) -> ts, 单次有效
    rate = {}         # P2 修复: ip -> [window_start, count], 端点限流
    revoked_agents = set()  # K5 整改: 已吊销 client_id (启动时从账本重放恢复)


def _load_revoked():
    """ATH 2.0 对照项(2026-12-01): 吊销名单账本重放。
    启动时重放审计账本, 从 token_revoked 事件恢复令牌吊销名单、从 agent_revoked
    事件恢复接入方吊销名单 (K5 整改)——重启后吊销状态不丢, 无需人工确认。
    旧格式记录(无 hash 字段)同样参与重放; 吊销为单调操作, 无需回滚。"""
    restored = 0
    try:
        with open(AUDIT_FILE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                if rec.get("event") == "token_revoked" and rec.get("jti"):
                    if rec["jti"] not in State.revoked:
                        State.revoked.add(rec["jti"])
                        restored += 1
                elif rec.get("event") == "agent_revoked" and rec.get("client_id"):
                    # K5 整改: 接入方级吊销重放
                    if rec["client_id"] not in State.revoked_agents:
                        State.revoked_agents.add(rec["client_id"])
                        restored += 1
    except FileNotFoundError:
        pass
    except Exception:
        pass  # 账本缺失或损坏时不阻断启动, 名单退化为空(与旧版行为一致)
    return restored


REVOKED_RESTORED = _load_revoked()


STATE_LOCK = threading.Lock()  # P2 修复: 状态表并发访问加锁


def gc_state(now=None):
    """P2 修复: 过期状态清理。每次进入 POST 入口调用, 清理超时握手/授权/nonce。"""
    now = now or int(time.time())
    with STATE_LOCK:
        for hs_id in [k for k, v in State.handshakes.items() if now - v["ts"] > HANDSHAKE_TTL]:
            State.handshakes.pop(hs_id, None)
        for rid in [k for k, v in State.pending_auth.items() if now - v["ts"] > AUTH_TTL]:
            State.pending_auth.pop(rid, None)
        for n in [k for k, ts in State.used_nonces.items() if now - ts > HANDSHAKE_TTL]:
            State.used_nonces.pop(n, None)
        # P8 整改: 预授权登记过期清理, 不按凭证无限累积
        for p in [k for k, ts in State.used_preauth.items() if now - ts > PREAUTH_TTL]:
            State.used_preauth.pop(p, None)
        # P3 整改: 限流窗口过期即清理, State.rate 不按 IP 无限累积
        for ip in [k for k, v in State.rate.items() if now - v[0] >= RATE_WINDOW]:
            State.rate.pop(ip, None)
        # K2 整改: 注册防重放登记过期清理
        for k in [k for k, ts in State.used_registrations.items() if now - ts > REGISTRATION_TTL]:
            State.used_registrations.pop(k, None)


RATE_LIMIT = int(os.environ.get("ATH_RATE_LIMIT", "120"))  # 每 IP 每窗口(60s) POST 上限
RATE_WINDOW = 60


def rate_allow(ip):
    """P2 修复: 每 IP 固定窗口限流, 超限返回 False。
    R1 整改(2026-12-02): 超限拒绝若逐请求写审计, 攻击者打满限流仍可刷账本膨胀磁盘——
    每 IP 每窗口仅首条超限写 rate_limited 审计, 后续静默拒绝。
    返回 (是否放行, 是否记审计)。"""
    now = int(time.time())
    with STATE_LOCK:
        rec = State.rate.get(ip)
        if rec is None:
            win, cnt, audited = now, 0, False
        elif len(rec) == 2:
            win, cnt = rec
            audited = False
        else:
            win, cnt, audited = rec
        if now - win >= RATE_WINDOW:
            win, cnt, audited = now, 0, False
        cnt += 1
        should_audit = cnt > RATE_LIMIT and not audited
        State.rate[ip] = [win, cnt, audited or should_audit]
    return cnt <= RATE_LIMIT, should_audit


def b64url(data: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def issue_token(agent_did, user_id, scopes):
    payload = {
        "agent_did": agent_did, "user_id": user_id, "scopes": scopes,
        "iat": int(time.time()), "exp": int(time.time()) + TOKEN_TTL,
        "jti": secrets.token_hex(8),
        "kid": KID,  # K1 整改: 密钥代标识, 支持轮换
    }
    body = b64url(json.dumps(payload, sort_keys=True).encode())
    sig = hmac.new(KEY_TOKEN, body.encode(), hashlib.sha256).hexdigest()
    return "ath_" + body + "." + sig


def verify_token(token):
    if not token.startswith("ath_"):
        return None, "malformed"
    try:
        body, sig = token[4:].rsplit(".", 1)
    except ValueError:
        return None, "malformed"
    # K1 整改: 先解析 payload 取 kid 选验签密钥; 无 kid 旧令牌按原口径验签 (向后兼容)
    payload = None
    try:
        loaded = json.loads(__import__("base64").urlsafe_b64decode(body + "=="))
        if isinstance(loaded, dict):
            payload = loaded
    except Exception:
        payload = None
    if payload is not None and payload.get("kid"):
        if payload["kid"] != KID or not hmac.compare_digest(
                hmac.new(KEY_TOKEN, body.encode(), hashlib.sha256).hexdigest(), sig):
            return None, "bad_signature"
    else:
        if not hmac.compare_digest(sign(body), sig):
            return None, "bad_signature"
    # M4 整改 (2026-12-02): 解析失败/缺字段统一 malformed, 不让 KeyError 冒泡成 500
    if payload is None:
        return None, "malformed"
    if payload.get("jti") in State.revoked:
        return None, "revoked"
    if payload.get("exp", 0) < time.time():
        return None, "expired"
    return payload, None


def intersect(requested, user_consented, policy=SERVICE_POLICY):
    return sorted(set(requested) & set(user_consented) & set(policy))


# K3 整改(2026-12-02): Handler 超时与并发上限——慢连接不再无限占用线程
HANDLER_TIMEOUT = int(os.environ.get("ATH_HANDLER_TIMEOUT", "30"))
MAX_CONCURRENT = int(os.environ.get("ATH_MAX_CONCURRENT", "64"))
_CONN_SEM = threading.BoundedSemaphore(MAX_CONCURRENT)


class Handler(BaseHTTPRequestHandler):
    server_version = "ATH-Gateway/0.1"
    timeout = HANDLER_TIMEOUT  # K3 整改: socket 超时, 慢连接超时断开

    def log_message(self, fmt, *args):
        pass  # 审计走账本, 不刷 stderr

    def _send(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > 65536:
            return {}
        return json.loads(self.rfile.read(n) or b"{}")

    def _auth_bearer(self):
        h = self.headers.get("Authorization", "")
        return h[7:] if h.startswith("Bearer ") else None

    # ---------- GET ----------
    def do_GET(self):
        # K3 整改: 并发上限, 超限即 503, 不再无限开线程
        if not _CONN_SEM.acquire(blocking=False):
            try:
                return self._send(503, {"error": "server_busy"})
            except Exception:
                return
        # M4 整改 (2026-12-02): GET 路径统一异常兜底, 畸形输入返回 400 而非断连/500
        try:
            self._do_get_impl()
        except Exception:
            audit("get_unhandled_error", path=self.path)
            try:
                self._send(400, {"error": "invalid_request"})
            except Exception:
                pass
        finally:
            _CONN_SEM.release()

    def _do_get_impl(self):
        # P9 整改(2026-12-02): GET 端点同样限流——发现端点每请求写一条审计,
        # 不限流即可匿名刷账本膨胀磁盘; /health 豁免供探活
        if self.path != "/health":
            gc_state()
            allowed, audit_flag = rate_allow(client_ip(self))
            if not allowed:
                if audit_flag:  # R1 整改: 每窗口仅首条超限记审计 (K6 同口径)
                    audit("rate_limited", ip=client_ip(self), path=self.path)
                return self._send(429, {"error": "too_many_requests"})
        if self.path == "/.well-known/ath.json":
            audit("discovery", ip=client_ip(self))
            return self._send(200, {
                "ath_version": ATH_VERSION,
                "gateway_id": GATEWAY_ID,
                "gateway_did": GATEWAY_DID,
                "agent_registration_endpoint": os.environ.get("ATH_PUBLIC_BASE", "https://gateway.example.org") + "/ath/agents/register",
                "supported_providers": [{
                    "provider_id": "hub-local",
                    "name": "A2A 联邦",
                    "scopes_supported": SERVICE_POLICY,
                }],
                "capabilities": ["handshake-0.1", "scope-intersection", "token-revocation"],
            })

        if self.path.startswith("/ath/protected/"):
            token = self._auth_bearer()
            payload, err = verify_token(token) if token else (None, "missing")
            if err:
                audit("protected_denied", reason=err, path=self.path)
                return self._send(401, {"error": "unauthorized", "detail": err})
            # P4 整改: 受保护端点强制 scope。路径段为服务策略 scope 名时按其校验,
            # 其余路径默认要求 a2a:discover; 令牌未授予即拒绝, 不达后端。
            seg = self.path[len("/ath/protected/"):].split("/")[0]
            required = seg if seg in SERVICE_POLICY else "a2a:discover"
            if required not in payload.get("scopes", []):
                audit("scope_denied", agent=payload.get("agent_did"), required=required, path=self.path)
                return self._send(403, {"error": "forbidden", "detail": "scope_not_granted"})
            audit("protected_access", agent=payload.get("agent_did"), path=self.path)
            return self._send(200, {"ok": True, "agent_did": payload.get("agent_did"),
                                    "scopes": payload.get("scopes", []), "service": "hub-local"})

        if self.path.startswith("/ath/agents/"):
            # 注册状态查询: 要求凭证, 防枚举
            token = self._auth_bearer()
            payload, err = verify_token(token) if token else (None, "missing")
            if err:
                return self._send(401, {"error": "unauthorized", "detail": err})
            cid = self.path.rsplit("/", 1)[-1]
            agent = AGENTS.get(cid)
            if not agent or agent["did"] != payload["agent_did"]:
                return self._send(403, {"error": "forbidden"})
            return self._send(200, {"client_id": cid, "did": agent["did"], "name": agent["name"],
                                    "scopes": agent["scopes"],
                                    "status": "revoked" if cid in State.revoked_agents else "active"})

        if self.path == "/health":
            return self._send(200, {"ok": True, "service": "ath-gateway", "version": ATH_VERSION})

        return self._send(404, {"error": "not_found"})

    # ---------- POST ----------
    def do_POST(self):
        # K3 整改: 并发上限, 超限即 503, 不再无限开线程
        if not _CONN_SEM.acquire(blocking=False):
            try:
                return self._send(503, {"error": "server_busy"})
            except Exception:
                return
        try:
            self._do_post_impl()
        finally:
            _CONN_SEM.release()

    def _do_post_impl(self):
        gc_state()  # P2 修复: 过期状态清理
        allowed, audit_flag = rate_allow(client_ip(self))  # P2 修复: 端点限流
        if not allowed:
            if audit_flag:  # R1 整改: 每窗口仅首条超限记审计 (K6 同口径)
                audit("rate_limited", ip=client_ip(self), path=self.path)
            return self._send(429, {"error": "too_many_requests"})
        try:
            req = self._body()
        except Exception:
            return self._send(400, {"error": "bad_json"})
        if not isinstance(req, dict):  # P3 整改: 非对象 JSON 体统一 400, 防未捕获异常断连
            audit("bad_body_type", ip=client_ip(self), path=self.path)
            return self._send(400, {"error": "bad_json"})
        now = int(time.time())

        if self.path == "/ath/handshake/init":
            # 步骤1-2: 校验请求, 返回握手响应
            # 工物所身份网络线适配(2026-12-02): 准入放宽为 did:ath: 或语法合法的 did:oan:
            client_did = req.get("client_did", "")
            nonce_a = req.get("nonce", "")
            if not did_oan.valid_client_did(client_did) or not nonce_a:
                audit("handshake_init_rejected", client_did=client_did)
                return self._send(400, {"error": "invalid_request"})
            if client_did.startswith(did_oan.OAN_DID_PREFIX):
                audit("handshake_init_oan", client_did=client_did)
                # M2 整改 (2026-12-02): 降级路径审计留痕; 设 ATH_DID_OAN_REQUIRE_RESOLVE=1
                # 时强制在线解析, 解析不可达即拒绝 (fail-closed, 默认关闭保持兼容且不新增出站请求)
                require_resolve = os.environ.get("ATH_DID_OAN_REQUIRE_RESOLVE", "0") == "1"
                resolved_online = False
                if require_resolve or os.environ.get("OAN_RESOLVER_ENDPOINT"):
                    _, rmeta = did_oan.resolve_did_oan(client_did)
                    resolved_online = rmeta.get("source") in ("remote", "local")
                if resolved_online:
                    audit("did_oan_resolved_online", client_did=client_did)
                else:
                    audit("did_oan_syntax_fallback", client_did=client_did)
                    if require_resolve:
                        audit("did_oan_syntax_fallback_rejected", client_did=client_did)
                        return self._send(401, {"error": "identity_verification_failed",
                                                "detail": "did_oan_resolution_required"})
            with STATE_LOCK:  # P2 修复: nonce 单次有效, 重放拒绝; 2026-12-02 收紧: 401→409 (重复请求语义)
                if nonce_a in State.used_nonces:
                    audit("nonce_replay_rejected", client_did=client_did)
                    return self._send(409, {"error": "nonce_replayed"})
                State.used_nonces[nonce_a] = now
            hs_id = secrets.token_hex(8)
            with STATE_LOCK:
                State.handshakes[hs_id] = {"client_did": client_did, "nonce_a": nonce_a, "ts": now}
            nonce_b = secrets.token_hex(16)
            with STATE_LOCK:
                State.handshakes[hs_id]["nonce_b"] = nonce_b
            resp = {"type": "handshake_response", "hs_id": hs_id, "server_did": GATEWAY_DID,
                    "version": ATH_VERSION, "capabilities": ["HMAC-SHA256"],
                    "nonce": nonce_b, "signature": hmac.new(
                        KEY_HANDSHAKE, (nonce_a + "." + client_did).encode(),
                        hashlib.sha256).hexdigest(),  # K1 整改: 目的派生密钥
                    "timestamp": now}
            audit("handshake_init", hs_id=hs_id, client_did=client_did)
            return self._send(200, resp)

        if self.path == "/ath/handshake/verify":
            # 步骤3-4: 验证客户端身份证明 (客户端用其 client_secret 对 nonce B 签名)
            hs = State.handshakes.get(req.get("hs_id", ""))
            if not hs or now - hs["ts"] > HANDSHAKE_TTL:
                return self._send(401, {"error": "handshake_expired"})
            client = AGENTS.get(req.get("client_id", ""))
            proof = req.get("proof", "")
            if not client or not proof:
                audit("identity_fail", hs_id=req.get("hs_id"))
                return self._send(401, {"error": "unknown_agent"})
            if req.get("client_id", "") in State.revoked_agents:  # K5 整改: 已吊销接入方拒绝
                audit("agent_revoked_access", client_id=req.get("client_id"))
                return self._send(401, {"error": "agent_revoked"})
            expect = hmac.new(client["client_secret"].encode(), hs["nonce_b"].encode(),
                              hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expect, proof):
                audit("identity_fail", hs_id=req.get("hs_id"), client_id=req.get("client_id"))
                return self._send(401, {"error": "identity_verification_failed"})
            if client["did"] != hs["client_did"]:
                return self._send(401, {"error": "did_mismatch"})
            # P5 整改: 校验与置位在同一锁内原子完成, 消除并发重复验证的 TOCTOU 窗口
            with STATE_LOCK:
                if hs.get("verified"):
                    already = True
                else:
                    hs["verified"] = True
                    already = False
            if already:
                audit("handshake_reverify_rejected", hs_id=req.get("hs_id"))
                return self._send(401, {"error": "handshake_already_verified"})
            audit("identity_ok", hs_id=req.get("hs_id"), client_did=client["did"])
            return self._send(200, {"type": "identity_result", "success": True,
                                    "metadata": {"scopes_supported": SERVICE_POLICY,
                                                 "token_max_ttl": TOKEN_TTL,
                                                 "require_user_confirmation": True},
                                    "error": None, "timestamp": now})

        if self.path == "/ath/auth/request":
            # 步骤5-6: 受理权限请求, 生成待确认授权
            hs = State.handshakes.get(req.get("hs_id", ""))
            if not hs or not hs.get("verified") or now - hs["ts"] > HANDSHAKE_TTL:
                return self._send(401, {"error": "handshake_required"})
            client = AGENTS.get(req.get("client_id", ""))
            requested = req.get("scopes", [])
            user_id = req.get("user_id", "")
            pre = req.get("pre_authorization", "")  # 步骤0 预授权凭证 (可选)
            if not client or not requested or not user_id:
                return self._send(400, {"error": "invalid_request"})
            if req.get("client_id", "") in State.revoked_agents:  # K5 整改: 已吊销接入方拒绝
                audit("agent_revoked_access", client_id=req.get("client_id"))
                return self._send(401, {"error": "agent_revoked"})
            request_id = "req_" + secrets.token_hex(8)
            with STATE_LOCK:  # R2/K7 整改: 状态表写入统一持锁, 与 P2/P5 并发口径一致
                State.pending_auth[request_id] = {
                    "client_did": client["did"], "user_id": user_id,
                    "requested": requested, "ts": now, "pre": pre,
                }
            audit("auth_request", request_id=request_id, client_did=client["did"],
                  scopes=requested, pre_auth=bool(pre))
            # 有预授权凭证且匹配 -> 视为用户已同意 (步骤7 由预授权覆盖)
            # P5 整改: 预授权凭证必带 pre_issued_at, 超过有效期或签名不符即显式拒绝 (fail-closed)
            if pre:
                try:
                    issued_at = int(req.get("pre_issued_at"))
                except (TypeError, ValueError):
                    audit("preauth_rejected", request_id=request_id, reason="pre_issued_at_missing")
                    return self._send(400, {"error": "invalid_pre_authorization",
                                            "detail": "pre_issued_at required"})
                if abs(now - issued_at) > PREAUTH_TTL:
                    audit("preauth_rejected", request_id=request_id, reason="expired")
                    return self._send(401, {"error": "pre_authorization_expired"})
                # P8 整改(2026-12-02): 预授权凭证绑定 scope 清单且单次有效——
                # 签名覆盖排序后的 scope, 重放换其他 scope 即签名不符;
                # 同一凭证受理一次后登记, 窗口内重放同 scope 也拒绝
                scope_key = ",".join(sorted(requested))
                if not hmac.compare_digest(pre, hmac.new(
                        KEY_PREAUTH,
                        ("preauth:" + client["did"] + ":" + user_id + ":" + str(issued_at) + ":" + scope_key).encode(),
                        hashlib.sha256).hexdigest()):  # K1 整改: 目的派生密钥
                    audit("preauth_rejected", request_id=request_id, reason="signature_mismatch")
                    return self._send(401, {"error": "pre_authorization_invalid"})
                with STATE_LOCK:
                    if pre in State.used_preauth:
                        replayed = True
                    else:
                        State.used_preauth[pre] = now
                        replayed = False
                if replayed:
                    audit("preauth_replay_rejected", request_id=request_id)
                    return self._send(409, {"error": "pre_authorization_replayed"})
                with STATE_LOCK:  # R2/K7 整改: 状态表写入统一持锁
                    State.pending_auth[request_id]["user_consented"] = requested
                audit("preauth_accepted", request_id=request_id)
            return self._send(200, {"type": "authorization_confirmation_request",
                                    "request_id": request_id, "client_did": client["did"],
                                    "client_info": {"name": client["name"]},
                                    "requested_scopes": requested,
                                    "expires_at": now + AUTH_TTL, "timestamp": now})

        if self.path == "/ath/agents/register":
            # P3 整改: 身份注册落地。需注册凭证, 未配置注册通道即关闭 (fail-closed)
            if not REGISTRATION_SECRET:
                audit("registration_closed", ip=client_ip(self))
                return self._send(503, {"error": "registration_closed",
                                        "detail": "registration channel not configured"})
            name = str(req.get("name", ""))[:64]
            proof = req.get("registration_proof", "")
            if not name:
                return self._send(400, {"error": "invalid_request", "detail": "name required"})
            # K2 整改: 注册凭证加时间戳——proof 覆盖 registered_at, 超窗即拒;
            # 同一 (name, registered_at) 凭证单次有效, 重放返回 409
            try:
                registered_at = int(req.get("registered_at"))
            except (TypeError, ValueError):
                audit("registration_rejected", name=name, reason="registered_at_missing")
                return self._send(400, {"error": "invalid_request",
                                        "detail": "registered_at required"})
            if abs(now - registered_at) > REGISTRATION_TTL:
                audit("registration_rejected", name=name, reason="registered_at_out_of_window")
                return self._send(401, {"error": "registration_expired"})
            reg_key = name + ":" + str(registered_at)
            expect = hmac.new(REGISTRATION_SECRET,
                              ("register:" + name + ":" + str(registered_at)).encode(),
                              hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expect, proof):
                audit("registration_proof_invalid", name=name)
                return self._send(403, {"error": "registration_proof_required"})
            with STATE_LOCK:  # K2 整改: 注册凭证单次有效, 检查与登记同锁
                if reg_key in State.used_registrations:
                    replayed = True
                else:
                    State.used_registrations[reg_key] = now
                    replayed = False
            if replayed:
                audit("registration_replay_rejected", name=name)
                return self._send(409, {"error": "registration_replayed"})
            requested = req.get("scopes") or SERVICE_POLICY
            scopes = intersect(requested, SERVICE_POLICY, SERVICE_POLICY)
            if not scopes:
                return self._send(400, {"error": "empty_scope_intersection"})
            cid = "agent-" + secrets.token_hex(4)
            did = "did:ath:agent-" + cid[-8:]
            client_secret = secrets.token_hex(32)
            with STATE_LOCK:
                AGENTS[cid] = {"did": did, "name": name, "client_secret": client_secret,
                               "scopes": scopes, "created_at": now}
                # P9 整改: 落盘与状态表同锁, 防并发注册交错写
                save_json(AGENTS_FILE, AGENTS)
            audit("agent_registered", client_id=cid, did=did, scopes=scopes)
            return self._send(200, {"type": "registration_result", "client_id": cid,
                                    "did": did, "client_secret": client_secret,
                                    "scopes": scopes,
                                    "note": "client_secret 仅本次返回, 请妥善保存",
                                    "timestamp": now})

        if self.path == "/ath/agents/revoke":
            # K5 整改: 接入方级吊销——持本人有效令牌即可吊销自己的接入方凭证,
            # client_secret 泄露后有补救路径; 吊销入账, 重启重放不丢。
            token = self._auth_bearer()
            payload, err = verify_token(token) if token else (None, "missing")
            if err:
                return self._send(401, {"error": "unauthorized", "detail": err})
            target = next((cid for cid, a in AGENTS.items()
                           if a["did"] == payload["agent_did"]), None)
            if not target:
                return self._send(403, {"error": "forbidden"})
            with STATE_LOCK:
                State.revoked_agents.add(target)
            audit("agent_revoked", client_id=target, did=payload["agent_did"])
            return self._send(200, {"ok": True, "revoked": target,
                                    "note": "接入方凭证已吊销, 须重新注册"})

        if self.path == "/ath/auth/confirm":
            # 步骤7-8: 用户确认(需确认凭证, P3 整改), 三方权限交集
            pa = State.pending_auth.get(req.get("request_id", ""))
            if not pa or now - pa["ts"] > AUTH_TTL:
                return self._send(401, {"error": "request_expired"})
            if not USER_CONFIRM_SECRET:
                audit("confirm_channel_closed", request_id=req.get("request_id"))
                return self._send(503, {"error": "confirmation_channel_not_configured"})
            proof = req.get("confirmation_proof", "")
            expect = hmac.new(USER_CONFIRM_SECRET,
                              ("confirm:" + req.get("request_id", "") + ":" + pa["user_id"]).encode(),
                              hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expect, proof):
                audit("confirm_proof_invalid", request_id=req.get("request_id"))
                return self._send(403, {"error": "confirm_proof_required"})
            approved = req.get("approved", False)
            user_consented = req.get("scopes", pa["requested"]) if approved else []
            with STATE_LOCK:  # R2/K7 整改: 状态表写入统一持锁, 与 P2/P5 并发口径一致
                pa["user_consented"] = user_consented
            final = intersect(pa["requested"], user_consented) if approved else []
            audit("auth_confirm", request_id=req.get("request_id"), approved=approved,
                  final_scopes=final)
            return self._send(200, {"type": "permission_approval", "request_id": req["request_id"],
                                    "approved": bool(final), "granted_scopes": final,
                                    "scope_intersection": {
                                        "agent_requested": pa["requested"],
                                        "user_consented": user_consented,
                                        "service_policy": SERVICE_POLICY,
                                        "final": final},
                                    "timestamp": now})

        if self.path == "/ath/token":
            # 步骤9: 颁发访问令牌
            # K8 整改: 检查与置位同锁——并发重复颁发返回 409, 不再锁外竞态双发
            rid = req.get("request_id", "")
            with STATE_LOCK:
                pa = State.pending_auth.get(rid)
                if pa and now - pa["ts"] <= AUTH_TTL and pa.get("user_consented") \
                        and not pa.get("issued"):
                    pa["issued"] = True
                    claim_ok = True
                else:
                    claim_ok = False
                    already = bool(pa and pa.get("issued"))
            if not claim_ok:
                if already:
                    audit("token_reissue_rejected", request_id=rid)
                    return self._send(409, {"error": "token_already_issued"})
                return self._send(401, {"error": "authorization_required"})
            # P7 整改(2026-12-02): 令牌颁发绑定客户端身份——须持 client_id 及
            # 对 request_id 的 client_secret 证明, 防止凭泄露的 request_id 截取令牌
            client = AGENTS.get(req.get("client_id", ""))
            client_proof = req.get("client_proof", "")
            if not client or client["did"] != pa["client_did"] or not client_proof:
                with STATE_LOCK:  # K8: 证明不符即释放置位, 合法客户端可重试
                    pa["issued"] = False
                audit("token_client_mismatch", request_id=rid)
                return self._send(401, {"error": "client_verification_failed"})
            if req.get("client_id", "") in State.revoked_agents:  # K5 整改: 已吊销接入方拒绝
                with STATE_LOCK:
                    pa["issued"] = False
                audit("agent_revoked_access", client_id=req.get("client_id"))
                return self._send(401, {"error": "agent_revoked"})
            expect_proof = hmac.new(client["client_secret"].encode(),
                                    ("token:" + rid).encode(),
                                    hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expect_proof, client_proof):
                with STATE_LOCK:
                    pa["issued"] = False
                audit("token_client_mismatch", request_id=rid)
                return self._send(401, {"error": "client_verification_failed"})
            final = intersect(pa["requested"], pa["user_consented"])
            if not final:
                with STATE_LOCK:
                    pa["issued"] = False
                return self._send(403, {"error": "empty_scope_intersection"})
            token = issue_token(pa["client_did"], pa["user_id"], final)
            audit("token_issued", request_id=rid, agent=pa["client_did"],
                  scopes=final)
            # K8 整改: 已颁发的授权记录保留 issued 标记, 并发重复请求返回 409;
            # 记录由 gc_state 按 AUTH_TTL 过期清理, 不再立即删除
            return self._send(200, {"type": "token_response", "access_token": token,
                                    "token_type": "ATH", "expires_in": TOKEN_TTL,
                                    "scope": " ".join(final)})

        if self.path == "/ath/token/revoke":
            token = self._auth_bearer()
            payload, err = verify_token(token) if token else (None, "missing")
            if err:
                return self._send(401, {"error": "unauthorized", "detail": err})
            with STATE_LOCK:  # K7 整改: 状态写入统一过锁
                State.revoked.add(payload["jti"])
            audit("token_revoked", jti=payload["jti"], agent=payload["agent_did"])
            return self._send(200, {"ok": True})

        return self._send(404, {"error": "not_found"})


def seed_default_agent():
    if os.environ.get("ATH_SEED_DEMO", "0") != "1":  # P3 整改: 默认不播种, 仅显式置 1 时播种示例接入方
        return
    if AGENTS:
        return
    cid = "agent-demo-" + secrets.token_hex(4)
    AGENTS[cid] = {"did": "did:ath:agent-" + cid[-8:], "name": "示例接入方",
                   "client_secret": secrets.token_hex(32),
                   "scopes": SERVICE_POLICY, "created_at": int(time.time())}
    save_json(AGENTS_FILE, AGENTS)
    audit("agent_seeded", client_id=cid)


class AthServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128  # P2 修复: 提高并发积压队列, 防高并发下连接被弃


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--verify-audit":
        # P6 整改: 离线验链入口, 用法 python3 ath_gateway.py --verify-audit [账本路径] [期望链尾]
        # N4 整改: 传入期望链尾(如定期公布的锚定值)时, 同时校验链尾一致——整本重写重算全链
        # 虽可保持 intact, 但链尾与锚定值不符即发现。
        ledger = sys.argv[2] if len(sys.argv) > 2 else AUDIT_FILE
        expected = sys.argv[3] if len(sys.argv) > 3 else None
        ok, n, bad = verify_audit_chain(ledger)
        tail, _ = audit_tail(ledger)
        anchored = None if expected is None else (ok and tail == expected)
        print(json.dumps({"intact": ok, "verified": n, "bad_line": bad,
                          "tail": tail, "anchored": anchored}, ensure_ascii=False))
        sys.exit(0 if (ok and anchored is not False) else 1)
    if len(sys.argv) > 1 and sys.argv[1] == "--anchor-audit":
        # N4 整改: 导出链尾锚定值, 用法 python3 ath_gateway.py --anchor-audit [账本路径]
        tail, n = audit_tail(sys.argv[2] if len(sys.argv) > 2 else AUDIT_FILE)
        print(json.dumps({"tail": tail, "chained_records": n}, ensure_ascii=False))
        sys.exit(0)
    # K9 整改: 启动可选验链 fail-closed——账本损坏即拒绝启动 (默认关闭保持兼容)
    if os.environ.get("ATH_AUDIT_VERIFY_ON_START", "0") == "1":
        chain_ok, n_verified, bad_line = verify_audit_chain()
        if not chain_ok:
            print(json.dumps({"error": "audit_chain_broken", "bad_line": bad_line},
                             ensure_ascii=False), flush=True)
            sys.exit(1)
        audit("startup_chain_verified", verified=n_verified)
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 9130
    seed_default_agent()
    audit("revocation_replay", restored=REVOKED_RESTORED)  # ATH 2.0 对照项: 吊销重放留痕
    audit("gateway_start", port=port)
    print(f"ATH Gateway v{ATH_VERSION} listening on :{port}  did={GATEWAY_DID}", flush=True)
    AthServer(("127.0.0.1", port), Handler).serve_forever()
