#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ATH 智能体可信握手协议网关 · 云端中枢接入件 v0.1
依据: github.com/ath-protocol/agent-trust-handshake-protocol (specification/0.1, schema/0.1)
模式: 网关模式 (Agent -> ATH Gateway -> 后端服务), 纯标准库, 零第三方依赖
说明: 首版签名采用 HMAC-SHA256 对称证明 (demo 参考实现同口径), Ed25519 非对称升级列入 ATH 2.0 对照项
      吊销名单已升级为审计账本重放恢复 (ATH 2.0 对照项 2026-12-01 办结): 重启后从账本 token_revoked 事件重建名单
"""
import json, hmac, hashlib, secrets, time, os, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote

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
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)
    os.chmod(path, 0o600)  # P4 整改: 凭据文件受限权限


AUDIT_LOCK = threading.Lock()

# P6 整改(2026-12-01): 审计账本哈希链——每条记录含 prev(前条哈希)与 hash(本条哈希),
# hash = SHA-256(canonical(prev + 记录体)), 篡改任意历史记录即可验证发现。
GENESIS_HASH = "0" * 64
_last_hash = GENESIS_HASH


def _load_last_hash():
    """启动时从既有账本末行恢复链尾; 旧格式(无 hash 字段)记录视为链前历史。"""
    try:
        with open(AUDIT_FILE, "r", encoding="utf-8") as f:
            last = None
            for line in f:
                line = line.strip()
                if line:
                    last = line
        if last:
            rec = json.loads(last)
            return rec.get("hash") or GENESIS_HASH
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
        rec["prev"] = _last_hash  # P6 整改: 链上追加
        rec["hash"] = _chain_hash(rec)
        _last_hash = rec["hash"]
        with open(AUDIT_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def verify_audit_chain(path=None):
    """P6 整改: 离线重放账本逐条验链。返回 (是否完整, 已验条数, 失败行号或 None)。
    旧格式记录(无 hash 字段)视为链前历史, 不参与验链。"""
    path = path or AUDIT_FILE
    prev = GENESIS_HASH
    n = 0
    with open(path, "r", encoding="utf-8") as f:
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
try:
    os.chmod(KEYS_FILE, 0o600)  # P4 整改: 既有凭据文件补受限权限
    os.chmod(AGENTS_FILE, 0o600)
except OSError:
    pass


def sign(payload: str) -> str:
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
    rate = {}         # P2 修复: ip -> [window_start, count], 端点限流


def _load_revoked():
    """ATH 2.0 对照项(2026-12-01): 吊销名单账本重放。
    启动时重放审计账本, 从 token_revoked 事件恢复吊销名单——重启后吊销状态不丢,
    无需人工确认。旧格式记录(无 hash 字段)同样参与重放; 吊销为单调操作, 无需回滚。"""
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
    except FileNotFoundError:
        pass
    except Exception:
        pass  # 账本缺失或损坏时不阻断启动, 名单退化为空(与旧版行为一致)
    return restored


REVOKED_RESTORED = _load_revoked()


STATE_LOCK = threading.Lock()  # P2 修复: 状态表并发访问加锁


# ---- 可信 A2A 记忆通道(2026-12-02): 网关侧记忆账本, 令牌+身份头双重校验 ----
# 接缝闭环: 上报/校验请求须持有效 ATH 令牌, 且 X-ATH-DID 与令牌主体(agent_did)一致;
# 此前该身份头仅为透传预留, 自本版起网关侧真实校验, 不一致即拒绝。
MEM_LOCK = threading.Lock()


def _mem_canonical(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True)


def _mem_leaf(entry_hash: str) -> str:
    return hashlib.sha256(entry_hash.encode()).hexdigest()


class MemoryLedger:
    """哈希链 + Merkle 记忆账本(内存态)。

    entry_hash = SHA-256(prev_hash + canonical(memory)); 叶子哈希 = SHA-256(entry_hash);
    Merkle 路径支持第三方仅凭 leaf + path + root 验证成员关系, 不暴露整本账本。
    边界(如实标注): 纯内存实现, 进程退出账本即失; 持久化对接由后端服务承接。
    """

    GENESIS = "0" * 64

    def __init__(self):
        self.entries = []
        self.last_hash = self.GENESIS

    def report(self, memory: dict, trust_level: str, agent_did: str) -> dict:
        with MEM_LOCK:
            prev = self.last_hash
            entry_hash = hashlib.sha256((prev + _mem_canonical(memory)).encode()).hexdigest()
            mid = f"m-{len(self.entries) + 1:04d}"
            self.entries.append({"memory_id": mid, "prev_hash": prev, "entry_hash": entry_hash,
                                 "memory": memory, "trust_level": trust_level,
                                 "agent_did": agent_did, "ts": int(time.time())})
            self.last_hash = entry_hash
            root, path = self._merkle(entry_hash)
            return {"memory_id": mid, "entry_hash": entry_hash, "prev_hash": prev,
                    "leaf": _mem_leaf(entry_hash), "merkle_root": root, "merkle_path": path,
                    "memory": memory, "trusted": True, "agent_did": agent_did}

    def _merkle(self, target_entry_hash: str):
        leaves = [_mem_leaf(e["entry_hash"]) for e in self.entries]
        idx = next(i for i, e in enumerate(self.entries) if e["entry_hash"] == target_entry_hash)
        levels = [list(leaves)]
        level = list(leaves)
        while len(level) > 1:
            nxt = [hashlib.sha256((level[i] + level[i + 1]).encode()).hexdigest()
                   for i in range(0, len(level) - 1, 2)]
            if len(level) % 2 == 1:  # 奇数节点复制补齐, 保证满二叉树
                nxt.append(hashlib.sha256((level[-1] + level[-1]).encode()).hexdigest())
            level = nxt
            levels.append(level)
        root = level[0] if level else self.GENESIS
        path, i = [], idx
        for lv in levels[:-1]:
            sib = i ^ 1
            if sib >= len(lv):
                sib = i
            path.append({"side": "left" if sib < i else "right", "hash": lv[sib]})
            i //= 2
        return root, path

    def verify(self, credential: dict, memory=None):
        """返回 (valid, reason)。链式哈希重算 + 记忆体比对 + Merkle 路径 + 根新鲜度。"""
        mid = credential.get("memory_id")
        entry = next((e for e in self.entries if e["memory_id"] == mid), None)
        if not entry:
            return False, "unknown_memory_id"
        recompute = hashlib.sha256((entry["prev_hash"] + _mem_canonical(entry["memory"])).encode()).hexdigest()
        if recompute != entry["entry_hash"]:
            return False, "chain_hash_mismatch"
        if memory is not None and _mem_canonical(memory) != _mem_canonical(entry["memory"]):
            return False, "memory_mismatch"
        path = credential.get("merkle_path")
        if path is None:
            return False, "missing_merkle_path"
        cur = _mem_leaf(entry["entry_hash"])
        for step in path:
            sib = step.get("hash", "")
            cur = (hashlib.sha256((sib + cur).encode()).hexdigest()
                   if step.get("side") == "left"
                   else hashlib.sha256((cur + sib).encode()).hexdigest())
        if cur != credential.get("merkle_root"):
            return False, "merkle_root_mismatch"
        root_now, _ = self._merkle(entry["entry_hash"])
        if root_now != credential.get("merkle_root"):
            return False, "stale_root"
        return True, None

    def query(self, subject: str) -> list:
        return [{"memory_id": e["memory_id"], "memory": e["memory"],
                 "entry_hash": e["entry_hash"], "agent_did": e["agent_did"]}
                for e in self.entries if e["memory"].get("subject") == subject]


MEM_LEDGER = MemoryLedger()

# 可信 A2A 通道读权限: 查询/校验/路径证明任一授予即可
A2A_READ_SCOPES = ("a2a:discover", "a2a:tasks:read")


def _a2a_auth(handler, required_scope=None):
    """可信 A2A 通道鉴权: Bearer ATH 令牌有效 + X-ATH-DID 与令牌主体一致 + scope 授予。

    required_scope 为 None 时按读权限(A2A_READ_SCOPES 任一)判定。
    返回 (token_payload, None) 或 (None, (http_code, body))。
    """
    token = handler._auth_bearer()
    payload, err = verify_token(token) if token else (None, "missing")
    if err:
        return None, (401, {"error": "unauthorized", "detail": err})
    claimed = handler.headers.get("X-ATH-DID", "")
    if not claimed or claimed != payload["agent_did"]:
        audit("a2a_identity_mismatch", agent=payload["agent_did"], claimed=claimed, path=handler.path)
        return None, (401, {"error": "identity_mismatch",
                            "detail": "X-ATH-DID 与令牌主体不一致(可信通道拒绝)"})
    scopes = payload.get("scopes", [])
    ok = (required_scope in scopes) if required_scope else bool(A2A_READ_SCOPES and set(A2A_READ_SCOPES) & set(scopes))
    if not ok:
        audit("a2a_scope_denied", agent=payload["agent_did"], required=required_scope, path=handler.path)
        return None, (403, {"error": "forbidden", "detail": "scope_not_granted"})
    return payload, None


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
        # P3 整改: 限流窗口过期即清理, State.rate 不按 IP 无限累积
        for ip in [k for k, v in State.rate.items() if now - v[0] >= RATE_WINDOW]:
            State.rate.pop(ip, None)


RATE_LIMIT = int(os.environ.get("ATH_RATE_LIMIT", "120"))  # 每 IP 每窗口(60s) POST 上限
RATE_WINDOW = 60


def rate_allow(ip):
    """P2 修复: 每 IP 固定窗口限流, 超限返回 False。"""
    now = int(time.time())
    with STATE_LOCK:
        win, cnt = State.rate.get(ip, [now, 0])
        if now - win >= RATE_WINDOW:
            win, cnt = now, 0
        cnt += 1
        State.rate[ip] = [win, cnt]
    return cnt <= RATE_LIMIT


def b64url(data: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def issue_token(agent_did, user_id, scopes):
    payload = {
        "agent_did": agent_did, "user_id": user_id, "scopes": scopes,
        "iat": int(time.time()), "exp": int(time.time()) + TOKEN_TTL,
        "jti": secrets.token_hex(8),
    }
    body = b64url(json.dumps(payload, sort_keys=True).encode())
    return "ath_" + body + "." + sign(body)


def verify_token(token):
    if not token.startswith("ath_"):
        return None, "malformed"
    try:
        body, sig = token[4:].rsplit(".", 1)
    except ValueError:
        return None, "malformed"
    if not hmac.compare_digest(sign(body), sig):
        return None, "bad_signature"
    payload = json.loads(__import__("base64").urlsafe_b64decode(body + "=="))
    if payload["jti"] in State.revoked:
        return None, "revoked"
    if payload["exp"] < time.time():
        return None, "expired"
    return payload, None


def intersect(requested, user_consented, policy=SERVICE_POLICY):
    return sorted(set(requested) & set(user_consented) & set(policy))


class Handler(BaseHTTPRequestHandler):
    server_version = "ATH-Gateway/0.1"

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
            if required not in payload["scopes"]:
                audit("scope_denied", agent=payload["agent_did"], required=required, path=self.path)
                return self._send(403, {"error": "forbidden", "detail": "scope_not_granted"})
            audit("protected_access", agent=payload["agent_did"], path=self.path)
            return self._send(200, {"ok": True, "agent_did": payload["agent_did"],
                                    "scopes": payload["scopes"], "service": "hub-local"})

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
                                    "scopes": agent["scopes"], "status": "active"})

        if self.path == "/health":
            return self._send(200, {"ok": True, "service": "ath-gateway", "version": ATH_VERSION})

        if self.path.startswith("/a2a/query"):
            payload, err = _a2a_auth(self)
            if err:
                code, body = err
                return self._send(code, body)
            subject = unquote(parse_qs(urlparse(self.path).query).get("subject", [""])[0])
            hits = MEM_LEDGER.query(subject)
            audit("a2a_query", agent=payload["agent_did"], subject=subject, hits=len(hits))
            return self._send(200, {"ok": True, "hits": hits})

        if self.path.startswith("/merkle/proof"):
            payload, err = _a2a_auth(self)
            if err:
                code, body = err
                return self._send(code, body)
            mid = parse_qs(urlparse(self.path).query).get("memory_id", [""])[0]
            entry = next((e for e in MEM_LEDGER.entries if e["memory_id"] == mid), None)
            if not entry:
                return self._send(404, {"error": "not_found", "detail": "unknown_memory_id"})
            root, path = MEM_LEDGER._merkle(entry["entry_hash"])
            audit("a2a_merkle_proof", agent=payload["agent_did"], memory_id=mid)
            return self._send(200, {"memory_id": mid, "leaf": _mem_leaf(entry["entry_hash"]),
                                    "merkle_root": root, "merkle_path": path})

        return self._send(404, {"error": "not_found"})

    # ---------- POST ----------
    def do_POST(self):
        gc_state()  # P2 修复: 过期状态清理
        if not rate_allow(client_ip(self)):  # P2 修复: 端点限流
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
            client_did = req.get("client_did", "")
            nonce_a = req.get("nonce", "")
            if not client_did.startswith("did:ath:") or not nonce_a:
                audit("handshake_init_rejected", client_did=client_did)
                return self._send(400, {"error": "invalid_request"})
            with STATE_LOCK:  # P2 修复: nonce 单次有效, 重放拒绝
                if nonce_a in State.used_nonces:
                    audit("nonce_replay_rejected", client_did=client_did)
                    return self._send(401, {"error": "nonce_replayed"})
                State.used_nonces[nonce_a] = now
            hs_id = secrets.token_hex(8)
            with STATE_LOCK:
                State.handshakes[hs_id] = {"client_did": client_did, "nonce_a": nonce_a, "ts": now}
            nonce_b = secrets.token_hex(16)
            with STATE_LOCK:
                State.handshakes[hs_id]["nonce_b"] = nonce_b
            resp = {"type": "handshake_response", "hs_id": hs_id, "server_did": GATEWAY_DID,
                    "version": ATH_VERSION, "capabilities": ["HMAC-SHA256"],
                    "nonce": nonce_b, "signature": sign(nonce_a + "." + client_did),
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
            request_id = "req_" + secrets.token_hex(8)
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
                if not hmac.compare_digest(pre, sign("preauth:" + client["did"] + ":" + user_id + ":" + str(issued_at))):
                    audit("preauth_rejected", request_id=request_id, reason="signature_mismatch")
                    return self._send(401, {"error": "pre_authorization_invalid"})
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
            expect = hmac.new(REGISTRATION_SECRET, ("register:" + name).encode(),
                              hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expect, proof):
                audit("registration_proof_invalid", name=name)
                return self._send(403, {"error": "registration_proof_required"})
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
            save_json(AGENTS_FILE, AGENTS)
            audit("agent_registered", client_id=cid, did=did, scopes=scopes)
            return self._send(200, {"type": "registration_result", "client_id": cid,
                                    "did": did, "client_secret": client_secret,
                                    "scopes": scopes,
                                    "note": "client_secret 仅本次返回, 请妥善保存",
                                    "timestamp": now})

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
            pa = State.pending_auth.get(req.get("request_id", ""))
            if not pa or now - pa["ts"] > AUTH_TTL or not pa.get("user_consented"):
                return self._send(401, {"error": "authorization_required"})
            final = intersect(pa["requested"], pa["user_consented"])
            if not final:
                return self._send(403, {"error": "empty_scope_intersection"})
            token = issue_token(pa["client_did"], pa["user_id"], final)
            audit("token_issued", request_id=req["request_id"], agent=pa["client_did"],
                  scopes=final)
            State.pending_auth.pop(req["request_id"], None)
            return self._send(200, {"type": "token_response", "access_token": token,
                                    "token_type": "ATH", "expires_in": TOKEN_TTL,
                                    "scope": " ".join(final)})

        if self.path == "/ath/token/revoke":
            token = self._auth_bearer()
            payload, err = verify_token(token) if token else (None, "missing")
            if err:
                return self._send(401, {"error": "unauthorized", "detail": err})
            State.revoked.add(payload["jti"])
            audit("token_revoked", jti=payload["jti"], agent=payload["agent_did"])
            return self._send(200, {"ok": True})

        if self.path == "/a2a/report":
            payload, err = _a2a_auth(self, "truth:report")
            if err:
                code, body = err
                return self._send(code, body)
            memory = req.get("memory")
            if not isinstance(memory, dict) or not memory.get("subject") or not memory.get("claim"):
                audit("a2a_report_rejected", agent=payload["agent_did"], reason="invalid_memory")
                return self._send(400, {"error": "invalid_memory", "detail": "subject/claim 必填"})
            cred = MEM_LEDGER.report(memory, str(req.get("trust_level", "observed")), payload["agent_did"])
            audit("a2a_report", agent=payload["agent_did"], memory_id=cred["memory_id"])
            return self._send(200, cred)

        if self.path == "/a2a/verify":
            payload, err = _a2a_auth(self)
            if err:
                code, body = err
                return self._send(code, body)
            valid, reason = MEM_LEDGER.verify(req.get("credential", {}), req.get("memory"))
            audit("a2a_verify", agent=payload["agent_did"], valid=valid, reason=reason)
            return self._send(200, {"valid": valid, "reason": reason})

        return self._send(404, {"error": "not_found"})


def seed_default_agent():
    if os.environ.get("ATH_SEED_DEMO", "1") != "1":  # P3 整改: 置 0 可关闭示例接入方自动播种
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
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 9130
    seed_default_agent()
    audit("revocation_replay", restored=REVOKED_RESTORED)  # ATH 2.0 对照项: 吊销重放留痕
    audit("gateway_start", port=port)
    print(f"ATH Gateway v{ATH_VERSION} listening on :{port}  did={GATEWAY_DID}", flush=True)
    AthServer(("127.0.0.1", port), Handler).serve_forever()
