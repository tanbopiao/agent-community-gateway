#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ATH 智能体可信握手协议网关 · 云端中枢接入件 v0.2
依据: github.com/ath-protocol/agent-trust-handshake-protocol (specification/0.1, schema/0.1)
模式: 网关模式 (Agent -> ATH Gateway -> 后端服务), 纯标准库, 零第三方依赖
说明: v0.2 (2026-12-02, 正反合评审硬伤修复):
      ① 令牌与握手服务器签名升级 Ed25519 非对称 (公钥经发现端点分发);
         旧 HMAC 令牌保留验证通道, 过渡期不失效
         (Ed25519 优先走 cryptography 加速, 缺库时回退内置纯标准库实现, 仍零强制依赖)
      ② 状态外置 SQLite (gateway/state_store.py), 重启后除握手态外均不丢, 具备横向扩地基
      ④ 预授权与令牌密钥分立 (PREAUTH_SECRET 独立); 限流升级滑动窗口
      吊销名单为审计账本重放恢复: 重启后从账本 token_revoked 事件重建名单
K 系列整改 (2026-12-02, 深扫稿内核级缺陷修复):
      K1 目的派生密钥+kid: 旧 HMAC 通道令牌/握手改用从 SERVER_SECRET 派生的独立目的密钥签名,
         令牌 payload 携带 kid, 支持密钥轮换; 无 kid 旧令牌按原口径验签 (向后兼容);
         v0.2 起新签发一律走 Ed25519, 派生密钥仅服务旧通道兼容
      K2 注册凭证加时间戳+单次有效: proof 覆盖 registered_at, 窗口外/重放即拒
      K3 Handler 超时+并发上限: 慢连接不再无限占用线程 (两网关同修)
      K5 agent 级吊销: agent_revoked 审计事件+启动重放, 凭证泄露可补救
      K6 限流审计按 IP 聚合+账本轮转: 消除写放大
      K7 状态写入统一过锁; K8 令牌颁发检查与置位同锁, 并发不重复颁发
      K9 启动可选验链 fail-closed (ATH_AUDIT_VERIFY_ON_START=1)
A 系列整改 (2026-12-02, 深扫稿):
      A1 账本轮转跨段: 验链/链尾导出/吊销重放均跨 .1 段——轮转+重启后
         已吊销接入方不再重新握手成功、健康账本不再被 K9 误判裂链拒启动
      A2 接入方吊销即时失效存量令牌 (verify_token 校验 revoked_dids)
      A4 POST 统一异常兜底 (镜像 GET 的 M4 口径, 未预期异常返回 400 不再断连)
      A7 jti 吊销名单有界化 (吊销时刻登记, gc 按 2×TOKEN_TTL 清理)
"""
import json, hmac, hashlib, secrets, time, os, sys, threading
import urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, List, Optional, Tuple

try:
    from . import did_oan  # 工物所 OpenAgenet did:oan 适配层 (包内相对导入)
except ImportError:  # 兜底: 直接以脚本运行时
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import did_oan
try:
    from . import state_store
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import state_store
try:
    from . import ed25519_fast
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import ed25519_fast

# 三值真值状态编码接入 (2026-12-03): kernel/trival.py 中性版校验器,
# 纯标准库; kernel/ 与 gateway/ 同级, 经命名包路径导入, 缺失时真值上报端点降级 503
try:
    _KERNEL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "..", "kernel")
    _KERNEL_DIR = os.path.abspath(_KERNEL_DIR)
    if os.path.isdir(_KERNEL_DIR) and _KERNEL_DIR not in sys.path:
        sys.path.insert(0, _KERNEL_DIR)
    import trival  # noqa: E402
except ImportError:  # pragma: no cover
    trival = None

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("ATH_DATA_DIR") or os.path.join(BASE_DIR, "data")
os.makedirs(DATA_DIR, exist_ok=True)
KEYS_FILE = os.path.join(DATA_DIR, "keys.json")
AGENTS_FILE = os.path.join(DATA_DIR, "agents.json")
AUDIT_FILE = os.path.join(DATA_DIR, "audit.jsonl")
TRUTH_LEDGER_FILE = os.path.join(DATA_DIR, "truth_ledger.jsonl")
_TRUTH_LOCK = threading.Lock()

GATEWAY_DID = os.environ.get("ATH_GATEWAY_DID", "did:ath:hub-local")
GATEWAY_ID = os.environ.get("ATH_GATEWAY_ID", "ath-gateway.example.org")
ATH_VERSION = "0.2"
TOKEN_TTL = 3600
HANDSHAKE_TTL = 300
AUTH_TTL = 600
SERVICE_POLICY = ["a2a:discover", "a2a:tasks:read", "a2a:tasks:write", "truth:report",
                  "stream:invoke"]

# 流式透传(2026-12-04, 信通院OS评价缺口补齐第一项): 网关 SSE 透传通道——
# 上游只来自服务端 env 配置, 请求体不参与上游选址 (防 SSRF);
# 上游凭证 ATH_STREAM_UPSTREAM_TOKEN 由服务端注入, 不回显、不入账本。
# 未配置上游即整条通道关闭 (fail-closed), 不影响既有端点。
STREAM_UPSTREAM_URL = os.environ.get("ATH_STREAM_UPSTREAM_URL", "").rstrip("/")
STREAM_UPSTREAM_TOKEN = os.environ.get("ATH_STREAM_UPSTREAM_TOKEN", "")
STREAM_CHECKPOINT_CHUNKS = int(os.environ.get("ATH_STREAM_CHECKPOINT_CHUNKS", "32"))

# P3 整改(2026-12-01): 注册与用户确认均需独立凭证通道, 未配置即关闭 (fail-closed)
USER_CONFIRM_SECRET = os.environ.get("ATH_USER_CONFIRM_SECRET", "").encode()
REGISTRATION_SECRET = os.environ.get("ATH_REGISTRATION_SECRET", "").encode()

# 演示通道(2026-12-03): 只读演示账号独立注册密钥, 可公开内置, 仅对固定账号名有效;
# 未配置即演示账号注册关闭 (fail-closed), K2 时间窗/单次有效约束照常生效
DEMO_ACCOUNT_NAME = os.environ.get("ATH_DEMO_ACCOUNT_NAME", "caict-eval-demo")
DEMO_REGISTRATION_SECRET = os.environ.get("ATH_DEMO_REGISTRATION_SECRET", "").encode()
# N22 整改(2026-12-04): 演示账号强制只读 scope, 与文档/AGENTS.md「只读」口径一致,
# 防持有公开演示密钥者注册全策略权限接入方
DEMO_ACCOUNT_SCOPES = ["a2a:discover"]

# P5 整改(2026-12-01): 预授权凭证有效期, 超窗即拒 (fail-closed)
PREAUTH_TTL = int(os.environ.get("ATH_PREAUTH_TTL", "86400"))

# K2 整改(2026-12-02): 注册凭证有效期窗口, 超窗即拒 (fail-closed)
REGISTRATION_TTL = int(os.environ.get("ATH_REGISTRATION_TTL", "600"))

# P4 整改(2026-12-01): 反向代理场景可信代理开关; 凭据文件受限权限
TRUST_PROXY = os.environ.get("ATH_TRUST_PROXY", "0") == "1"


def client_ip(handler: "BaseHTTPRequestHandler") -> str:
    """P4 整改: 信任代理时按 X-Forwarded-For 取真实来源(最右跳), 默认不信任代理头。"""
    if TRUST_PROXY:
        xff = handler.headers.get("X-Forwarded-For", "")
        if xff:
            return xff.split(",")[-1].strip()
    return handler.client_address[0]


def load_json(path: str, default: Any) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path: str, obj: Any) -> None:
    # P9 整改: 唯一临时文件名, 防并发写同一 .tmp 交错损坏
    tmp = path + "." + secrets.token_hex(4) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)
    os.chmod(path, 0o600)  # P4 整改: 凭据文件受限权限


# R9 整改(2026-12-02): 审计账本哈希链拆分至 gateway/audit_ledger.py,
# 本文件保留薄包装, 调用点口径不变 (audit(event, **kw) 默认写 AUDIT_FILE);
# 混合格式账本链尾恢复改进(正反合评审 R3)已并入 audit_ledger._load_last_hash;
# K6 账本轮转与 K9 验链容错已并入 audit_ledger (AUDIT_MAX_BYTES / FileNotFoundError 容忍)。
try:
    from . import audit_ledger
except ImportError:  # 兜底: 直接以脚本运行时
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import audit_ledger

audit_ledger.init_chain(AUDIT_FILE)
GENESIS_HASH = audit_ledger.GENESIS_HASH


def audit(event: str, **kw: Any) -> None:
    return audit_ledger.audit(AUDIT_FILE, event, **kw)


def verify_audit_chain(path: Optional[str] = None) -> Tuple[bool, int, Optional[int]]:
    return audit_ledger.verify_audit_chain(path or AUDIT_FILE)


def audit_tail(path: Optional[str] = None) -> Tuple[str, int]:
    return audit_ledger.audit_tail(path or AUDIT_FILE)


KEYS = load_json(KEYS_FILE, None)
if not KEYS:
    KEYS = {"server_secret": secrets.token_hex(32), "created_at": int(time.time())}
    save_json(KEYS_FILE, KEYS)
SERVER_SECRET = KEYS["server_secret"].encode()

# K1 整改(2026-12-02): 目的派生密钥——旧 HMAC 通道的令牌/握手签名各用独立派生密钥,
# 单一 SERVER_SECRET 不再直接签发任何凭证; kid 标识当前密钥代, 支持轮换。
# v0.2 起新签发一律走 Ed25519 (评审硬伤①), 派生密钥仅服务旧令牌兼容验签。
def derive_key(purpose: str) -> bytes:
    return hmac.new(SERVER_SECRET, ("ath-key:" + purpose).encode(), hashlib.sha256).digest()

KEY_HANDSHAKE = derive_key("handshake")
KEY_TOKEN = derive_key("token")
KID = hashlib.sha256(SERVER_SECRET).hexdigest()[:12]

# 评审硬伤④修复(2026-12-02): 预授权与令牌密钥分立。
# 预授权凭证改用独立 PREAUTH_SECRET 签发校验 (env 优先, 其次 keys.json, 最后生成落盘);
# 旧 SERVER_SECRET 仅保留作旧版令牌的过渡验证通道。
PREAUTH_SECRET = os.environ.get("ATH_PREAUTH_SECRET", "").encode()
if not PREAUTH_SECRET:
    if not KEYS.get("preauth_secret"):
        KEYS["preauth_secret"] = secrets.token_hex(32)
        save_json(KEYS_FILE, KEYS)
    PREAUTH_SECRET = KEYS["preauth_secret"].encode()

# 评审硬伤①修复(2026-12-02): Ed25519 非对称签名落地。
# 私钥种子仅存服务端 keys.json (受限权限); 公钥经发现端点分发, 验证方无需共享密钥。
if not KEYS.get("ed25519_seed"):
    KEYS["ed25519_seed"] = secrets.token_hex(32)
    save_json(KEYS_FILE, KEYS)
ED25519_SEED = bytes.fromhex(KEYS["ed25519_seed"])
ED25519_PUBLIC = ed25519_fast.public_from_seed(ED25519_SEED)

try:
    os.chmod(KEYS_FILE, 0o600)  # P4 整改: 既有凭据文件补受限权限
    os.chmod(AGENTS_FILE, 0o600)
except OSError:
    pass


def sign(payload: str) -> str:
    """旧版 HMAC 签名: 仅保留作无 kid 旧令牌的过渡验证通道, 新签发一律走 Ed25519。"""
    return hmac.new(SERVER_SECRET, payload.encode(), hashlib.sha256).hexdigest()


def sign_preauth(payload: str) -> str:
    """预授权凭证签名: 独立 PREAUTH_SECRET, 与令牌密钥分立 (评审硬伤④)。"""
    return hmac.new(PREAUTH_SECRET, payload.encode(), hashlib.sha256).hexdigest()


def sign_ed25519(payload: str) -> str:
    """Ed25519 签名, base64url 编码 (令牌/握手服务器签名新口径)。"""
    return b64url(ed25519_fast.sign(ED25519_SEED, payload.encode()))



AGENTS = load_json(AGENTS_FILE, {})
# agents: { client_id: {did, name, client_secret, scopes, created_at} }
_AGENTS_LOCK = threading.Lock()  # AGENTS 注册表落盘锁 (状态本身已外置 SQLite)

# 评审硬伤②修复(2026-12-02): 状态外置 SQLite (WAL)。
# 握手/待确认授权/防重放/预授权登记/限流/吊销名单全部落库;
# 重启后除握手态外均不丢, 多进程共享状态库即具备横向扩地基。
STORE = state_store.StateStore(os.path.join(DATA_DIR, "state.db"))

# 重启语义 (部署手册既定口径): 在役握手为短时态, 启动即清, 需重走握手;
# 待确认授权/吊销名单/防重放登记均跨重启保留。
_cleared = STORE.handshakes_clear()


def _revoked_segments() -> List[str]:
    """A1 整改(2026-12-02, 深扫): 吊销重放跨段——轮转段中的
    token_revoked / agent_revoked 事件同样参与重放, 重启不丢。
    S1 整改(2026-12-03): 适配多代段链式接力——轮转段经 _segments_oldest_first
    取旧到新全部保留代, 再接当前段。"""
    return audit_ledger._segments_oldest_first(AUDIT_FILE) + [AUDIT_FILE]


def _load_revoked() -> set:
    """ATH 2.0 对照项(2026-12-01): 吊销名单账本重放。
    启动时重放审计账本, 从 token_revoked 事件恢复令牌吊销名单、从 agent_revoked
    事件恢复接入方吊销名单 (K5 整改) 入库——重启后吊销状态不丢, 无需人工确认。
    A1 整改(2026-12-02, 深扫): 跨段重放——先重放上一代段 .1 再重放当前段,
    轮转+重启后已吊销接入方不再重新握手成功、旧令牌不再放行。
    旧格式记录(无 hash 字段)同样参与重放; 吊销为单调操作, 无需回滚。"""
    restored = []
    restored_agents = []
    restored_dids = []
    for seg in _revoked_segments():
        try:
            with open(seg, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except Exception:
                        continue  # A5 整改: 验链坏行容错, 不阻断重放
                    if rec.get("event") == "token_revoked" and rec.get("jti"):
                        restored.append(rec["jti"])
                    elif rec.get("event") == "agent_revoked" and rec.get("client_id"):
                        # K5 整改: 接入方级吊销重放; A2 整改: 同步恢复 DID 名单
                        restored_agents.append(rec["client_id"])
                        if rec.get("did"):
                            restored_dids.append(rec["did"])
        except FileNotFoundError:
            pass
        except Exception:
            pass  # 账本缺失或损坏时不阻断启动, 名单退化为空(与旧版行为一致)
    STORE.revoked_restore(restored)
    STORE.revoked_agents_restore(restored_agents)
    STORE.revoked_dids_restore(restored_dids)
    return set(restored)


REVOKED_RESTORED = _load_revoked()

_LAST_GC = [0]


def gc_state(now: Optional[int] = None) -> None:
    """P2 修复: 过期状态清理。每次进入 POST 入口调用, 节流为每 5 秒一次落库清理。"""
    now = now or int(time.time())
    if now - _LAST_GC[0] < 5:
        return
    _LAST_GC[0] = now
    # A7 整改(2026-12-02, 深扫): jti 吊销名单有界化——超过 2×TOKEN_TTL 的吊销登记
    # 清理(对应令牌早已过期, 保留无安全意义), 名单不按历史吊销无限累积
    STORE.cleanup(now, HANDSHAKE_TTL, AUTH_TTL, PREAUTH_TTL, RATE_WINDOW,
                  REGISTRATION_TTL, 2 * TOKEN_TTL)


RATE_LIMIT = int(os.environ.get("ATH_RATE_LIMIT", "120"))  # 每 IP 滑动窗口(60s) POST 上限
RATE_WINDOW = 60


def rate_allow(ip: str) -> tuple:
    """评审硬伤④修复(2026-12-02): 限流升级为滑动窗口 (SQLite 落库, 多进程共享)。
    R1 整改(2026-12-02): 每 IP 每窗口仅首条超限写 rate_limited 审计, 后续静默拒绝。
    返回 (是否放行, 是否记审计)。"""
    return STORE.rate_allow(ip, int(time.time()), RATE_LIMIT, RATE_WINDOW)


def b64url(data: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def issue_token(agent_did: str, user_id: str, scopes: list,
                provider_id: str = "hub-local") -> str:
    """评审硬伤①修复(2026-12-02): 令牌改 Ed25519 非对称签名。
    验证方持公钥即可验签, 无需共享密钥; 公钥经发现端点分发。"""
    payload = {
        "agent_did": agent_did, "user_id": user_id, "scopes": scopes,
        # B 系列整改(2026-12-02, 认证对齐): 令牌绑定升级四元组——
        # 接入方 × 用户 × 服务方 × 范围, 服务方维度显式入绑
        "provider_id": provider_id,
        "iat": int(time.time()), "exp": int(time.time()) + TOKEN_TTL,
        "jti": secrets.token_hex(8),
        "kid": KID,  # K1 整改: 密钥代标识, 支持轮换
    }
    body = b64url(json.dumps(payload, sort_keys=True).encode())
    return "ath_" + body + "." + sign_ed25519(body)


def verify_token(token: Optional[str]) -> tuple:
    if not token or not token.startswith("ath_"):
        return None, "malformed" if token is not None else "missing"
    try:
        body, sig = token[4:].rsplit(".", 1)
    except ValueError:
        return None, "malformed"
    # M4 整改 (2026-12-02): 解析失败/缺字段统一 malformed, 不让 KeyError 冒泡成 500
    payload = None
    try:
        loaded = json.loads(__import__("base64").urlsafe_b64decode(body + "=="))
        if isinstance(loaded, dict):
            payload = loaded
    except Exception:
        payload = None
    # 双通道验证: Ed25519 (新, base64url 64 字节) 优先; 旧 HMAC hex 保留过渡
    sig_bytes = None
    try:
        import base64 as _b64
        raw = _b64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4))
        if len(raw) == 64:
            sig_bytes = raw
    except Exception:
        sig_bytes = None
    if sig_bytes is not None:
        # 评审硬伤①修复: Ed25519 非对称验签
        if not ed25519_fast.verify(ED25519_PUBLIC, body.encode(), sig_bytes):
            return None, "bad_signature"
    elif payload is not None and payload.get("kid"):
        # K1 整改: 带 kid 令牌按目的派生密钥验签 (向后兼容)
        if payload["kid"] != KID or not hmac.compare_digest(
                hmac.new(KEY_TOKEN, body.encode(), hashlib.sha256).hexdigest(), sig):
            return None, "bad_signature"
    elif len(sig) == 64:
        # 无 kid 旧令牌按原口径验签 (向后兼容)
        if not hmac.compare_digest(sign(body), sig):
            return None, "bad_signature"
    else:
        return None, "malformed"
    if payload is None:
        return None, "malformed"
    if STORE.revoked_contains(payload.get("jti")):
        return None, "revoked"
    # A2 整改(2026-12-02, 深扫): 接入方吊销即时作用于存量令牌——
    # 已吊销接入方的未过期令牌同样拒绝, 不再有 1 小时剩余有效期窗口
    if STORE.revoked_dids_contains(payload.get("agent_did")):
        return None, "agent_revoked"
    if payload.get("exp", 0) < time.time():
        return None, "expired"
    return payload, None


def intersect(requested: list, user_consented: list, policy: dict = SERVICE_POLICY) -> list:
    return sorted(set(requested) & set(user_consented) & set(policy))


# K3 整改(2026-12-02): Handler 超时与并发上限——慢连接不再无限占用线程
HANDLER_TIMEOUT = int(os.environ.get("ATH_HANDLER_TIMEOUT", "30"))
MAX_CONCURRENT = int(os.environ.get("ATH_MAX_CONCURRENT", "64"))
_CONN_SEM = threading.BoundedSemaphore(MAX_CONCURRENT)


class Handler(BaseHTTPRequestHandler):
    server_version = "ATH-Gateway/0.1"
    timeout = HANDLER_TIMEOUT  # K3 整改: socket 超时, 慢连接超时断开

    def log_message(self, fmt: str, *args: Any) -> None:
        pass  # 审计走账本, 不刷 stderr

    def _send(self, code: int, obj: dict) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > 65536:
            return {}
        return json.loads(self.rfile.read(n) or b"{}")

    def _auth_bearer(self) -> str:
        h = self.headers.get("Authorization", "")
        return h[7:] if h.startswith("Bearer ") else None

    # ---------- GET ----------
    def do_GET(self) -> None:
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

    def _do_get_impl(self) -> None:
        # P9 整改(2026-12-02): GET 端点同样限流——发现端点每请求写一条审计,
        # 不限流即可匿名刷账本膨胀磁盘; /health 豁免供探活
        if self.path not in ("/health", "/ath/health"):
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
                # 评审硬伤①修复(2026-12-02): Ed25519 公钥分发, 验证方无需共享密钥即可验签
                "signing_public_key": b64url(ED25519_PUBLIC),
                "signing_algorithm": "Ed25519",
                # B 系列整改(2026-12-02, 认证对齐 D4): 支持版本清单, 供客户端版本协商
                "versions": [ATH_VERSION],
                "capabilities": ["handshake-0.1", "scope-intersection", "token-revocation",
                                 "ed25519", "stream-passthrough"],
                # 意图识别边界声明(2026-12-04, 信通院OS评价缺口补齐第二项):
                # 诚实边界——网关定位可信接入层, 意图识别属智能体应用层, 不在本网关能力范围
                "intent_boundary": {
                    "intent_recognition": "out_of_scope",
                    "note": "网关提供任务接入的可信通道（鉴权/配额/排队/隔离），"
                            "意图识别由接入方应用层自行实现",
                },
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
            # B 系列整改(2026-12-02, 认证对齐 D5): 令牌绑定四元组校验——
            # 服务方维度不符即拒绝; 旧令牌无 provider_id 字段按 "hub-local" 兼容
            if payload.get("provider_id", "hub-local") != "hub-local":
                audit("provider_mismatch", agent=payload.get("agent_did"),
                      provider_id=payload.get("provider_id"), path=self.path)
                return self._send(403, {"error": "forbidden", "detail": "provider_mismatch"})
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
                                    "status": "revoked" if STORE.revoked_agents_contains(cid) else "active"})

        if self.path in ("/health", "/ath/health"):
            return self._send(200, {"ok": True, "service": "ath-gateway", "version": ATH_VERSION})

        # 2026-12-05: GET /ath/ 着陆页——浏览器访问不再 404, 指向发现文档与端点清单
        if self.path in ("/ath", "/ath/"):
            return self._send(200, {
                "service": "ath-gateway",
                "version": ATH_VERSION,
                "gateway_id": GATEWAY_ID,
                "gateway_did": GATEWAY_DID,
                "discovery": os.environ.get("ATH_PUBLIC_BASE", "https://gateway.example.org").rstrip("/") + "/.well-known/ath.json",
                "endpoints": {
                    "discovery": "GET /.well-known/ath.json",
                    "handshake": "POST /ath/handshake/init -> POST /ath/handshake/verify",
                    "auth": "POST /ath/auth/request -> POST /ath/auth/confirm",
                    "token": "POST /ath/token | POST /ath/token/revoke",
                    "protected": "GET /ath/protected/*",
                    "health": "GET /ath/health",
                },
            })

        return self._send(404, {"error": "not_found"})

    # ---------- POST ----------
    def do_POST(self) -> None:
        # K3 整改: 并发上限, 超限即 503, 不再无限开线程
        if not _CONN_SEM.acquire(blocking=False):
            try:
                return self._send(503, {"error": "server_busy"})
            except Exception:
                return
        # A4 整改(2026-12-02, 深扫): POST 路径统一异常兜底, 镜像 GET 的 M4 口径——
        # 未预期异常(如畸形 scopes 类型)返回 400, 不再无响应断连
        try:
            self._do_post_impl()
        except Exception:
            audit("post_unhandled_error", path=self.path)
            try:
                self._send(400, {"error": "invalid_request"})
            except Exception:
                pass
        finally:
            _CONN_SEM.release()

    def _do_post_impl(self) -> None:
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
            # B 系列整改(2026-12-02, 认证对齐 D4): 版本协商——客户端可选携带
            # versions 数组, 与网关支持列表取交集; 交集为空即显式拒绝;
            # 客户端省略则按网关唯一版本受理 (向后兼容)
            supported_versions = [ATH_VERSION]
            if "versions" in req:
                requested_versions = req.get("versions")
                if not isinstance(requested_versions, list) \
                        or not all(isinstance(v, str) for v in requested_versions):
                    audit("version_negotiation_rejected", client_did=client_did,
                          reason="versions_not_array")
                    return self._send(400, {"error": "invalid_request",
                                            "detail": "versions must be an array of strings"})
                selected_versions = sorted(set(requested_versions) & set(supported_versions))
                if not selected_versions:
                    audit("version_negotiation_rejected", client_did=client_did,
                          requested=requested_versions)
                    return self._send(400, {"error": "version_not_supported",
                                            "supported_versions": supported_versions})
                selected_version = selected_versions[0]
            else:
                selected_version = ATH_VERSION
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
            replayed = STORE.nonce_check_put(nonce_a, now)
            if replayed:
                audit("nonce_replay_rejected", client_did=client_did)
                return self._send(409, {"error": "nonce_replayed"})
            hs_id = secrets.token_hex(8)
            nonce_b = secrets.token_hex(16)
            STORE.handshake_put(hs_id, client_did, nonce_a, nonce_b, now)
            resp = {"type": "handshake_response", "hs_id": hs_id, "server_did": GATEWAY_DID,
                    "version": selected_version, "capabilities": ["Ed25519", "HMAC-SHA256"],
                    "signature_alg": "Ed25519",
                    "nonce": nonce_b,
                    # B 系列整改(2026-12-02, 认证对齐 D3): Ed25519 签名覆盖扩展为
                    # nonce_a.client_did.nonce_b.selected_version 四元组——
                    # 客户端经发现文档 signing_public_key 独立验签
                    "signature": sign_ed25519(nonce_a + "." + client_did + "." + nonce_b + "." + selected_version),
                    "timestamp": now}
            audit("handshake_init", hs_id=hs_id, client_did=client_did)
            return self._send(200, resp)

        if self.path == "/ath/handshake/verify":
            # 步骤3-4: 验证客户端身份证明 (客户端用其 client_secret 对 nonce B 签名)
            hs = STORE.handshake_get(req.get("hs_id", ""))
            if not hs or now - hs["ts"] > HANDSHAKE_TTL:
                return self._send(401, {"error": "handshake_expired"})
            client = AGENTS.get(req.get("client_id", ""))
            proof = req.get("proof", "")
            if not client or not proof:
                audit("identity_fail", hs_id=req.get("hs_id"))
                return self._send(401, {"error": "unknown_agent"})
            if STORE.revoked_agents_contains(req.get("client_id", "")):  # K5 整改: 已吊销接入方拒绝
                audit("agent_revoked_access", client_id=req.get("client_id"))
                return self._send(401, {"error": "agent_revoked"})
            expect = hmac.new(client["client_secret"].encode(), hs["nonce_b"].encode(),
                              hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expect, proof):
                audit("identity_fail", hs_id=req.get("hs_id"), client_id=req.get("client_id"))
                return self._send(401, {"error": "identity_verification_failed"})
            if client["did"] != hs["client_did"]:
                return self._send(401, {"error": "did_mismatch"})
            # P5 整改: 校验与置位原子完成, 消除并发重复验证的 TOCTOU 窗口
            if not STORE.handshake_mark_verified(req.get("hs_id", "")):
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
            hs = STORE.handshake_get(req.get("hs_id", ""))
            if not hs or not hs.get("verified") or now - hs["ts"] > HANDSHAKE_TTL:
                return self._send(401, {"error": "handshake_required"})
            client = AGENTS.get(req.get("client_id", ""))
            requested = req.get("scopes", [])
            user_id = req.get("user_id", "")
            pre = req.get("pre_authorization", "")  # 步骤0 预授权凭证 (可选)
            # B 系列整改(2026-12-02, 认证对齐 D5): 令牌绑定升级四元组——
            # 接入方 × 用户 × 服务方 × 范围。provider_id 可选, 默认 "hub-local";
            # 不在支持列表即显式拒绝, 不静默降级
            provider_id = req.get("provider_id", "hub-local")
            if not isinstance(provider_id, str) or provider_id != "hub-local":
                audit("auth_request_rejected", client_did=client["did"] if client else "",
                      reason="unknown_provider", provider_id=provider_id)
                return self._send(400, {"error": "unknown_provider",
                                        "supported_providers": ["hub-local"]})
            if not client or not requested or not user_id:
                return self._send(400, {"error": "invalid_request"})
            if STORE.revoked_agents_contains(req.get("client_id", "")):  # K5 整改: 已吊销接入方拒绝
                audit("agent_revoked_access", client_id=req.get("client_id"))
                return self._send(401, {"error": "agent_revoked"})
            request_id = "req_" + secrets.token_hex(8)
            STORE.pending_put(request_id, client["did"], user_id, requested, pre, now,
                              provider_id=provider_id)  # B 系列整改: 服务方维度入绑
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
                # 同一凭证受理一次后登记, 窗口内重放同 scope 也拒绝。
                # 评审硬伤④修复(2026-12-02): 预授权签名改用独立 PREAUTH_SECRET, 与令牌密钥分立
                scope_key = ",".join(sorted(requested))
                if not hmac.compare_digest(pre, sign_preauth("preauth:" + client["did"] + ":" + user_id + ":" + str(issued_at) + ":" + scope_key)):
                    audit("preauth_rejected", request_id=request_id, reason="signature_mismatch")
                    return self._send(401, {"error": "pre_authorization_invalid"})
                if STORE.preauth_check_put(pre, now):
                    audit("preauth_replay_rejected", request_id=request_id)
                    return self._send(409, {"error": "pre_authorization_replayed"})
                STORE.pending_set_consented(request_id, requested)
                audit("preauth_accepted", request_id=request_id)
            return self._send(200, {"type": "authorization_confirmation_request",
                                    "request_id": request_id, "client_did": client["did"],
                                    "client_info": {"name": client["name"]},
                                    "requested_scopes": requested,
                                    "expires_at": now + AUTH_TTL, "timestamp": now})

        if self.path == "/ath/agents/register":
            # P3 整改: 身份注册落地。需注册凭证, 未配置注册通道即关闭 (fail-closed)
            # 演示通道(2026-12-03): 演示账号用独立公开密钥, 其余账号用正式注册密钥, 各自 fail-closed
            name = str(req.get("name", ""))[:64]
            reg_secret = DEMO_REGISTRATION_SECRET if name == DEMO_ACCOUNT_NAME else REGISTRATION_SECRET
            if not reg_secret:
                audit("registration_closed", ip=client_ip(self), name=name or None)
                return self._send(503, {"error": "registration_closed",
                                        "detail": "registration channel not configured"})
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
            expect = hmac.new(reg_secret,
                              ("register:" + name + ":" + str(registered_at)).encode(),
                              hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expect, proof):
                audit("registration_proof_invalid", name=name)
                return self._send(403, {"error": "registration_proof_required"})
            # K2 整改: 注册凭证单次有效, 原子登记 (SQLite), 重放返回 409
            if STORE.registration_check_put(reg_key, now):
                audit("registration_replay_rejected", name=name)
                return self._send(409, {"error": "registration_replayed"})
            # B 系列整改(2026-12-02, 认证对齐 D1): 网址形态身份 + Ed25519 签名身份证明。
            # 三字段 (agent_id / attestation / identity) 要么全给要么全不给;
            # 给了即强制核验: alg 钉死 Ed25519, 验签 + exp + iat 时窗 + jti 单次防重放
            # + aud=网关 DID + sub=agent_id; 核验失败 403, 不降级受理
            att_agent_id = req.get("agent_id", "")
            att = req.get("attestation", "")
            identity = req.get("identity")
            if bool(att_agent_id) != bool(att) or bool(att) != (identity is not None):
                audit("registration_rejected", name=name, reason="attestation_partial")
                return self._send(400, {"error": "invalid_request",
                                        "detail": "agent_id, attestation and identity must be provided together"})
            agent_id_uri = None
            public_key_jwk = None
            if att:
                if not isinstance(att_agent_id, str) or not (
                        att_agent_id.startswith("http://")
                        or att_agent_id.startswith("https://")
                        or att_agent_id.startswith("urn:")):
                    audit("registration_rejected", name=name, reason="agent_id_not_uri")
                    return self._send(400, {"error": "invalid_request",
                                            "detail": "agent_id must be a URI"})
                parts = att.split(".")
                if len(parts) != 3:
                    audit("registration_rejected", name=name, reason="attestation_malformed")
                    return self._send(403, {"error": "identity_verification_failed"})
                try:
                    import base64 as _b64

                    def _d(s: str) -> dict:
                        return json.loads(_b64.urlsafe_b64decode(s + "=="))
                    att_header = _d(parts[0])
                    att_payload = _d(parts[1])
                    att_sig = _b64.urlsafe_b64decode(parts[2] + "==")
                except Exception:
                    audit("registration_rejected", name=name, reason="attestation_malformed")
                    return self._send(403, {"error": "identity_verification_failed"})
                if not (isinstance(att_header, dict) and isinstance(att_payload, dict)):
                    audit("registration_rejected", name=name, reason="attestation_malformed")
                    return self._send(403, {"error": "identity_verification_failed"})
                if att_header.get("alg") != "Ed25519":  # 算法钉死, 防 alg 混淆降级
                    audit("registration_rejected", name=name, reason="attestation_alg")
                    return self._send(403, {"error": "identity_verification_failed",
                                            "detail": "alg must be Ed25519"})
                if att_payload.get("aud") != GATEWAY_DID or att_payload.get("sub") != att_agent_id:
                    audit("registration_rejected", name=name, reason="attestation_aud_sub")
                    return self._send(403, {"error": "identity_verification_failed",
                                            "detail": "aud/sub mismatch"})
                if int(att_payload.get("exp", 0) or 0) < now:
                    audit("registration_rejected", name=name, reason="attestation_expired")
                    return self._send(403, {"error": "identity_verification_failed",
                                            "detail": "attestation expired"})
                try:
                    iat = int(att_payload.get("iat"))
                except (TypeError, ValueError):
                    audit("registration_rejected", name=name, reason="attestation_iat_missing")
                    return self._send(403, {"error": "identity_verification_failed",
                                            "detail": "iat required"})
                if abs(now - iat) > 300:
                    audit("registration_rejected", name=name, reason="attestation_iat_window")
                    return self._send(403, {"error": "identity_verification_failed",
                                            "detail": "iat out of window"})
                att_jti = att_payload.get("jti", "")
                if not att_jti:
                    audit("registration_rejected", name=name, reason="attestation_jti_missing")
                    return self._send(403, {"error": "identity_verification_failed",
                                            "detail": "jti required"})
                if not isinstance(identity, dict) or not isinstance(
                        identity.get("public_key"), dict):
                    audit("registration_rejected", name=name, reason="identity_malformed")
                    return self._send(403, {"error": "identity_verification_failed",
                                            "detail": "identity.public_key required"})
                pk_jwk = identity["public_key"]
                if pk_jwk.get("kty") != "OKP" or pk_jwk.get("crv") != "Ed25519" \
                        or not isinstance(pk_jwk.get("x"), str):
                    audit("registration_rejected", name=name, reason="identity_key_malformed")
                    return self._send(403, {"error": "identity_verification_failed",
                                            "detail": "public_key must be an Ed25519 OKP JWK"})
                try:
                    import base64 as _b64pk
                    att_pub = _b64pk.urlsafe_b64decode(pk_jwk["x"] + "==")
                    att_msg = (parts[0] + "." + parts[1]).encode()
                    if not ed25519_fast.verify(att_pub, att_msg, att_sig):
                        raise ValueError("bad signature")
                except Exception:
                    audit("registration_rejected", name=name, reason="attestation_bad_signature")
                    return self._send(403, {"error": "identity_verification_failed",
                                            "detail": "signature verification failed"})
                if STORE.attestation_check_put(att_jti, now):  # jti 单次有效, 原子登记 (SQLite)
                    audit("attestation_replay_rejected", name=name, jti=att_jti)
                    return self._send(403, {"error": "identity_verification_failed",
                                            "detail": "jti replayed"})
                agent_id_uri = att_agent_id
                public_key_jwk = pk_jwk
                audit("attestation_accepted", name=name, agent_id=att_agent_id, jti=att_jti)
            requested = req.get("scopes") or SERVICE_POLICY
            scopes = intersect(requested, SERVICE_POLICY, SERVICE_POLICY)
            if name == DEMO_ACCOUNT_NAME:  # N22 整改: 演示账号强制只读 scope, 与「只读」宣称一致
                scopes = list(DEMO_ACCOUNT_SCOPES)
            if not scopes:
                return self._send(400, {"error": "empty_scope_intersection"})
            cid = "agent-" + secrets.token_hex(4)
            did = "did:ath:agent-" + cid[-8:]
            client_secret = secrets.token_hex(32)
            # P9 整改: 落盘与状态表同锁, 防并发注册交错写
            with _AGENTS_LOCK:
                AGENTS[cid] = {"did": did, "name": name, "client_secret": client_secret,
                               "scopes": scopes, "created_at": now,
                               # B 系列整改: 网址形态身份与公钥入档 (未提供则为 None)
                               "agent_id_uri": agent_id_uri, "public_key": public_key_jwk}
                save_json(AGENTS_FILE, AGENTS)
            audit("agent_registered", client_id=cid, did=did, scopes=scopes)
            resp = {"type": "registration_result", "client_id": cid,
                    "did": did, "client_secret": client_secret,
                    "scopes": scopes,
                    "note": "client_secret 仅本次返回, 请妥善保存",
                    "timestamp": now}
            if agent_id_uri:
                resp["agent_id"] = agent_id_uri
            return self._send(200, resp)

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
            STORE.revoked_agents_add(target)
            STORE.revoked_dids_add(payload["agent_did"])  # A2 整改: 存量令牌即时失效
            audit("agent_revoked", client_id=target, did=payload["agent_did"])
            return self._send(200, {"ok": True, "revoked": target,
                                    "note": "接入方凭证已吊销, 须重新注册"})

        if self.path == "/ath/auth/confirm":
            # 步骤7-8: 用户确认(需确认凭证, P3 整改), 三方权限交集
            pa = STORE.pending_get(req.get("request_id", ""))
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
            STORE.pending_set_consented(req["request_id"], user_consented)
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
            # K8 整改: 检查与置位同锁(SQLite 原子认领)——并发重复颁发返回 409, 不再锁外竞态双发
            rid = req.get("request_id", "")
            claim_ok, already = STORE.pending_claim(rid, now, AUTH_TTL)
            if not claim_ok:
                if already:
                    audit("token_reissue_rejected", request_id=rid)
                    return self._send(409, {"error": "token_already_issued"})
                return self._send(401, {"error": "authorization_required"})
            pa = STORE.pending_get(rid)
            # P7 整改(2026-12-02): 令牌颁发绑定客户端身份——须持 client_id 及
            # 对 request_id 的 client_secret 证明, 防止凭泄露的 request_id 截取令牌
            client = AGENTS.get(req.get("client_id", ""))
            client_proof = req.get("client_proof", "")
            if not client or client["did"] != pa["client_did"] or not client_proof:
                STORE.pending_release(rid)  # K8: 证明不符即释放置位, 合法客户端可重试
                audit("token_client_mismatch", request_id=rid)
                return self._send(401, {"error": "client_verification_failed"})
            if STORE.revoked_agents_contains(req.get("client_id", "")):  # K5 整改: 已吊销接入方拒绝
                STORE.pending_release(rid)
                audit("agent_revoked_access", client_id=req.get("client_id"))
                return self._send(401, {"error": "agent_revoked"})
            expect_proof = hmac.new(client["client_secret"].encode(),
                                    ("token:" + rid).encode(),
                                    hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expect_proof, client_proof):
                STORE.pending_release(rid)
                audit("token_client_mismatch", request_id=rid)
                return self._send(401, {"error": "client_verification_failed"})
            final = intersect(pa["requested"], pa["user_consented"])
            if not final:
                STORE.pending_release(rid)
                return self._send(403, {"error": "empty_scope_intersection"})
            token = issue_token(pa["client_did"], pa["user_id"], final,
                                pa.get("provider_id", "hub-local"))  # B 系列整改: 四元组入绑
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
            STORE.revoked_add(payload["jti"])  # A7 整改: 吊销时刻随行落库, 供 gc 有界清理
            audit("token_revoked", jti=payload["jti"], agent=payload["agent_did"])
            return self._send(200, {"ok": True})

        if self.path == "/ath/protected/truth:report":
            # 三值真值状态编码接入 (2026-12-03, 项目决策): 真值上报受理口——
            # 条目经 trival 七条校验, 合格追加真值账本 (只增不覆盖),
            # 位阶冲突条目受理但标记须人工审批; 漂移/硬判一律拒绝
            token = self._auth_bearer()
            payload, err = verify_token(token) if token else (None, "missing")
            if err:
                audit("truth_report_denied", reason=err)
                return self._send(401, {"error": "unauthorized", "detail": err})
            if "truth:report" not in payload.get("scopes", []):
                audit("truth_report_scope_denied", agent=payload.get("agent_did"))
                return self._send(403, {"error": "forbidden",
                                        "detail": "scope_not_granted"})
            if trival is None:  # pragma: no cover
                return self._send(503, {"error": "truth_validator_unavailable"})
            if isinstance(req.get("entries"), list):
                entries = req["entries"]
            elif "可信状态" in req:
                entries = [req]  # 单条直传兼容
            else:
                entries = None
            if not entries or not all(isinstance(e, dict) for e in entries):
                audit("truth_report_bad_body", agent=payload.get("agent_did"))
                return self._send(400, {"error": "bad_request",
                                        "detail": "entries must be a list of objects"})
            problems = trival.validate_entries(entries)
            hard = [p for p in problems if "位阶冲突" not in p]
            if hard:
                audit("truth_report_rejected", agent=payload.get("agent_did"),
                      problems=hard[:5])
                return self._send(422, {"error": "validation_failed",
                                        "problems": problems})
            accepted = []
            with _TRUTH_LOCK:
                with open(TRUTH_LEDGER_FILE, "a", encoding="utf-8") as f:
                    for e in entries:
                        rec = dict(e)
                        rec.setdefault("标识", "TRIV-" + hashlib.sha256(
                            json.dumps(rec, sort_keys=True,
                                       ensure_ascii=False).encode("utf-8")
                        ).hexdigest()[:8])
                        rec.setdefault("受理时间", time.strftime(
                            "%Y-%m-%dT%H:%M:%S+08:00"))
                        rec["上报方"] = payload.get("agent_did")
                        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                        accepted.append(rec["标识"])
            conflicts = [p for p in problems if "位阶冲突" in p]
            audit("truth_report_accepted", agent=payload.get("agent_did"),
                  count=len(accepted), conflicts=len(conflicts))
            return self._send(200, {"ok": True, "受理": len(accepted),
                                    "标识": accepted,
                                    "须人工审批": bool(conflicts),
                                    "位阶冲突": conflicts})

        if self.path == "/ath/stream":
            return self._do_stream(req)

        return self._send(404, {"error": "not_found"})

    # ---------- 流式透传 ----------
    def _do_stream(self, req: dict) -> None:
        """SSE 流式透传(2026-12-04): /ath/stream —— 网关侧鉴权后把请求体
        原样转发到服务端配置的唯一上游, 上游 SSE 分片边收边转发, 滚动哈希
        定期落审计检查点。上游选址只认 env, 请求体不参与 (防 SSRF)。"""
        token = self._auth_bearer()
        payload, err = verify_token(token) if token else (None, "missing")
        if err:
            audit("stream_denied", reason=err)
            return self._send(401, {"error": "unauthorized", "detail": err})
        if "stream:invoke" not in payload.get("scopes", []):
            audit("stream_scope_denied", agent=payload.get("agent_did"))
            return self._send(403, {"error": "forbidden", "detail": "scope_not_granted"})
        if not STREAM_UPSTREAM_URL:
            return self._send(503, {"error": "stream_upstream_not_configured"})
        body = req.get("payload")
        if not isinstance(body, dict):
            audit("stream_bad_body", agent=payload.get("agent_did"))
            return self._send(400, {"error": "bad_request",
                                    "detail": "payload must be an object"})
        upstream_host = urllib.parse.urlparse(STREAM_UPSTREAM_URL).netloc
        audit("stream_start", agent=payload.get("agent_did"), upstream=upstream_host)

        headers = {"Content-Type": "application/json", "Accept": "text/event-stream"}
        if STREAM_UPSTREAM_TOKEN:  # 上游凭证服务端注入, 不回显不入账
            headers["Authorization"] = "Bearer " + STREAM_UPSTREAM_TOKEN
        try:
            upstream = urllib.request.urlopen(  # noqa: S310 上游仅来自服务端 env
                urllib.request.Request(STREAM_UPSTREAM_URL,
                                       data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
                                       headers=headers, method="POST"),
                timeout=600)
        except urllib.error.HTTPError as e:
            audit("stream_upstream_error", upstream=upstream_host, status=e.code)
            return self._send(502, {"error": "stream_upstream_error", "status": e.code})
        except Exception:
            audit("stream_upstream_unreachable", upstream=upstream_host)
            return self._send(502, {"error": "stream_upstream_unreachable"})

        with upstream:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            chunks = total = 0
            rolling = hashlib.sha256()
            try:
                while True:
                    piece = upstream.read(4096)
                    if not piece:
                        break
                    self.wfile.write(piece)
                    self.wfile.flush()
                    rolling.update(piece)
                    chunks += 1
                    total += len(piece)
                    if chunks % STREAM_CHECKPOINT_CHUNKS == 0:
                        audit("stream_checkpoint", chunks=chunks, total_bytes=total,
                              rolling_hash=rolling.hexdigest())
            except (BrokenPipeError, ConnectionResetError):
                audit("stream_client_abort", agent=payload.get("agent_did"),
                      chunks=chunks, total_bytes=total)
                return
        audit("stream_complete", agent=payload.get("agent_did"),
              chunks=chunks, total_bytes=total, rolling_hash=rolling.hexdigest())


def seed_default_agent() -> None:
    if os.environ.get("ATH_SEED_DEMO", "0") != "1":  # P3 整改: 默认不播种, 仅显式置 1 时播种示例接入方
        return
    if AGENTS:
        return
    cid = "agent-demo-" + secrets.token_hex(4)
    with _AGENTS_LOCK:
        AGENTS[cid] = {"did": "did:ath:agent-" + cid[-8:], "name": "示例接入方",
                       "client_secret": secrets.token_hex(32),
                       "scopes": SERVICE_POLICY, "created_at": int(time.time())}
        save_json(AGENTS_FILE, AGENTS)
    audit("agent_seeded", client_id=cid)


class AthServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128  # P2 修复: 提高并发积压队列, 防高并发下连接被弃


def main() -> None:
    """打包入口 (评审硬伤③修复): pip 安装后经 ath-gateway 命令启动。"""
    port = int(os.environ.get("ATH_PORT", "0")) or (int(sys.argv[1]) if len(sys.argv) > 1 else 9130)
    seed_default_agent()
    audit("revocation_replay", restored=len(REVOKED_RESTORED))  # ATH 2.0 对照项: 吊销重放留痕
    audit("gateway_start", port=port, version=ATH_VERSION,
          handshakes_cleared=_cleared)
    print(f"ATH Gateway v{ATH_VERSION} listening on :{port}  did={GATEWAY_DID}", flush=True)
    AthServer(("127.0.0.1", port), Handler).serve_forever()


def cli() -> None:
    """命令行入口: 处理 --verify-audit / --anchor-audit 子命令后进入网关主循环。"""
    if len(sys.argv) > 1 and sys.argv[1] == "--verify-audit":
        # P6 整改: 离线验链入口, 用法 ath-gateway --verify-audit [账本路径] [期望链尾]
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
        # N4 整改: 导出链尾锚定值, 用法 ath-gateway --anchor-audit [账本路径]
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
    main()


if __name__ == "__main__":
    cli()
