#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SQLite 状态外置存储 · 评审硬伤②④修复 (2026-12-02)
握手态/待确认授权/防重放/预授权登记/限流/吊销名单全部落 SQLite (WAL),
进程重启后除握手态外均不丢; 多进程共享同一状态库即具备横向扩地基。
线程安全: 单连接 + 进程内锁; 跨进程并发由 SQLite WAL + busy_timeout 兜底。
重启语义: 握手态启动即清 (部署手册既定口径, 在役握手本为短时态);
吊销名单从审计账本重放恢复 (由调用方在启动时执行)。
"""
import json
import os
import sqlite3
import threading
import time
from typing import Any, Optional

_SCHEMA = """
CREATE TABLE IF NOT EXISTS handshakes (
    hs_id TEXT PRIMARY KEY, client_did TEXT, nonce_a TEXT, nonce_b TEXT,
    verified INTEGER DEFAULT 0, ts INTEGER);
CREATE TABLE IF NOT EXISTS pending_auth (
    request_id TEXT PRIMARY KEY, client_did TEXT, user_id TEXT,
    requested TEXT, user_consented TEXT, pre TEXT, ts INTEGER,
    issued INTEGER DEFAULT 0, provider_id TEXT DEFAULT 'hub-local');
CREATE TABLE IF NOT EXISTS used_nonces (nonce TEXT PRIMARY KEY, ts INTEGER);
CREATE TABLE IF NOT EXISTS used_preauth (pre TEXT PRIMARY KEY, ts INTEGER);
CREATE TABLE IF NOT EXISTS used_registrations (reg_key TEXT PRIMARY KEY, ts INTEGER);
CREATE TABLE IF NOT EXISTS used_attestations (jti TEXT PRIMARY KEY, ts INTEGER);
CREATE TABLE IF NOT EXISTS rate_events (ip TEXT, ts INTEGER);
CREATE INDEX IF NOT EXISTS idx_rate_ip_ts ON rate_events(ip, ts);
CREATE TABLE IF NOT EXISTS rate_audited (ip TEXT PRIMARY KEY, ts INTEGER);
CREATE TABLE IF NOT EXISTS revoked (jti TEXT PRIMARY KEY, ts INTEGER);
CREATE TABLE IF NOT EXISTS revoked_agents (client_id TEXT PRIMARY KEY, ts INTEGER);
CREATE TABLE IF NOT EXISTS revoked_dids (did TEXT PRIMARY KEY, ts INTEGER);
"""


class StateStore:
    def __init__(self, path: str) -> None:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False, timeout=10)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA busy_timeout=10000")
        self._conn.executescript(_SCHEMA)
        # 既有库升级: pending_auth 补 issued 列 (K8 同锁颁发), 已有则忽略
        try:
            self._conn.execute("ALTER TABLE pending_auth ADD COLUMN issued INTEGER DEFAULT 0")
        except sqlite3.OperationalError:
            pass
        # B 系列整改(2026-12-02, 认证对齐): pending_auth 补 provider_id 列 (令牌四元组绑定)
        try:
            self._conn.execute(
                "ALTER TABLE pending_auth ADD COLUMN provider_id TEXT DEFAULT 'hub-local'")
        except sqlite3.OperationalError:
            pass
        self._conn.commit()

    # ---------- 握手态 ----------
    def handshake_put(self, hs_id: str, client_did: str, nonce_a: str,
                      nonce_b: str, ts: int) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO handshakes VALUES (?,?,?,?,0,?)",
                (hs_id, client_did, nonce_a, nonce_b, ts))
            self._conn.commit()

    def handshake_get(self, hs_id: str) -> Optional[dict]:
        with self._lock:
            row = self._conn.execute(
                "SELECT client_did, nonce_a, nonce_b, verified, ts FROM handshakes WHERE hs_id=?",
                (hs_id,)).fetchone()
        if not row:
            return None
        return {"client_did": row[0], "nonce_a": row[1], "nonce_b": row[2],
                "verified": bool(row[3]), "ts": row[4]}

    def handshake_mark_verified(self, hs_id: str) -> bool:
        """原子置位; 返回是否本进程首次置位 (已置位返回 False)。"""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE handshakes SET verified=1 WHERE hs_id=? AND verified=0", (hs_id,))
            self._conn.commit()
            return cur.rowcount > 0

    def handshakes_clear(self) -> int:
        """重启语义: 握手态启动即清, 返回清除条数。"""
        with self._lock:
            cur = self._conn.execute("DELETE FROM handshakes")
            self._conn.commit()
            return cur.rowcount

    # ---------- 待确认授权 ----------
    def pending_put(self, request_id: str, client_did: str, user_id: str,
                    requested: list, pre: str, ts: int,
                    provider_id: str = "hub-local") -> None:
        # B 系列整改(2026-12-02, 认证对齐): provider_id 入库, 令牌四元组绑定
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO pending_auth"
                " (request_id, client_did, user_id, requested, user_consented, pre, ts, provider_id)"
                " VALUES (?,?,?,?,NULL,?,?,?)",
                (request_id, client_did, user_id,
                 json.dumps(requested, ensure_ascii=False), pre, ts, provider_id))
            self._conn.commit()

    def pending_get(self, request_id: str) -> Optional[dict]:
        with self._lock:
            row = self._conn.execute(
                "SELECT client_did, user_id, requested, user_consented, pre, ts, provider_id"
                " FROM pending_auth WHERE request_id=?", (request_id,)).fetchone()
        if not row:
            return None
        return {"client_did": row[0], "user_id": row[1],
                "requested": json.loads(row[2] or "[]"),
                "user_consented": json.loads(row[3]) if row[3] else None,
                "pre": row[4], "ts": row[5],
                "provider_id": row[6] if len(row) > 6 and row[6] else "hub-local"}

    def pending_set_consented(self, request_id: str, scopes: list) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE pending_auth SET user_consented=? WHERE request_id=?",
                (json.dumps(scopes, ensure_ascii=False), request_id))
            self._conn.commit()

    def pending_pop(self, request_id: str) -> Optional[dict]:
        pa = self.pending_get(request_id)
        if pa is not None:
            with self._lock:
                self._conn.execute("DELETE FROM pending_auth WHERE request_id=?", (request_id,))
                self._conn.commit()
        return pa

    def pending_claim(self, request_id: str, now: int, auth_ttl: int) -> tuple:
        """K8 整改: 令牌颁发检查与置位同锁原子完成。
        返回 (是否认领成功, 是否已被颁发过)——并发重复颁发返回 (False, True)。"""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE pending_auth SET issued=1 WHERE request_id=? AND ts>=?"
                " AND user_consented IS NOT NULL AND issued=0",
                (request_id, now - auth_ttl))
            self._conn.commit()
            if cur.rowcount > 0:
                return True, False
            row = self._conn.execute(
                "SELECT issued FROM pending_auth WHERE request_id=?", (request_id,)).fetchone()
            return False, bool(row and row[0])

    def pending_release(self, request_id: str) -> None:
        """K8 整改: 认领后校验失败即释放置位, 合法客户端可重试。"""
        with self._lock:
            self._conn.execute(
                "UPDATE pending_auth SET issued=0 WHERE request_id=?", (request_id,))
            self._conn.commit()

    # ---------- 防重放 ----------
    def nonce_check_put(self, nonce: str, ts: int) -> bool:
        """原子登记; 返回 True 表示 nonce 为重放 (已存在)。"""
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO used_nonces VALUES (?,?) ON CONFLICT(nonce) DO NOTHING",
                (nonce, ts))
            self._conn.commit()
            return cur.rowcount == 0

    def preauth_check_put(self, pre: str, ts: int) -> bool:
        """原子登记; 返回 True 表示预授权凭证为重放。"""
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO used_preauth VALUES (?,?) ON CONFLICT(pre) DO NOTHING",
                (pre, ts))
            self._conn.commit()
            return cur.rowcount == 0

    def registration_check_put(self, reg_key: str, ts: int) -> bool:
        """K2 整改: 注册凭证原子登记; 返回 True 表示凭证为重放 (已存在)。"""
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO used_registrations VALUES (?,?) ON CONFLICT(reg_key) DO NOTHING",
                (reg_key, ts))
            self._conn.commit()
            return cur.rowcount == 0

    def attestation_check_put(self, jti: str, ts: int) -> bool:
        """B 系列整改(2026-12-02, 认证对齐): 身份证明 jti 原子登记;
        返回 True 表示 jti 为重放 (已存在), 单次有效防重放。"""
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO used_attestations VALUES (?,?) ON CONFLICT(jti) DO NOTHING",
                (jti, ts))
            self._conn.commit()
            return cur.rowcount == 0

    # ---------- 限流 (滑动窗口) ----------
    def rate_allow(self, ip: str, now: int, limit: int, window: int) -> tuple:
        """滑动窗口限流。返回 (是否放行, 是否记审计)——每 IP 每窗口仅首条超限记审计。"""
        with self._lock:
            self._conn.execute("DELETE FROM rate_events WHERE ts <= ?", (now - window,))
            (cnt,) = self._conn.execute(
                "SELECT COUNT(*) FROM rate_events WHERE ip=? AND ts > ?",
                (ip, now - window)).fetchone()
            if cnt >= limit:
                row = self._conn.execute(
                    "SELECT ts FROM rate_audited WHERE ip=?", (ip,)).fetchone()
                last = row[0] if row else None
                should_audit = last is None or now - last >= window
                if should_audit:
                    self._conn.execute(
                        "INSERT INTO rate_audited VALUES (?,?) ON CONFLICT(ip) DO UPDATE SET ts=?",
                        (ip, now, now))
                self._conn.commit()
                return False, should_audit
            self._conn.execute("INSERT INTO rate_events VALUES (?,?)", (ip, now))
            self._conn.commit()
            return True, False

    # ---------- 吊销名单 ----------
    def revoked_add(self, jti: str, ts: Optional[int] = None) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO revoked VALUES (?,?) ON CONFLICT(jti) DO NOTHING",
                (jti, ts or int(time.time())))
            self._conn.commit()

    def revoked_contains(self, jti: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM revoked WHERE jti=?", (jti,)).fetchone()
        return row is not None

    def revoked_restore(self, jtis: list) -> None:
        if not jtis:
            return
        now = int(time.time())
        with self._lock:
            self._conn.executemany(
                "INSERT INTO revoked VALUES (?,?) ON CONFLICT(jti) DO NOTHING",
                [(j, now) for j in jtis])
            self._conn.commit()

    # ---------- 接入方吊销 (K5 整改) ----------
    def revoked_agents_add(self, client_id: str, ts: Optional[int] = None) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO revoked_agents VALUES (?,?) ON CONFLICT(client_id) DO NOTHING",
                (client_id, ts or int(time.time())))
            self._conn.commit()

    def revoked_agents_contains(self, client_id: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM revoked_agents WHERE client_id=?", (client_id,)).fetchone()
        return row is not None

    def revoked_agents_restore(self, client_ids: list) -> None:
        if not client_ids:
            return
        now = int(time.time())
        with self._lock:
            self._conn.executemany(
                "INSERT INTO revoked_agents VALUES (?,?) ON CONFLICT(client_id) DO NOTHING",
                [(c, now) for c in client_ids])
            self._conn.commit()

    # ---------- 接入方 DID 吊销名单 (A2 整改) ----------
    def revoked_dids_add(self, did: str, ts: Optional[int] = None) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO revoked_dids VALUES (?,?) ON CONFLICT(did) DO NOTHING",
                (did, ts or int(time.time())))
            self._conn.commit()

    def revoked_dids_contains(self, did: Any) -> bool:
        if not did:
            return False
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM revoked_dids WHERE did=?", (did,)).fetchone()
        return row is not None

    def revoked_dids_restore(self, dids: list) -> None:
        if not dids:
            return
        now = int(time.time())
        with self._lock:
            self._conn.executemany(
                "INSERT INTO revoked_dids VALUES (?,?) ON CONFLICT(did) DO NOTHING",
                [(d, now) for d in dids])
            self._conn.commit()

    # ---------- 过期清理 ----------
    def cleanup(self, now: int, handshake_ttl: int, auth_ttl: int,
                preauth_ttl: int, rate_window: int = 60,
                registration_ttl: int = 600,
                token_ttl: int = 3600) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM handshakes WHERE ts > 0 AND ts < ?",
                               (now - handshake_ttl,))
            self._conn.execute("DELETE FROM pending_auth WHERE ts < ?",
                               (now - auth_ttl,))
            self._conn.execute("DELETE FROM used_nonces WHERE ts < ?",
                               (now - handshake_ttl,))
            self._conn.execute("DELETE FROM used_preauth WHERE ts < ?",
                               (now - preauth_ttl,))
            self._conn.execute("DELETE FROM used_registrations WHERE ts < ?",
                               (now - registration_ttl,))
            self._conn.execute("DELETE FROM rate_events WHERE ts <= ?",
                               (now - rate_window,))
            # A7 整改(2026-12-02, 深扫): jti 吊销名单有界化——超过 2×token_ttl 的
            # 吊销登记清理(对应令牌早已过期, 保留无安全意义)
            self._conn.execute("DELETE FROM revoked WHERE ts < ?",
                               (now - 2 * token_ttl,))
            self._conn.commit()
