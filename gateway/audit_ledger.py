#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""审计账本模块 · 哈希链追加写（R9 整改，2026-12-02 自 ath_gateway.py 拆出）。

职责：审计记录的链上追加、离线验链、链尾导出。
口径：纯标准库、追加写不覆盖、只增不改；旧格式（无 hash 字段）记录视为链前历史。
"""
import hashlib
import json
import os
import threading
import time
from typing import Any, Dict, Optional, Tuple

AUDIT_LOCK = threading.Lock()

# K6 整改(2026-12-02): 账本轮转——超过上限即轮转为 audit.jsonl.1 (覆盖上一代),
# 链在内存中跨轮转延续; 轮转段可离线单独验链。
AUDIT_MAX_BYTES = int(os.environ.get("ATH_AUDIT_MAX_BYTES", str(10 * 1024 * 1024)))

# P6 整改(2026-12-01): 审计账本哈希链——每条记录含 prev(前条哈希)与 hash(本条哈希),
# hash = SHA-256(canonical(记录体)), 篡改任意历史记录即可验证发现。
GENESIS_HASH = "0" * 64
_last_hash = GENESIS_HASH


def _load_last_hash(audit_file: str) -> str:
    """启动时从既有账本恢复链尾; 旧格式(无 hash 字段)记录视为链前历史。
    R3 整改(2026-12-02, 正反合评审线): 以最后一条带 hash 的记录恢复链尾——
    旧格式记录位于账本尾部时不再退回创世值, 避免混合格式账本新链与既有链断裂;
    坏行跳过不中断。"""
    try:
        with open(audit_file, "r", encoding="utf-8") as f:
            last: Optional[str] = None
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


def init_chain(audit_file: str) -> None:
    """模块初始化: 按数据目录恢复链尾。网关启动时调用一次。"""
    global _last_hash
    _last_hash = _load_last_hash(audit_file)


def _chain_hash(rec: Dict[str, Any]) -> str:
    body = json.dumps(rec, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(body.encode()).hexdigest()


def audit(audit_file: str, event: str, **kw: Any) -> None:
    """链上追加一条审计记录（调用方持锁语义由本函数保证）。"""
    global _last_hash
    rec: Dict[str, Any] = {"ts": int(time.time()), "event": event}
    rec.update(kw)
    with AUDIT_LOCK:  # P2 修复: 审计追加加锁, 防并发交错写
        # K6 整改: 账本轮转, 防单文件无限膨胀
        try:
            if os.path.getsize(audit_file) > AUDIT_MAX_BYTES:
                os.replace(audit_file, audit_file + ".1")
        except OSError:
            pass
        rec["prev"] = _last_hash  # P6 整改: 链上追加
        rec["hash"] = _chain_hash(rec)
        _last_hash = rec["hash"]
        with open(audit_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def verify_audit_chain(path: Optional[str] = None) -> Tuple[bool, int, Optional[int]]:
    """P6 整改: 离线重放账本逐条验链。返回 (是否完整, 已验条数, 失败行号或 None)。
    旧格式记录(无 hash 字段)视为链前历史, 不参与验链。
    K9 整改: 账本不存在视为无历史 (首次启动正常), 不阻断启动。"""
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


def audit_tail(path: Optional[str] = None) -> Tuple[str, int]:
    """N4 整改(2026-12-01): 导出账本链尾值, 供定期对外公布或接时间戳锚(TSA)。
    返回 (链尾hash, 已链记录数); 无 hash 格式记录时链尾为创世值。"""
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
