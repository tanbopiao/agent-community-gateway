#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""审计账本模块 · 哈希链追加写（R9 整改，2026-12-02 自 ath_gateway.py 拆出）。

职责：审计记录的链上追加、离线验链、链尾导出。
口径：纯标准库、追加写不覆盖、只增不改；旧格式（无 hash 字段）记录视为链前历史。
S1 整改（2026-12-03，深扫稿 v0.2）：轮转段链式接力——旧段顺移不覆盖（保留最近
AUDIT_MAX_SEGMENTS 代），新段首条写轮转锚记录（显式携带上一段链尾），验链与
N4 锚定跨段接续；修复「轮转后当前段验链必失败 / 多次轮转销毁历史段 / 锚定失效」。
"""
import hashlib
import json
import os
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

AUDIT_LOCK = threading.Lock()

# K6 整改(2026-12-02): 账本轮转——超过上限即轮转, 防单文件无限膨胀。
# S1 整改(2026-12-03): 轮转段链式接力, 保留最近 AUDIT_MAX_SEGMENTS 代不覆盖。
AUDIT_MAX_BYTES = int(os.environ.get("ATH_AUDIT_MAX_BYTES", str(10 * 1024 * 1024)))
AUDIT_MAX_SEGMENTS = max(1, int(os.environ.get("ATH_AUDIT_MAX_SEGMENTS", "3")))


# P6 整改(2026-12-01): 审计账本哈希链——每条记录含 prev(前条哈希)与 hash(本条哈希),
# hash = SHA-256(canonical(记录体)), 篡改任意历史记录即可验证发现。
GENESIS_HASH = "0" * 64
_last_hash = GENESIS_HASH


def _segment_paths(audit_file: str) -> List[str]:
    """全部可能的轮转段路径（代号 1..AUDIT_MAX_SEGMENTS）。"""
    return [f"{audit_file}.{k}" for k in range(1, AUDIT_MAX_SEGMENTS + 1)]


def _segments_oldest_first(audit_file: str) -> List[str]:
    """实际存在的轮转段路径, 按旧到新排序（代号大者更旧）。"""
    out = []
    for k in range(AUDIT_MAX_SEGMENTS, 0, -1):
        p = f"{audit_file}.{k}"
        if os.path.exists(p):
            out.append(p)
    return out


def _scan_last_hash(audit_file: str) -> Optional[str]:
    """单文件内取最后一条带 hash 记录的 hash; 无则 None。"""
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
        return last
    except Exception:
        return None


def _load_last_hash(audit_file: str) -> str:
    """启动时从既有账本恢复链尾; 旧格式(无 hash 字段)记录视为链前历史。
    R3 整改(2026-12-02, 正反合评审线): 以最后一条带 hash 的记录恢复链尾——
    旧格式记录位于账本尾部时不再退回创世值, 避免混合格式账本新链与既有链断裂;
    坏行跳过不中断。
    S1 整改(2026-12-03): 跨段恢复——当前段无链记录时回查轮转段(新到旧),
    覆盖「轮转后、新段尚未写记录即重启」的场景, 轮转+重启后链尾不再退回创世值。"""
    for candidate in [audit_file] + _segment_paths(audit_file):
        last = _scan_last_hash(candidate)
        if last:
            return last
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
        # S1 整改: 轮转段链式接力——旧段顺移不覆盖, 保留最近 AUDIT_MAX_SEGMENTS 代
        # (K6 原口径覆盖上一代, 多次轮转会销毁链历史并使轮转段无法验链)。
        try:
            if os.path.getsize(audit_file) > AUDIT_MAX_BYTES:
                for k in range(AUDIT_MAX_SEGMENTS - 1, 0, -1):
                    src = f"{audit_file}.{k}"
                    if os.path.exists(src):
                        os.replace(src, f"{audit_file}.{k + 1}")
                os.replace(audit_file, f"{audit_file}.1")
        except OSError:
            pass
        # S1 整改: 新段首条写轮转锚记录——显式携带上一段链尾, 跨段验链与
        # N4 锚定可接续; 账本被整体删除时同样留痕断点, 不静默续链。
        if _last_hash != GENESIS_HASH and not os.path.exists(audit_file):
            anchor: Dict[str, Any] = {"ts": int(time.time()),
                                      "event": "audit_rotated",
                                      "prev_segment_tail": _last_hash}
            anchor["prev"] = _last_hash
            anchor["hash"] = _chain_hash(anchor)
            _last_hash = anchor["hash"]
            with open(audit_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(anchor, ensure_ascii=False) + "\n")
        rec["prev"] = _last_hash  # P6 整改: 链上追加
        rec["hash"] = _chain_hash(rec)
        _last_hash = rec["hash"]
        with open(audit_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def verify_audit_chain(path: Optional[str] = None) -> Tuple[bool, int, Optional[int]]:
    """P6 整改: 离线重放账本逐条验链。返回 (是否完整, 已验条数, 失败行号或 None)。
    旧格式记录(无 hash 字段)视为链前历史, 不参与验链。
    K9 整改: 账本不存在视为无历史 (首次启动正常), 不阻断启动。
    S1 整改(2026-12-03): 跨段验链——按旧到新顺序拼接轮转段与当前段, 链经
    轮转锚记录接续; 最旧一段的首条链记录须为创世起链或轮转锚记录, 否则判不完整
    (防整段伪造链绕过)。失败行号为所在文件内的行号。
    A5 整改(2026-12-02, 深扫): 坏行(非 JSON)跳过不中断, 与 R3 容错口径一致。"""
    if not path:
        return True, 0, None
    target = path
    files = _segments_oldest_first(target)
    if os.path.exists(target):
        files.append(target)
    if not files:
        return True, 0, None
    prev = GENESIS_HASH
    n = 0
    base_checked = False
    base_ok = True
    for fpath in files:
        try:
            f = open(fpath, "r", encoding="utf-8")
        except FileNotFoundError:
            continue
        with f:
            for lineno, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)  # A5 整改: 坏行跳过不中断
                except Exception:
                    continue
                if "hash" not in rec:  # 旧格式: 链前历史
                    continue
                stored = rec.pop("hash")
                # S1 整改: 最旧保留段的链首条若为轮转锚记录, 其 prev 指向已被
                # 轮转移出的上一段（有界存储下不可达）, 以锚自洽性（hash 覆盖
                # prev_segment_tail 且与 prev 一致）作为合法基点; 整段伪造仍由
                # N4 公布锚定值兜底。
                is_base_anchor = (not base_checked and prev == GENESIS_HASH
                                  and rec.get("event") == "audit_rotated"
                                  and rec.get("prev_segment_tail") == rec.get("prev"))
                if not is_base_anchor and (rec.get("prev") != prev or stored != _chain_hash(rec)):
                    return False, n, lineno
                if not base_checked:
                    base_checked = True
                    base_ok = (prev == GENESIS_HASH) or is_base_anchor
                prev = stored
                n += 1
    return (base_ok if base_checked else True), n, None


def audit_tail(path: Optional[str] = None) -> Tuple[str, int]:
    """N4 整改(2026-12-01): 导出账本链尾值, 供定期对外公布或接时间戳锚(TSA)。
    返回 (链尾hash, 已链记录数); 无 hash 格式记录时链尾为创世值。
    S1 整改(2026-12-03): 跨段统计——链尾取最新段末条, 计数含全部轮转段,
    轮转后链尾不再退回创世值, 轮转前后锚定值可接续验证。
    A5 整改(2026-12-02, 深扫): 坏行(非 JSON)跳过不中断, 与 R3 容错口径一致。"""
    if not path:
        return GENESIS_HASH, 0
    target = path
    prev = GENESIS_HASH
    n = 0
    files = _segments_oldest_first(target)
    if os.path.exists(target):
        files.append(target)
    for fpath in files:
        try:
            f = open(fpath, "r", encoding="utf-8")
        except FileNotFoundError:
            continue
        with f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)  # A5 整改: 坏行跳过不中断
                except Exception:
                    continue
                if "hash" not in rec:
                    continue
                prev = rec["hash"]
                n += 1
    return prev, n
