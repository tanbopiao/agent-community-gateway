#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ath-zifu 桥接件：网关审计账本 → 紫府记忆层（可审计闭环）

- 按字节偏移增量跟踪网关审计账本（audit.jsonl），断点续读，重启不丢不重
- 每条审计记录原样写入紫府事件流（entity=ath-gateway, kind=gateway:<事件名>, org 级）
- 账本哈希链管「记录未被篡改」，紫府事件流管「跨会话可核验回放」——两层独立可验
- 半行容错：账本尾部未写完整的行不消费，留待下轮
- A3 整改(2026-12-02, 深扫)：投喂失败即停在失败记录起点，偏移不再前移——
  记录不丢，下轮从断点重试（原实现失败仍前移 offset，记录永久丢失）
- A6 整改(2026-12-02, 深扫)：账本轮转（os.replace）后先补消费旧段 .1 的未投喂尾部，
  再转向新文件——轮转窗口内的尾部记录不再丢失（原实现只读新文件）
- 环境变量：ATH_AUDIT_FILE、ATH_ZIFU_BRIDGE_STATE、ATH_ZIFU_BRIDGE_POLL、ZIFU_HOME
"""
import json
import os
import sys
import time

AUDIT = os.environ.get("ATH_AUDIT_FILE", "/opt/ath-gateway/data/audit.jsonl")
STATE = os.environ.get("ATH_ZIFU_BRIDGE_STATE", "/opt/ath-gateway/data/zifu-bridge-state.json")
POLL = float(os.environ.get("ATH_ZIFU_BRIDGE_POLL", "30"))

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zifu_scope  # noqa: E402


def load_offset() -> int:
    try:
        with open(STATE, "r", encoding="utf-8") as f:
            return json.load(f).get("offset", 0)
    except Exception:
        return 0


def save_offset(off: int) -> None:
    tmp = STATE + "." + os.urandom(3).hex() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"offset": off, "ts": time.time()}, f)
    os.replace(tmp, STATE)


def feed_record(rec: dict) -> None:
    zifu_scope.write_scoped(
        entity="ath-gateway",
        kind="gateway:" + str(rec.get("event", "unknown")),
        payload=rec,
        source="external",  # 紫府契约仅接受 internal/external；网关账本为外部投喂源
        scope="org",
    )


def consume(path: str, off: int):
    """A3 整改(2026-12-02, 深扫): 消费 path 从 off 起的新增内容。
    返回 (新偏移, 成功投喂条数)。逐行推进偏移——投喂失败即返回失败记录起点,
    偏移不再越过未投喂的记录; 坏行与半行照旧跳过/留待下轮。"""
    with open(path, "rb") as f:
        f.seek(off)
        data = f.read()
    if not data.endswith(b"\n"):  # 半行容错：未写完整的行留待下轮
        data = data[: data.rfind(b"\n") + 1]
    if not data:
        return off, 0
    fed = 0
    pos = off
    for raw in data.splitlines(keepends=True):
        line = raw.strip()
        if not line:
            pos += len(raw)
            continue
        try:
            rec = json.loads(line)
        except Exception:
            pos += len(raw)
            continue
        try:
            feed_record(rec)
            fed += 1
            pos += len(raw)
        except Exception as e:
            print(f"write failed: {type(e).__name__}: {e}", flush=True)
            return pos, fed  # A3: 失败即停, 偏移停在失败记录起点, 下轮重试
    return pos, fed


def poll_once(cur: str, off: int):
    """单轮消费。返回 (当前消费文件, 当前偏移)。
    A6 整改(2026-12-02, 深扫): 当前文件变短即轮转(os.replace)或重建——
    旧段 .1 存在时先补消费其未投喂尾部, 消费完再转向新文件;
    投喂失败停在断点, 下轮续旧段; 无旧段视为账本重建, 从头重放。"""
    size = os.path.getsize(cur)
    if size < off:
        if cur == AUDIT and os.path.exists(AUDIT + ".1"):
            new_off, fed = consume(AUDIT + ".1", off)
            if new_off > off:
                off = new_off
                save_offset(off)
                print(f"fed {fed} rotated-tail records, offset={off}", flush=True)
            if os.path.getsize(AUDIT + ".1") <= off:
                # 旧段尾部已消费完, 转向新文件从头读
                cur = AUDIT
                off = 0
                save_offset(off)
                size = os.path.getsize(cur)
            else:
                size = off  # 旧段未消费完(投喂失败停在断点): 本轮不动新文件, 下轮续旧段
        else:
            off = 0  # 账本被重建：从头重放
            save_offset(off)
            size = os.path.getsize(cur)
    if size > off:
        new_off, fed = consume(cur, off)
        if new_off > off:
            off = new_off
            save_offset(off)
            print(f"fed {fed} audit records, offset={off}", flush=True)
    return cur, off


def main() -> None:
    off = load_offset()
    cur = AUDIT
    print(f"ath-zifu bridge started, offset={off}, audit={AUDIT}", flush=True)
    while True:
        try:
            cur, off = poll_once(cur, off)
        except FileNotFoundError:
            pass
        except Exception as e:
            print(f"loop error: {type(e).__name__}: {e}", flush=True)
        time.sleep(POLL)


if __name__ == "__main__":
    main()
