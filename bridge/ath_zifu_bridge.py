#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ath-zifu 桥接件：网关审计账本 → 紫府记忆层（可审计闭环）

- 按字节偏移增量跟踪网关审计账本（audit.jsonl），断点续读，重启不丢不重
- 每条审计记录原样写入紫府事件流（entity=ath-gateway, kind=gateway:<事件名>, org 级）
- 账本哈希链管「记录未被篡改」，紫府事件流管「跨会话可核验回放」——两层独立可验
- 半行容错：账本尾部未写完整的行不消费，留待下轮
- S2 整改（2026-12-03，深扫稿 v0.2）：轮转续读——账本轮转（换文件）时旧当前
  文件已成 .1 段、更早段顺移，未消费位置随段号移交；每轮先补消费轮转段（旧到新）
  再读当前文件，轮转前写入的记录不再静默丢失。
- A3 整改(2026-12-02, 深扫)：投喂失败即停在失败记录起点，偏移不再前移——
  记录不丢，下轮从断点重试（原实现失败仍前移 offset，记录永久丢失）
- 环境变量：ATH_AUDIT_FILE、ATH_ZIFU_BRIDGE_STATE、ATH_ZIFU_BRIDGE_POLL、ZIFU_HOME
"""
import json
import os
import sys
import time

AUDIT = os.environ.get("ATH_AUDIT_FILE", "/opt/ath-gateway/data/audit.jsonl")
STATE = os.environ.get("ATH_ZIFU_BRIDGE_STATE", "/opt/ath-gateway/data/zifu-bridge-state.json")
POLL = float(os.environ.get("ATH_ZIFU_BRIDGE_POLL", "30"))

# S2 整改: 轮转段扫描上界（网关侧 ATH_AUDIT_MAX_SEGMENTS 缺省 3, 这里放宽扫描范围）
_MAX_SEG_SCAN = 16

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
# S2 整改随附: 仓库内布局回退——部署目录无相邻 zifu 模块时, 回退到仓库 zifu/ 目录
_repo_zifu = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "zifu")
if os.path.isdir(_repo_zifu):
    sys.path.insert(0, _repo_zifu)
import zifu_scope  # noqa: E402


def load_state() -> dict:
    try:
        with open(STATE, "r", encoding="utf-8") as f:
            d = json.load(f)
    except Exception:
        d = {}
    if not isinstance(d, dict):
        d = {}
    d.setdefault("offset", 0)
    d.setdefault("segments", {})
    d.setdefault("ino", None)
    return d


def save_state(st: dict) -> None:
    tmp = STATE + "." + os.urandom(3).hex() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f)
    os.replace(tmp, STATE)


def feed_record(rec: dict) -> None:
    zifu_scope.write_scoped(
        entity="ath-gateway",
        kind="gateway:" + str(rec.get("event", "unknown")),
        payload=rec,
        source="external",  # 紫府契约仅接受 internal/external；网关账本为外部投喂源
        scope="org",
    )


def _consume(path: str, pos: int) -> tuple:
    """从字节偏移 pos 消费该文件的完整行, 返回 (新偏移, 喂入条数)。
    半行容错: 未写完整的行留待下轮。
    A3 整改: 逐行推进偏移——投喂失败即返回失败记录起点, 偏移不再越过
    未投喂的记录, 下轮从断点重试; 坏行照旧跳过。"""
    try:
        size = os.path.getsize(path)
    except OSError:
        return pos, 0
    if size <= pos:
        return pos, 0
    try:
        with open(path, "rb") as f:
            f.seek(pos)
            data = f.read()
    except OSError:
        return pos, 0
    if not data.endswith(b"\n"):  # 半行容错：未写完整的行留待下轮
        data = data[: data.rfind(b"\n") + 1]
    fed = 0
    cur = pos
    for raw in data.splitlines(keepends=True):
        line = raw.strip()
        if not line:
            cur += len(raw)
            continue
        try:
            rec = json.loads(line)
        except Exception:
            cur += len(raw)  # 坏行跳过
            continue
        try:
            feed_record(rec)
            fed += 1
            cur += len(raw)
        except Exception as e:
            print(f"write failed: {type(e).__name__}: {e}", flush=True)
            return cur, fed  # A3: 失败即停, 偏移停在失败记录起点, 下轮重试
    return cur, fed


def poll_once(st: dict) -> int:
    """单轮消费（S2 整改随附提取, 供确定性测试; 行为与主循环体一致）。
    轮转检测（inode 变化）→ 段位移交 → 先补消费轮转段（旧→新）再消费当前文件。
    原地更新状态字典 st（offset/segments/ino）, 返回本轮喂入条数。"""
    ino = os.stat(AUDIT).st_ino
    size = os.path.getsize(AUDIT)
    if st["ino"] is not None and ino != st["ino"]:
        # S2 整改: 轮转（换文件）——旧当前文件已成 .1 段, 更早段顺移;
        # 未消费位置随段号移交, 先补消费旧段再读新文件, 记录不丢。
        shifted = {}
        for k in range(1, _MAX_SEG_SCAN):
            v = st["segments"].get(f".{k}")
            if v is not None:
                shifted[f".{k + 1}"] = v
        st["segments"] = shifted
        st["segments"][".1"] = st["offset"]
        st["offset"] = 0
    elif size < st["offset"]:
        # 账本被原地重建（inode 未变）：从头重放（可能重复灌入, 既有口径）
        st["offset"] = 0
    st["ino"] = ino
    fed_total = 0
    # 先补消费轮转段（旧→新）, 再消费当前文件
    for k in range(_MAX_SEG_SCAN, 0, -1):
        seg_pos, fed = _consume(f"{AUDIT}.{k}", st["segments"].get(f".{k}", 0))
        if fed or seg_pos != st["segments"].get(f".{k}", 0):
            st["segments"][f".{k}"] = seg_pos
            fed_total += fed
    seg_pos, fed = _consume(AUDIT, st["offset"])
    if fed or seg_pos != st["offset"]:
        st["offset"] = seg_pos
        fed_total += fed
    return fed_total


def main() -> None:
    st = load_state()
    print(f"ath-zifu bridge started, offset={st['offset']}, audit={AUDIT}", flush=True)
    while True:
        try:
            fed_total = poll_once(st)
            # 状态每轮落盘: 保住轮转检测所需的 inode 与各段消费位置
            save_state(st)
            if fed_total:
                print(f"fed {fed_total} audit records, offset={st['offset']}", flush=True)
        except FileNotFoundError:
            pass
        except Exception as e:
            print(f"loop error: {type(e).__name__}: {e}", flush=True)
        time.sleep(POLL)


if __name__ == "__main__":
    main()
