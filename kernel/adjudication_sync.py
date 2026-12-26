#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
裁决册同步器 · main -> archive（只增不覆盖，2026-12-03 项目决策）
职责：裁决录入正源在维护侧（决策 -> main 侧 proposals/adjudications.json），
     本脚本把 main 裁决册同步到 archive 分支，并给 pending.json 中已裁案子的
     台账条目补归档注记。由 .github/workflows/adjudication-sync.yml 每小时
     :50 调度；云端兜底脚本复用本模块的合并逻辑（只读比对，落后补写/报警）。
口径：
  - 合并键 = (fingerprint, ruled_at)，只增不覆盖：archive 已有条目一律不改写。
  - 归档注记 = pending 条目指纹命中裁决册，或其仓最新裁决非「重开观察」
    （与 evolve.py is_ruled 合并视图同口径）；已有 note 的条目跳过。
  - 纯标准库，无第三方依赖。
"""
import argparse
import json
import os
import sys
from datetime import datetime, timezone, timedelta

CST = timezone(timedelta(hours=8))
REOPEN = "重开观察"


def log(msg: str):
    print(f"[adjudication-sync] {msg}", flush=True)


def load_list(path: str) -> list:
    """读 JSON 数组；文件缺失或损坏按空册处理（不抛异常，保住只增语义）。"""
    if not path or not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except Exception as e:
        log(f"{path} 读取失败（{type(e).__name__}: {e}），按空册处理")
        return []


def ruling_key(item: dict) -> tuple:
    """裁决去重键：指纹 + 裁决日期。"""
    return (item.get("fingerprint", ""), str(item.get("ruled_at", "")))


def merge_rulings(main_ledger: list, archive_ledger: list) -> list:
    """main 裁决册 -> archive 裁决册，只增不覆盖。返回新增条目列表。"""
    existing = {ruling_key(x) for x in archive_ledger if isinstance(x, dict)}
    added = []
    for item in main_ledger:
        if not isinstance(item, dict):
            continue
        k = ruling_key(item)
        if k in existing:
            continue
        archive_ledger.append(dict(item))
        existing.add(k)
        added.append(item)
    return added


def latest_by_repo(ledger: list) -> dict:
    """按仓取最新裁决（ruled_at 字典序比较，与 evolve.py 同口径）。"""
    out = {}
    for item in ledger:
        if not isinstance(item, dict):
            continue
        repo = item.get("repo", "")
        if not repo:
            continue
        prev = out.get(repo)
        if prev is None or str(item.get("ruled_at", "")) >= str(prev.get("ruled_at", "")):
            out[repo] = item
    return out


def match_ruling(entry: dict, rulings: list, by_repo: dict):
    """台账条目 -> 命中裁决：指纹精确命中优先，其次仓级最新裁决（非重开观察）。"""
    fp = entry.get("fingerprint", "")
    for item in rulings:
        if item.get("fingerprint", "") and item.get("fingerprint", "") == fp:
            return item
    latest = by_repo.get(entry.get("repo", ""))
    if latest and latest.get("ruling") != REOPEN:
        return latest
    return None


def backfill_notes(pending: list, rulings: list) -> int:
    """给已裁案子的台账条目补归档注记（已有 note 跳过，原条目不改写其余字段）。
    返回补注记条数。"""
    by_repo = latest_by_repo(rulings)
    today = datetime.now(CST).strftime("%Y-%m-%d")
    notes = 0
    for entry in pending:
        if not isinstance(entry, dict) or entry.get("note"):
            continue
        hit = match_ruling(entry, rulings, by_repo)
        if not hit:
            continue
        entry["note"] = (
            f"{today} 归档注记（adjudication-sync 自动）：本条所属案子已裁"
            f"（裁决：{hit.get('ruling', '')}，ruled_at {hit.get('ruled_at', '')}），"
            "见 proposals/adjudications.json（裁决册，main 侧只增不覆盖）。原条目保留不改写。"
        )
        notes += 1
    return notes


def dump_list(path: str, data: list) -> bool:
    """落盘；返回是否实际写入。"""
    tmp = path + ".sync-tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
    # 内容未变则不写，保持 mtime 与工作流 git diff 干净
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                if f.read() == open(tmp, "r", encoding="utf-8").read():
                    os.remove(tmp)
                    return False
        except Exception:
            pass
    os.replace(tmp, path)
    return True


def main():
    ap = argparse.ArgumentParser(description="裁决册同步器 main -> archive")
    ap.add_argument("--main-path", required=True,
                    help="main 侧裁决册 proposals/adjudications.json（正源，只读）")
    ap.add_argument("--archive-path", required=True,
                    help="archive 侧裁决册落盘路径（只增不覆盖）")
    ap.add_argument("--pending-path", default="",
                    help="archive 侧台账 pending.json 落盘路径（补归档注记）")
    ap.add_argument("--dry-run", action="store_true",
                    help="只打印合并结果，不落盘")
    args = ap.parse_args()

    main_ledger = load_list(args.main_path)
    archive_ledger = load_list(args.archive_path)
    added = merge_rulings(main_ledger, archive_ledger)

    pending = load_list(args.pending_path) if args.pending_path else []
    notes = backfill_notes(pending, archive_ledger) if args.pending_path else 0

    changed = bool(added) or notes > 0
    log(f"main 裁决 {len(main_ledger)} 条；新增同步 {len(added)} 条；"
        f"补归档注记 {notes} 条；changed={changed}")

    if args.dry_run:
        log("dry-run：不落盘")
    else:
        w1 = dump_list(args.archive_path, archive_ledger) if added else False
        w2 = dump_list(args.pending_path, pending) if (args.pending_path and notes) else False
        log(f"落盘：裁决册={w1}，台账={w2}")

    print(json.dumps({
        "status": "SYNC_OK",
        "main_rulings": len(main_ledger),
        "added_rulings": len(added),
        "notes_added": notes,
        "changed": changed,
        "dry_run": args.dry_run,
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
