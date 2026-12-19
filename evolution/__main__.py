"""班次入口：python -m evolution
扫描 seeds/pending/*.json，逐颗过评审门投喂；通过者移入 seeds/fed/，拦截者移入 seeds/blocked/。
无待投喂种子时静默退出（班次无产出不提交）。"""
import glob
import json
import os
import re
import shutil
import sys

from .kernel import EvolutionKernel, SeedBlocked


def _safe_name(seed_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9_\-]", "_", seed_id) + ".json"


def main() -> int:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    pending_dir = os.path.join(root, "seeds", "pending")
    fed_dir = os.path.join(root, "seeds", "fed")
    blocked_dir = os.path.join(root, "seeds", "blocked")
    for d in (pending_dir, fed_dir, blocked_dir):
        os.makedirs(d, exist_ok=True)
    kernel = EvolutionKernel()
    paths = sorted(glob.glob(os.path.join(pending_dir, "*.json")))
    seeds = []
    for p in paths:
        with open(p, "r", encoding="utf-8") as f:
            seeds.append(json.load(f))
    if not seeds:
        print("no pending seeds; shift quiet")
        return 0
    report = kernel.cycle(seeds)
    for seed_id in report["fed"]:
        src = os.path.join(pending_dir, _safe_name(seed_id))
        if os.path.exists(src):
            shutil.move(src, os.path.join(fed_dir, _safe_name(seed_id)))
    for item in report["blocked"]:
        src = os.path.join(pending_dir, _safe_name(item["seed_id"]))
        if os.path.exists(src):
            shutil.move(src, os.path.join(blocked_dir, _safe_name(item["seed_id"])))
    print(json.dumps(report, ensure_ascii=False))
    return 0 if report["ledger_ok"] else 2


if __name__ == "__main__":
    sys.exit(main())
