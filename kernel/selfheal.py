"""女蜗式自愈引擎（网关仓版）—— 双引擎拓扑修复状态机接入网关自身。

道统出处：女娲补天（KL-ZC-006）；工程映射：天罡巡检发现，女蜗动手修复。
与璇玑谱内女蜗同门同纪律：应急链环堵瞬态（快，不可久驻），五层嵌套收永逸
（修复提案走候裁流程，不自动执行高风险动作）。

探测对象（网关仓自身）：
  1. 仓内 JSON 完整性（kernel/watchlist.json、kernel/symbol_ledger.json、
     proposals/adjudications.json 可解析）；
  2. 测试套件（pytest tests/，可用 --skip-tests 跳过）；
  3. 自检工具（tools/ath_selfcheck.py，可用 --skip-selfcheck 跳过）。

修复分级：
  - 应急链环（自动修）：JSON 损坏 → 从归档分支恢复上一完好版本，留痕快照；
  - 五层嵌套（出提案）：修不了的 → 产出修复提案（留痕 + 摘要），衔接候裁流程。

留痕：selfheal/ 快照 JSON（时间戳命名，只增不覆盖）+ selfheal-log.jsonl 追加台账；
归档分支 selfheal-archive（main 不入库，与 evolution-archive 同模式）。

用法：
    python3 kernel/selfheal.py once                 # 探测+修复+留痕（自愈轮）
    python3 kernel/selfheal.py probe                # 只探测
    python3 kernel/selfheal.py once --skip-tests    # 跳过测试套件探测
"""
import json
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HEAL_DIR = os.path.join(ROOT, "selfheal")
ARCHIVE_BRANCH = "origin/selfheal-archive"

# 探测对象：仓内 JSON（路径相对仓根）
JSON_TARGETS = [
    "kernel/watchlist.json",
    "kernel/symbol_ledger.json",
    "proposals/adjudications.json",
]


def probe(skip_tests=False, skip_selfcheck=False):
    """天罡层：探测仓内健康，返回 (checks, failures)。failure 为 dict，带可修复标记。"""
    checks, failures = [], []

    # 1. JSON 完整性
    for rel in JSON_TARGETS:
        path = os.path.join(ROOT, rel)
        item = {"name": f"json:{rel}", "ok": True}
        if not os.path.exists(path):
            item["ok"] = False
            item["detail"] = "文件缺失"
            failures.append({"check": item["name"], "kind": "json_missing",
                             "fixable": True, "target": rel})
        else:
            try:
                json.load(open(path, encoding="utf-8"))
                item["detail"] = "可解析"
            except Exception as exc:
                item["ok"] = False
                item["detail"] = f"损坏：{type(exc).__name__}"
                failures.append({"check": item["name"], "kind": "json_corrupt",
                                 "fixable": True, "target": rel})
        checks.append(item)

    # 2. 测试套件
    if not skip_tests:
        item = {"name": "tests", "ok": False}
        proc = subprocess.run([sys.executable, "-m", "pytest", "tests", "-q", "--timeout=300"],
                              cwd=ROOT, capture_output=True, text=True, timeout=900)
        tail = (proc.stdout or "").strip().splitlines()
        item["detail"] = tail[-1] if tail else "无输出"
        item["ok"] = proc.returncode == 0
        if not item["ok"]:
            failures.append({"check": "tests", "kind": "tests_failing",
                             "fixable": False, "detail": item["detail"]})
        checks.append(item)

    # 3. 自检工具（需网关地址，经 GATEWAY_BASE_URL 注入；未配置则跳过不视为异常）
    if not skip_selfcheck:
        base_url = os.environ.get("GATEWAY_BASE_URL", "").strip()
        item = {"name": "selfcheck", "ok": True}
        if not base_url:
            item["detail"] = "未配置 GATEWAY_BASE_URL，跳过在线自检"
        else:
            item["ok"] = False
            proc = subprocess.run([sys.executable, "tools/ath_selfcheck.py", "--base-url", base_url],
                                  cwd=ROOT, capture_output=True, text=True, timeout=300)
            tail = (proc.stdout or "").strip().splitlines()
            item["detail"] = tail[-1] if tail else (proc.stderr or "").strip().splitlines()[-1:] or "无输出"
            item["ok"] = proc.returncode == 0
            if not item["ok"]:
                failures.append({"check": "selfcheck", "kind": "selfcheck_failing",
                                 "fixable": False, "detail": item["detail"]})
        checks.append(item)

    return checks, failures


def heal(failures):
    """女蜗层：应急链环修可修项，其余转提案。返回 (repaired, proposals)。"""
    repaired, proposals = [], []
    for f in failures:
        if f["kind"] in ("json_corrupt", "json_missing") and f.get("fixable"):
            ok, note = _restore_json(f["target"])
            if ok:
                repaired.append({"target": f["target"], "action": "restore_from_archive",
                                 "note": note})
            else:
                proposals.append({"target": f["target"], "kind": f["kind"],
                                  "reason": note})
        else:
            proposals.append({"target": f.get("target") or f["check"], "kind": f["kind"],
                              "reason": f.get("detail", "超出应急链环能力，候裁")})
    return repaired, proposals


def _restore_json(rel):
    """应急链环：从归档分支恢复上一完好版本。返回 (ok, note)。"""
    path = os.path.join(ROOT, rel)
    candidates = [f"origin/selfheal-archive:{rel}", f"origin/evolution-archive:{rel}",
                  f"HEAD~1:{rel}", f"HEAD:{rel}"]
    for ref in candidates:
        try:
            proc = subprocess.run(["git", "show", ref], cwd=ROOT,
                                  capture_output=True, text=True, timeout=30)
            if proc.returncode != 0:
                continue
            content = proc.stdout
            json.loads(content)  # 恢复前先验证完好
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(content)
            return True, f"自 {ref} 恢复"
        except Exception:
            continue
    return False, "归档分支与历史提交均无可恢复版本"


def snapshot(checks, failures, repaired, proposals):
    """落快照：selfheal/ 时间戳 JSON（只增不覆盖）+ 追加 jsonl 台账。"""
    os.makedirs(HEAL_DIR, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S") + f"-{time.time_ns() % 1_000_000:06d}"
    report = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S") + "+08:00",
        "checks": checks, "failures": failures,
        "repaired": repaired, "proposals": proposals,
    }
    path = os.path.join(HEAL_DIR, f"selfheal-{stamp}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=1)
    with open(os.path.join(HEAL_DIR, "selfheal-log.jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps({
            "ts": report["ts"],
            "checks": len(checks), "failures": len(failures),
            "repaired": len(repaired), "proposals": len(proposals),
        }, ensure_ascii=False) + "\n")
    return path


def main():
    args = sys.argv[1:]
    cmd = args[0] if args else "once"
    skip_tests = "--skip-tests" in args
    skip_selfcheck = "--skip-selfcheck" in args

    if cmd == "probe":
        checks, failures = probe(skip_tests, skip_selfcheck)
        print(json.dumps({"checks": checks, "failures": failures},
                         ensure_ascii=False, indent=1))
        sys.exit(0 if not failures else 2)

    checks, failures = probe(skip_tests, skip_selfcheck)
    repaired, proposals = heal(failures)
    path = snapshot(checks, failures, repaired, proposals)

    print(f"探测 {len(checks)} 项：{'全绿' if not failures else str(len(failures)) + ' 项异常'}")
    for r in repaired:
        print(f"  [应急修复] {r['target']}: {r['note']}")
    for p in proposals:
        print(f"  [修复提案] {p['target']}: {p['reason']}")
    print(f"快照：{path}")
    # 有未修复提案时以退出码 3 提示（不阻塞归档，供调度层感知）
    sys.exit(3 if proposals else 0)


if __name__ == "__main__":
    main()
