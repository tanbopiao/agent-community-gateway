#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""通用规划器 V0 测试（2026-12-08, 信通院OS评价·任务规划维补齐）

覆盖: 目标拆解模板命中与回退 / 依赖图分层（并行波次）/ 环与悬空依赖
fail-closed / 备选路径替换 / 可选步跳过 / 无备选不可跳过即中止 /
账本追加与验链 / 篡改可发现 / 只增不覆盖。

用法: python3 tests/test_planner.py
"""
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "gateway"))
import planner as pl  # noqa: E402

results = []


def check(name, cond, evidence=""):
    results.append((name, bool(cond), evidence))
    print(f"{'PASS' if cond else 'FAIL'}  {name}  {evidence}")


def main():
    tmp = tempfile.mkdtemp(prefix="ath-planner-test-")
    ledger = os.path.join(tmp, "plan_ledger.jsonl")

    # P1 目标拆解：模板命中
    steps = pl.decompose("把今日新成果提炼推送双端")
    check("P1a 模板命中五步", len(steps) == 5
          and [s["id"] for s in steps] == ["s1", "s2", "s3", "s4", "s5"],
          f"n={len(steps)}")

    # P2 拆解回退：无命中回退单步直执
    steps2 = pl.decompose("随便一个没模板的目标")
    check("P2 无命中回退单步", len(steps2) == 1
          and steps2[0]["type"] == "direct_execute", steps2[0]["type"])

    # P3 建图：顺序依赖分五波（每波一个）
    waves = pl.build_dag(steps)
    check("P3 顺序链分五波", len(waves) == 5, str(waves))

    # P4 并行波次：菱形依赖中间层两步同波
    diamond = [
        {"id": "a", "type": "t", "deps": [], "alternates": [], "optional": False},
        {"id": "b", "type": "t", "deps": ["a"], "alternates": [], "optional": False},
        {"id": "c", "type": "t", "deps": ["a"], "alternates": [], "optional": False},
        {"id": "d", "type": "t", "deps": ["b", "c"], "alternates": [], "optional": False},
    ]
    w2 = pl.build_dag(diamond)
    check("P4 菱形并行三波", len(w2) == 3 and sorted(w2[1]) == ["b", "c"],
          str(w2))

    # P5 fail-closed：环与悬空依赖
    cyc = [
        {"id": "a", "type": "t", "deps": ["b"], "alternates": [], "optional": False},
        {"id": "b", "type": "t", "deps": ["a"], "alternates": [], "optional": False},
    ]
    try:
        pl.build_dag(cyc)
        check("P5a 环检测", False, "no raise")
    except ValueError:
        check("P5a 环检测", True, "ValueError")
    dangling = [{"id": "a", "type": "t", "deps": ["x"],
                 "alternates": [], "optional": False}]
    try:
        pl.build_dag(dangling)
        check("P5b 悬空依赖", False, "no raise")
    except ValueError:
        check("P5b 悬空依赖", True, "ValueError")

    # P6 执行与备选替换：主路径失败走备选成功
    calls = []

    def exec_alt(t, p):
        calls.append(t)
        if t == "push":
            raise RuntimeError("主通道 5xx")
        return {"echo": t}

    by_id = {s["id"]: s for s in steps}
    res = pl.execute(waves, by_id, exec_alt, ledger=ledger,
                     plan_goal="推送演练")
    check("P6a 备选路径走通", res["status"] == "completed"
          and res["done"]["s4"]["echo"] == "push_mirror",
          str(res.get("done", {}).get("s4")))
    check("P6b 重试留痕", any(c == "push" for c in calls)
          and any(c == "push_mirror" for c in calls), str(calls))

    # P7 全败且不可跳过 → 中止留痕
    def exec_all_fail(t, p):
        raise RuntimeError("全通道失败")

    res2 = pl.execute(waves, by_id, exec_all_fail, ledger=ledger,
                      plan_goal="全败演练")
    check("P7 全败中止", res2["status"] == "aborted"
          and res2["failed"][0] == "s1", str(res2.get("failed")))

    # P8 可选步跳过：失败步可选→跳过，下游可选步连带跳过
    opt_steps = [
        {"id": "a", "type": "boom", "deps": [], "alternates": [], "optional": True},
        {"id": "b", "type": "t", "deps": ["a"], "alternates": [], "optional": True},
        {"id": "c", "type": "t", "deps": ["b"], "alternates": [], "optional": True},
    ]
    w3 = pl.build_dag(opt_steps)
    by3 = {s["id"]: s for s in opt_steps}
    res3 = pl.execute(w3, by3, exec_all_fail, ledger=ledger, plan_goal="跳过演练")
    check("P8 可选步连带跳过", res3["status"] == "completed"
          and res3["skipped"] == ["a", "b", "c"], str(res3.get("skipped")))

    # P9 重规划 API：失败步替换备选
    new_steps = pl.replan(steps, "s4")
    s4 = [s for s in new_steps if s["id"] == "s4"][0]
    check("P9 重规划换备选", s4["type"] == "push_mirror"
          and s4["alternates"] == [], s4["type"])

    # P10 无备选不可跳过 → 拒绝重规划
    try:
        pl.replan(steps, "s1")
        check("P10 无备选拒绝", False, "no raise")
    except ValueError:
        check("P10 无备选拒绝", True, "ValueError")

    # P11 账本验链与篡改发现
    ok, n = pl.verify_chain(ledger)
    check("P11a 账本验链", ok and n >= 10, f"records={n}")
    with open(ledger, encoding="utf-8") as f:
        lines = f.readlines()
    tampered = json.loads(lines[1])
    tampered["event"]["event"] = "tampered"
    lines[1] = json.dumps(tampered, ensure_ascii=False) + "\n"
    bad_path = ledger + ".bad"
    with open(bad_path, "w", encoding="utf-8") as f:
        f.writelines(lines)
    ok2, _ = pl.verify_chain(bad_path)
    check("P11b 篡改可发现", not ok2, "broken as expected")

    # P12 只增不覆盖：追加不改旧记录
    before = open(ledger, encoding="utf-8").read()
    pl._ledger_event({"event": "append_probe"}, ledger)
    after = open(ledger, encoding="utf-8").read()
    check("P12 只增不覆盖", after.startswith(before) and len(after) > len(before),
          f"{len(before)}->{len(after)}")

    # 汇总
    fails = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(fails)}/{len(results)} passed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
