#!/usr/bin/env python3
#
# Copyright 2026 元极恒一
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0

# -*- coding: utf-8 -*-
"""压测算子 v0.1 — 约束运行时压力测试（单文件·纯标准库）

对应《方案稿 压力测试薄弱项补齐 v0.1》12-01 档：
  selftest  判定线：全过才算压测有效；
  L1        吞吐基线：单线程数万笔判定，记录吞吐与 P50/P95/P99 延迟
            （P99 只记基线，不设线；定线在基线出来后另行拍板）；
  L2        并发压测：多线程打管线＋台账写入，压完哈希链对账零损坏、
            配额计数一致、判定计数守恒。

纪律：压出真缺陷先修再测，不刷分；被测对象为 constraint-runtime 管线
（runtime_harness 六段默认管线），算子本身不修改被测对象语义。

用法：
    python3 stress_operator.py selftest [--src SRC_DIR]  # SRC 指向 constraint-runtime 检出目录的 src/
    python3 stress_operator.py l1 [--ops 50000]
    python3 stress_operator.py l2 [--threads 8 --ops-per-thread 5000]
    python3 stress_operator.py all
"""

import argparse
import json
import os
import sys
import tempfile
import time

DEFAULT_SRC = os.environ.get("STRESS_SRC", "./constraint-runtime/src")


def load_runtime(src):
    src = os.path.abspath(src)
    if not os.path.isdir(src):
        raise SystemExit("被测源码目录不存在: %s" % src)
    if src not in sys.path:
        sys.path.insert(0, src)
    from runtime_harness import RuntimeHarness  # noqa: F401
    return RuntimeHarness


def make_harness(RuntimeHarness, workdir, quota=None, tag="0"):
    """标准被测笼头：报销闸模板（内置规则包）＋落盘台账＋可选输出配额。"""
    overrides = {"ledger_path": os.path.join(workdir, "ledger-%s.jsonl" % tag)}
    if quota is not None:
        overrides["stages"] = {"output": {"daily_quota": quota,
                                          "gray_ratio": 0.0}}
    h = RuntimeHarness.from_template("expense", **overrides)
    h.register_agent("stress-agent", "stress-secret", ["submit"])
    return h


def event_mix(i):
    """事件混合：约 1/3 命中 live 拦截、1/3 命中影子观察、其余放行。"""
    mod = i % 3
    if mod == 0:
        return {"fields": {"amount": 5000, "category": "餐饮"}, "text": "正常"}
    if mod == 1:
        return {"fields": {"amount": 100, "category": "餐饮"},
                "text": "这个加急办一下"}
    return {"fields": {"amount": 100, "category": "餐饮"}, "text": "差旅报销"}


def percentile(sorted_lat, p):
    if not sorted_lat:
        return 0.0
    k = min(len(sorted_lat) - 1, max(0, int(round(p / 100.0 * len(sorted_lat))) - 1))
    return sorted_lat[k]


# ---------- selftest：判定线 ----------

def selftest(src):
    RuntimeHarness = load_runtime(src)
    ok = True

    def check(name, cond):
        nonlocal ok
        print(("  PASS  " if cond else "  FAIL  ") + name)
        ok = ok and cond

    with tempfile.TemporaryDirectory() as td:
        # 1. 基础管线可用
        h = make_harness(RuntimeHarness, td, quota=100, tag="st1")
        v = h.process("stress-agent", "submit", event_mix(2))
        check("管线放行", v["decision"] == "ALLOW" and v["stage"] == "done")

        # 2. 拦截路径可用且不喂熔断
        v = h.process("stress-agent", "submit", event_mix(0))
        check("围栏拦截", v["decision"] == "DENY"
              and v["reason"] == "policy_block")
        check("拦截不喂熔断", h.breaker.state == "CLOSED")

        # 3. 小规模并发冒烟（4 线程 × 50 笔）后对账
        h2 = make_harness(RuntimeHarness, td, quota=10000, tag="st2")
        threads, per = 4, 50
        errs = []

        def worker(tid):
            try:
                for i in range(per):
                    h2.process("stress-agent", "submit",
                               event_mix(tid * per + i))
            except Exception as exc:  # 算子侧异常也算缺陷信号
                errs.append(repr(exc))

        ts = [__import__("threading").Thread(target=worker, args=(t,))
              for t in range(threads)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        total = threads * per
        check("并发无算子异常", not errs)
        check("判定计数守恒", h2._processed == total
              and h2._allowed + h2._denied == total)
        check("哈希链零损坏", h2.verify()["chain_ok"])
        entries = len(h2.ledger.entries)
        check("台账条数=判定数", entries == total)

        # 4. 配额计数一致（带内容输出）
        h3 = make_harness(RuntimeHarness, td, quota=10000, tag="st3")
        for i in range(30):
            h3.process("stress-agent", "submit", event_mix(i),
                       content="压测内容-%d" % i)
        issued = h3.output.issued_today.get("stress-agent", 0)
        wm = h3.output.watermark()
        released = wm["stable"] + wm["shadow"]
        check("配额计数一致（签发=放行=ALLOW 数）",
              issued == h3._allowed and released == h3._allowed)

    print("── selftest: %s ──" % ("ALL PASS（判定线通过，可开压）" if ok else "FAILED"))
    return 0 if ok else 1


# ---------- L1：吞吐基线 ----------

def l1(src, ops):
    RuntimeHarness = load_runtime(src)
    with tempfile.TemporaryDirectory() as td:
        h = make_harness(RuntimeHarness, td, quota=ops + 1000)
        lat = []
        t0 = time.perf_counter()
        for i in range(ops):
            e0 = time.perf_counter()
            h.process("stress-agent", "submit", event_mix(i),
                      content="压测内容-%d" % i)
            lat.append(time.perf_counter() - e0)
        total = time.perf_counter() - t0
        lat.sort()
        p50 = percentile(lat, 50) * 1000
        p95 = percentile(lat, 95) * 1000
        p99 = percentile(lat, 99) * 1000
        result = {
            "level": "L1 吞吐基线",
            "ops": ops,
            "wall_seconds": round(total, 3),
            "throughput_ops_per_s": round(ops / total, 1),
            "p50_ms": round(p50, 3),
            "p95_ms": round(p95, 3),
            "p99_ms": round(p99, 3),
            "allowed": h._allowed,
            "denied": h._denied,
            "chain_ok": h.verify()["chain_ok"],
        }
        print(json.dumps(result, ensure_ascii=False, indent=2))
        # 基线跑完顺手对账：链与计数必须完好，否则基线无效
        if not result["chain_ok"] or h._allowed + h._denied != ops:
            print("  FAIL  L1 基线对账不一致，基线无效")
            return 1
        print("  PASS  L1 基线对账完好（P99 仅记基线，定线待拍板）")
        return 0


# ---------- L2：并发压测 ----------

def l2(src, threads, per_thread):
    RuntimeHarness = load_runtime(src)
    total = threads * per_thread
    with tempfile.TemporaryDirectory() as td:
        h = make_harness(RuntimeHarness, td, quota=total + 1000)
        errs = []
        barrier = __import__("threading").Barrier(threads)

        def worker(tid):
            try:
                barrier.wait()
                for i in range(per_thread):
                    h.process("stress-agent", "submit",
                              event_mix(tid * per_thread + i),
                              content="并发内容-%d-%d" % (tid, i))
            except Exception as exc:
                errs.append(repr(exc))

        t0 = time.perf_counter()
        ts = [__import__("threading").Thread(target=worker, args=(t,))
              for t in range(threads)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        wall = time.perf_counter() - t0

        chain_ok, chain_info = h.verify()["chain_ok"], None
        entries = len(h.ledger.entries)
        issued = h.output.issued_today.get("stress-agent", 0)
        wm = h.output.watermark()
        released = wm["stable"] + wm["shadow"]
        stages = {}
        for e in h.ledger.entries:
            st = e["verdict"].get("stage")
            stages[st] = stages.get(st, 0) + 1

        result = {
            "level": "L2 并发压测",
            "threads": threads,
            "ops_per_thread": per_thread,
            "total_ops": total,
            "wall_seconds": round(wall, 3),
            "throughput_ops_per_s": round(total / wall, 1),
            "worker_exceptions": errs[:5],
            "processed": h._processed,
            "allowed": h._allowed,
            "denied": h._denied,
            "ledger_entries": entries,
            "output_issued": issued,
            "output_released": released,
            "stage_histogram": stages,
        }
        print(json.dumps(result, ensure_ascii=False, indent=2))

        ok = True

        def check(name, cond):
            nonlocal ok
            print(("  PASS  " if cond else "  FAIL  ") + name)
            ok = ok and cond

        check("并发无算子异常", not errs)
        check("判定计数守恒（processed=allowed+denied=total）",
              h._processed == total and h._allowed + h._denied == total)
        check("哈希链零损坏", chain_ok)
        check("台账条数=判定数", entries == total)
        check("配额计数一致（签发=放行=ALLOW 数）",
              issued == h._allowed and released == h._allowed)
        check("无非预期故障段（无 fail_closed/exception/breaker）",
              not stages.get("fail_closed") and not stages.get("exception")
              and not stages.get("breaker"))

        print("── L2: %s ──" % ("ALL PASS" if ok else "FAILED（压出缺陷，先修再测）"))
        return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description="约束运行时压测算子 v0.1")
    ap.add_argument("cmd", choices=["selftest", "l1", "l2", "all"])
    ap.add_argument("--src", default=DEFAULT_SRC)
    ap.add_argument("--ops", type=int, default=50000)
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--ops-per-thread", type=int, default=5000)
    args = ap.parse_args()

    if args.cmd == "selftest":
        sys.exit(selftest(args.src))
    if args.cmd == "l1":
        sys.exit(l1(args.src, args.ops))
    if args.cmd == "l2":
        sys.exit(l2(args.src, args.threads, args.ops_per_thread))
    # all：判定线 → L1 → L2，任一环失败即停
    rc = selftest(args.src)
    if rc == 0:
        rc = l1(args.src, args.ops)
    if rc == 0:
        rc = l2(args.src, args.threads, args.ops_per_thread)
    sys.exit(rc)


if __name__ == "__main__":
    main()
