#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ath-zifu 桥接件测试 · A3/A6 整改核验 (2026-12-02, 深扫)

用法: python3 tests/test_zifu_bridge.py
- A3: 投喂失败时偏移停在失败记录起点, 不再越过未投喂记录; 断点重试不丢记录
- A6: 账本轮转后旧段 .1 未投喂尾部先补消费, 再转向新文件; 投喂失败停在断点下轮续旧段
"""
import importlib.util
import json
import os
import sys
import tempfile
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BRIDGE = os.path.join(ROOT, "bridge", "ath_zifu_bridge.py")
results = []


def check(name, cond, evidence=""):
    results.append((name, bool(cond), evidence))
    print(f"{'PASS' if cond else 'FAIL'}  {name}  {evidence}")


def main():
    tmp = tempfile.mkdtemp(prefix="zifu-bridge-test-")
    fed = []
    fails = {"fail_on_event": None}

    def write_scoped(entity, kind, payload, source, scope):
        if fails["fail_on_event"] and str(payload.get("event", "")) == fails["fail_on_event"]:
            raise RuntimeError("simulated zifu write failure")
        fed.append(payload)

    stub = types.ModuleType("zifu_scope")
    stub.write_scoped = write_scoped
    sys.modules["zifu_scope"] = stub
    os.environ["ATH_AUDIT_FILE"] = os.path.join(tmp, "audit.jsonl")
    os.environ["ATH_ZIFU_BRIDGE_STATE"] = os.path.join(tmp, "state.json")
    spec = importlib.util.spec_from_file_location("ath_zifu_bridge_under_test", BRIDGE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    audit = mod.AUDIT

    # ---- A3: 投喂失败偏移停在失败记录起点 ----
    line1 = json.dumps({"ts": 1, "event": "ok1"}, ensure_ascii=False) + "\n"
    line2 = json.dumps({"ts": 2, "event": "boom"}, ensure_ascii=False) + "\n"
    line3 = json.dumps({"ts": 3, "event": "ok3"}, ensure_ascii=False) + "\n"
    with open(audit, "w", encoding="utf-8") as f:
        f.write(line1 + line2 + line3)
    fails["fail_on_event"] = "boom"
    new_off, fed_n = mod.consume(audit, 0)
    check("A3 投喂失败偏移停在失败记录起点",
          new_off == len(line1) and fed_n == 1,
          f"offset={new_off} expected={len(line1)} fed={fed_n}")
    # 修复后断点重试: 全部消费成功, 不丢记录
    fails["fail_on_event"] = None
    new_off2, fed_n2 = mod.consume(audit, new_off)
    check("A3 断点重试不丢记录",
          new_off2 == len(line1 + line2 + line3) and fed_n2 == 2
          and [r.get("event") for r in fed] == ["ok1", "boom", "ok3"],
          f"offset={new_off2} events={[r.get('event') for r in fed]}")

    # ---- A6: 轮转窗口旧段尾部补消费 ----
    # 模拟: 旧段已消费 prefix 字节后被轮转为 .1 并留下未投喂尾部, 新文件已写入 2 条
    prefix = "".join(json.dumps({"ts": i, "event": f"old{i}"}, ensure_ascii=False) + "\n"
                     for i in range(5))
    tail = json.dumps({"ts": 99, "event": "rot_tail"}, ensure_ascii=False) + "\n"
    with open(audit + ".1", "w", encoding="utf-8") as f:
        f.write(prefix + tail)
    new1 = json.dumps({"ts": 100, "event": "new1"}, ensure_ascii=False) + "\n"
    new2 = json.dumps({"ts": 101, "event": "new2"}, ensure_ascii=False) + "\n"
    with open(audit, "w", encoding="utf-8") as f:
        f.write(new1 + new2)
    off_in_old = len(prefix)
    # 第一轮: rot_tail 投喂失败 → 停在断点, 不动新文件
    fails["fail_on_event"] = "rot_tail"
    cur1, off1 = mod.poll_once(audit, off_in_old)
    check("A6 投喂失败停在断点下轮续旧段",
          cur1 == audit and off1 == off_in_old
          and not any(r.get("event") in ("new1", "new2") for r in fed),
          f"offset={off1} expected={off_in_old} no_newfile_fed={not any(r.get('event') in ('new1', 'new2') for r in fed)}")
    # 第二轮: 修复后先补消费旧段尾部, 再转向新文件消费全部
    fails["fail_on_event"] = None
    cur2, off2 = mod.poll_once(audit, off1)
    check("A6 轮转窗口旧段尾部补消费后转向新文件",
          cur2 == audit and off2 == len(new1 + new2)
          and [r.get("event") for r in fed][-3:] == ["rot_tail", "new1", "new2"],
          f"offset={off2} expected={len(new1 + new2)} events_tail={[r.get('event') for r in fed][-3:]}")

    ok = sum(1 for _, c, _ in results if c)
    print(f"\n== 汇总: {ok}/{len(results)} ==")
    sys.exit(0 if ok == len(results) else 1)


if __name__ == "__main__":
    main()
