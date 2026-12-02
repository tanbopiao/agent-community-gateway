#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ath-zifu 桥接件测试 · A3/A6 整改核验 (2026-12-02, 深扫; S2 接口适配 2026-12-03)

用法: python3 tests/test_zifu_bridge.py
- A3: 投喂失败时偏移停在失败记录起点, 不再越过未投喂记录; 断点重试不丢记录
  （S2 重构后消费入口为 _consume(path, pos), 语义不变）
- A6: 账本轮转后未消费位置随段号移交（offset → segments[".1"]）, 断点续读旧段
  尾部, 记录不丢不重（S2 起按段独立消费: 段内失败停断点, 新文件照常推进;
  失败记录下轮从断点重试）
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
    new_off, fed_n = mod._consume(audit, 0)
    check("A3 投喂失败偏移停在失败记录起点",
          new_off == len(line1) and fed_n == 1,
          f"offset={new_off} expected={len(line1)} fed={fed_n}")
    # 修复后断点重试: 全部消费成功, 不丢记录
    fails["fail_on_event"] = None
    new_off2, fed_n2 = mod._consume(audit, new_off)
    check("A3 断点重试不丢记录",
          new_off2 == len(line1 + line2 + line3) and fed_n2 == 2
          and [r.get("event") for r in fed] == ["ok1", "boom", "ok3"],
          f"offset={new_off2} events={[r.get('event') for r in fed]}")

    # ---- A6: 轮转段位移交 + 断点续读（S2 状态机, 确定性驱动 poll_once） ----
    # 第一轮: 旧文件写入 5 条并全部消费, offset 停在段尾
    prefix = "".join(json.dumps({"ts": i, "event": f"old{i}"}, ensure_ascii=False) + "\n"
                     for i in range(5))
    with open(audit, "w", encoding="utf-8") as f:
        f.write(prefix)
    st = {"offset": 0, "segments": {}, "ino": None}
    fed1 = mod.poll_once(st)
    off_in_old = len(prefix)
    check("A6 首轮全量消费记录段位",
          st["offset"] == off_in_old and fed1 == 5 and st["segments"] == {},
          f"offset={st['offset']} expected={off_in_old} fed={fed1}")
    # 轮转: 旧当前文件 → .1（网关同款 os.replace）, 旧段补写未投喂尾部, 新文件写 2 条
    tail = json.dumps({"ts": 99, "event": "rot_tail"}, ensure_ascii=False) + "\n"
    os.replace(audit, audit + ".1")
    with open(audit + ".1", "a", encoding="utf-8") as f:
        f.write(tail)
    new1 = json.dumps({"ts": 100, "event": "new1"}, ensure_ascii=False) + "\n"
    new2 = json.dumps({"ts": 101, "event": "new2"}, ensure_ascii=False) + "\n"
    with open(audit, "w", encoding="utf-8") as f:
        f.write(new1 + new2)
    # 第二轮: rot_tail 投喂失败 → 旧段停在断点, 段位保留待下轮; 新文件照常推进
    fails["fail_on_event"] = "rot_tail"
    fed2 = mod.poll_once(st)
    check("A6 轮转段位移交且失败停在断点",
          st["segments"].get(".1") == off_in_old and st["offset"] == len(new1 + new2)
          and not any(r.get("event") == "rot_tail" for r in fed)
          and [r.get("event") for r in fed][-2:] == ["new1", "new2"],
          f"seg1={st['segments'].get('.1')} expected={off_in_old} "
          f"offset={st['offset']} events_tail={[r.get('event') for r in fed][-2:]}")
    # 第三轮: 修复后旧段从断点续读尾部, 记录不丢不重
    fails["fail_on_event"] = None
    fed3 = mod.poll_once(st)
    events = [r.get("event") for r in fed]
    check("A6 断点续读旧段尾部不丢不重",
          st["segments"].get(".1") == off_in_old + len(tail)
          and events.count("rot_tail") == 1
          and events.count("old0") == 1 and events.count("new2") == 1,
          f"seg1={st['segments'].get('.1')} expected={off_in_old + len(tail)} "
          f"rot_tail_x={events.count('rot_tail')}")

    ok = sum(1 for _, c, _ in results if c)
    print(f"\n== 汇总: {ok}/{len(results)} ==")
    sys.exit(0 if ok == len(results) else 1)


if __name__ == "__main__":
    main()
