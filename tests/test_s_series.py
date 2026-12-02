#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""S 系列整改核验套件 v0.1（2026-12-03，深扫稿 v0.2）—— S2/S3/S5/S6

用法: python3 tests/test_s_series.py
S1（轮转×验链）核验在 tests/test_ath_gateway.py T64a/T67–T69。
输出: 每项 PASS/FAIL 与证据行, 末尾汇总, 全过退出码 0。
"""
import json
import os
import subprocess
import sys
import tempfile
import shutil
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BRIDGE = os.path.join(ROOT, "bridge", "ath_zifu_bridge.py")
MM = os.path.join(ROOT, "zifu", "memory_machine.py")
ZIFU_DIR = os.path.join(ROOT, "zifu")
results = []


def check(name, cond, evidence=""):
    results.append((name, bool(cond), evidence))
    print(f"{'PASS' if cond else 'FAIL'}  {name}  {evidence}")


def write_rec(path, marker):
    rec = {"ts": int(time.time()), "event": "probe", "marker": marker}
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def zifu_events(zifu_home):
    evdir = os.path.join(zifu_home, "events")
    out = []
    if not os.path.isdir(evdir):
        return out
    for name in sorted(os.listdir(evdir)):
        with open(os.path.join(evdir, name), encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
    return out


def reload_zifu_modules():
    for m in ("memory_machine", "zifu_contract", "zifu_index", "zifu_scope"):
        sys.modules.pop(m, None)


def main():
    # ---- S2 整改核验: 账本轮转后桥接件不丢记录 ----
    tmp2 = tempfile.mkdtemp(prefix="s2-bridge-")
    audit2 = os.path.join(tmp2, "audit.jsonl")
    env2 = dict(os.environ, ATH_AUDIT_FILE=audit2,
                ATH_ZIFU_BRIDGE_STATE=os.path.join(tmp2, "state.json"),
                ATH_ZIFU_BRIDGE_POLL="0.2",
                ZIFU_HOME=os.path.join(tmp2, "zifu"))
    p2 = subprocess.Popen([sys.executable, BRIDGE], env=env2,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.8)
        for i in range(3):
            write_rec(audit2, f"pre-{i}")
        time.sleep(0.8)
        os.replace(audit2, audit2 + ".1")  # 轮转: 旧当前文件 → .1（网关同款动作）
        for i in range(2):
            write_rec(audit2, f"post-{i}")
        time.sleep(1.5)
    finally:
        p2.terminate()
        p2.wait(timeout=5)
    markers = [e.get("payload", {}).get("marker") for e in zifu_events(os.path.join(tmp2, "zifu"))
               if str(e.get("kind", "")).startswith("gateway:")]
    expected2 = [f"pre-{i}" for i in range(3)] + [f"post-{i}" for i in range(2)]
    check("S2 轮转不丢审计记录", all(m in markers for m in expected2),
          f"got={markers} expected={expected2}")
    shutil.rmtree(tmp2, ignore_errors=True)

    # ---- S3 整改核验: memory_machine CLI pack 正常退出 ----
    tmp3 = tempfile.mkdtemp(prefix="s3-pack-")
    r3 = subprocess.run([sys.executable, MM, "pack"],
                        env=dict(os.environ, ZIFU_HOME=tmp3),
                        capture_output=True, text=True)
    packs3 = os.listdir(os.path.join(tmp3, "packs")) if os.path.isdir(os.path.join(tmp3, "packs")) else []
    check("S3 CLI pack 正常退出", r3.returncode == 0 and packs3,
          f"rc={r3.returncode} out={r3.stdout.strip()[:80]} err={r3.stderr.strip()[-100:]}")
    shutil.rmtree(tmp3, ignore_errors=True)

    # ---- S5 整改核验: replace_fact new_id 唯一 ----
    tmp5 = tempfile.mkdtemp(prefix="s5-fact-")
    os.environ["ZIFU_HOME"] = tmp5
    reload_zifu_modules()
    sys.path.insert(0, ZIFU_DIR)
    import zifu_contract as zc5
    probe5 = os.path.join(tmp5, "probe.txt")
    open(probe5, "w").write("x")
    zc5.assert_fact("fact-s5", "测试事实", "s5测试",
                    {"event_file": probe5, "ts": 0, "fingerprint": "x"})
    r1 = zc5.replace_fact("fact-s5", "改口一", "理由一", "s5测试")
    r2 = zc5.replace_fact(r1["fact_id"], "改口二", "理由二", "s5测试")
    check("S5 改口 new_id 唯一", r1["fact_id"] != r2["fact_id"],
          f"{r1['fact_id']} vs {r2['fact_id']}")
    shutil.rmtree(tmp5, ignore_errors=True)

    # ---- S6 整改核验: 同 ts 与乱序事件入索引, 指纹游标幂等 ----
    tmp6 = tempfile.mkdtemp(prefix="s6-idx-")
    os.environ["ZIFU_HOME"] = tmp6
    reload_zifu_modules()
    import memory_machine as mm6
    import zifu_index as zi6
    real_now = mm6.now_ts
    mm6.now_ts = lambda: 1000.0
    mm6.record("s6", "upsert", {"n": 1})
    mm6.record("s6", "upsert", {"n": 2})  # 强制同 ts
    mm6.now_ts = lambda: 500.0
    mm6.record("s6", "late", {"n": 0})    # 乱序: 更早 ts 后到
    mm6.now_ts = real_now
    res6 = zi6.build_index()
    check("S6 同ts与乱序事件入索引", res6["docs"] == 3,
          f"docs={res6['docs']} added={res6['added']}")
    res6b = zi6.build_index()
    check("S6 指纹游标幂等", res6b["added"] == 0 and res6b["docs"] == 3,
          f"added={res6b['added']} docs={res6b['docs']}")
    shutil.rmtree(tmp6, ignore_errors=True)

    ok = sum(1 for _, c, _ in results if c)
    print(f"\n== 汇总: {ok}/{len(results)} ==")
    sys.exit(0 if ok == len(results) else 1)


if __name__ == "__main__":
    main()
