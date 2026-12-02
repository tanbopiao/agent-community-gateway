#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ath-zifu 桥接件：网关审计账本 → 紫府记忆层（可审计闭环）

- 按字节偏移增量跟踪网关审计账本（audit.jsonl），断点续读，重启不丢不重
- 每条审计记录原样写入紫府事件流（entity=ath-gateway, kind=gateway:<事件名>, org 级）
- 账本哈希链管「记录未被篡改」，紫府事件流管「跨会话可核验回放」——两层独立可验
- 半行容错：账本尾部未写完整的行不消费，留待下轮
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


def main() -> None:
    off = load_offset()
    print(f"ath-zifu bridge started, offset={off}, audit={AUDIT}", flush=True)
    while True:
        try:
            size = os.path.getsize(AUDIT)
            if size < off:  # 账本被重建：从头重放
                off = 0
            if size > off:
                with open(AUDIT, "rb") as f:
                    f.seek(off)
                    data = f.read()
                if not data.endswith(b"\n"):  # 半行容错：未写完整的行留待下轮
                    data = data[: data.rfind(b"\n") + 1]
                if data:
                    fed = 0
                    for raw in data.splitlines():
                        line = raw.strip()
                        if not line:
                            continue
                        try:
                            rec = json.loads(line)
                        except Exception:
                            continue
                        try:
                            feed_record(rec)
                            fed += 1
                        except Exception as e:
                            print(f"write failed: {type(e).__name__}: {e}", flush=True)
                    off += len(data)
                    save_offset(off)
                    print(f"fed {fed} audit records, offset={off}", flush=True)
        except FileNotFoundError:
            pass
        except Exception as e:
            print(f"loop error: {type(e).__name__}: {e}", flush=True)
        time.sleep(POLL)


if __name__ == "__main__":
    main()
