"""进化台账：append-only，SHA-256 链式哈希，篡改即断链。
每次种子投喂与拦截都留痕，进化历史可回放可核验。"""
import hashlib
import json
import os
import time

GENESIS = "0" * 64


def _entry_hash(entry: dict) -> str:
    payload = {k: entry[k] for k in ("seq", "ts", "seed_id", "record", "prev_hash")}
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class EvolutionLedger:
    def __init__(self, path: str):
        self.path = path
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.entries = []
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                self.entries = [json.loads(line) for line in f if line.strip()]

    def append(self, record: dict) -> dict:
        prev_hash = self.entries[-1]["entry_hash"] if self.entries else GENESIS
        entry = {
            "seq": len(self.entries) + 1,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "seed_id": record["seed_id"],
            "record": record,
            "prev_hash": prev_hash,
        }
        entry["entry_hash"] = _entry_hash(entry)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        self.entries.append(entry)
        return entry

    def verify(self) -> bool:
        """逐条重算哈希链，任一篡改即断链。"""
        prev = GENESIS
        for entry in self.entries:
            if entry["prev_hash"] != prev:
                return False
            if _entry_hash(entry) != entry["entry_hash"]:
                return False
            prev = entry["entry_hash"]
        return True
