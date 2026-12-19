"""进化内核：种子投喂制（采集→评审门预检→转译→投喂→台账留痕）。
独立自包含：不依赖仓内其他模块；append-only 哈希链台账，篡改即断链。"""
import json
import os
import re

from .ledger import EvolutionLedger

# 五项评审门：投喂前逐项过检，缺一即拦截
REVIEW_GATES = (
    "spec_compliance",    # 规范符合性
    "naming",             # 命名口径
    "engineering",        # 工程质量
    "semantic_alignment", # 语义对齐
    "review_record",      # 评审记录入档
)

# 净化规则：六类危险模式，命中即拦截（命令注入/SQL注入/XSS/路径穿越/提示注入/敏感号码）
BANNED_PATTERNS = (
    r"rm\s+-rf\s+/",
    r"\bDROP\s+TABLE\b",
    r"<script\b",
    r"\.\./\.\./",
    r"(ignore\s+(previous|prior)\s+instructions|忽略(之前|以上)的?(指令|提示))",
    r"\b1[3-9]\d{9}\b",
)


class SeedBlocked(Exception):
    """种子未过评审门或净化，拦截不投喂。"""


class EvolutionKernel:
    """进化内核：采集 → 预检 → 转译 → 投喂 → 记账。"""

    def __init__(self, state_dir: str = None):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        state_dir = state_dir or os.path.join(root, "ledger")
        os.makedirs(state_dir, exist_ok=True)
        self.ledger = EvolutionLedger(os.path.join(state_dir, "evolution.jsonl"))
        self._fed_ids = set(e["seed_id"] for e in self.ledger.entries)

    def sanitize(self, seed: dict) -> None:
        blob = json.dumps(seed, ensure_ascii=False)
        for pat in BANNED_PATTERNS:
            if re.search(pat, blob, re.IGNORECASE):
                raise SeedBlocked(f"sanitize: banned pattern {pat!r}")

    def review(self, seed: dict) -> dict:
        missing = [g for g in REVIEW_GATES if not seed.get("review", {}).get(g)]
        if missing:
            raise SeedBlocked(f"review gates not passed: {missing}")
        self.sanitize(seed)
        return {"accepted": True, "seed_id": seed["seed_id"]}

    def transpile(self, seed: dict) -> dict:
        """转译为进化记录：确定性摘要，不携带后天数据。"""
        return {
            "seed_id": seed["seed_id"],
            "source": seed.get("source", ""),
            "truth": seed.get("truth", ""),
            "review": dict(seed.get("review", {})),
        }

    def feed(self, seed: dict) -> dict:
        """投喂：过评审门后写入进化台账；重复投喂幂等拒绝。"""
        if seed["seed_id"] in self._fed_ids:
            return {"fed": False, "reason": "duplicate", "seed_id": seed["seed_id"]}
        self.review(seed)
        entry = self.ledger.append(self.transpile(seed))
        self._fed_ids.add(seed["seed_id"])
        return {"fed": True, "seq": entry["seq"], "seed_id": seed["seed_id"]}

    def cycle(self, seeds: list) -> dict:
        """一个元进化班次：批量投喂，输出班次报告。"""
        report = {"fed": [], "blocked": [], "duplicate": []}
        for seed in seeds:
            try:
                result = self.feed(seed)
            except SeedBlocked as exc:
                report["blocked"].append({"seed_id": seed.get("seed_id", "?"), "reason": str(exc)})
                continue
            (report["fed"] if result["fed"] else report["duplicate"]).append(result["seed_id"])
        report["ledger_ok"] = self.ledger.verify()
        return report
