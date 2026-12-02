#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
三值真值状态编码 · 中性版（Trival Truth-State Code）

给条目补一套可计算的真值状态标注：一条结论到底是实测来的、推出来的，
还是依据缺失，必须能被脚本校验，不能靠下游自己猜。

两轴十二格位：
  可信状态（三值）：实＝有实测证据可复核；推＝由规则或类比得出、无实测；
                    疑＝依据缺失，不可判定。
  层级（四层）  ：本体层 > 规则层 > 实例层 > 证据层。

设计要点（与内部稿口径一致，命名全部中性化）：
  1. 字段名与取值锁定中文，英文仅作兼容别名，不得作为主键——
     语义损耗发生在「结构化落点」：模型会把中文语义自行替换成它熟悉的
     英文概念框架（如把状态「实」替换成对象 evidence），校验器一律拦截。
  2. 位阶裁定：上位可翻下位；同层冲突须人工审批；低位不得翻高位。
  3. 只增不覆盖：本模块只做校验与裁定，不改写任何既有条目。

边界声明：本模块是确定性校验器，不做语义演算；「疑」的正确用法是
明说缺依据，不是硬判。
"""

# ---------- 两轴取值（锁定中文，英文仅兼容别名） ----------

TRIV_VALUES = ("实", "推", "疑")

LAYER_VALUES = ("本体层", "规则层", "实例层", "证据层")

# 位阶权重：上位可翻下位，低位不得翻高位
LAYER_RANK = {"本体层": 4, "规则层": 3, "实例层": 2, "证据层": 1}

# 中文字段锁定表：英文别名只能出现在兼容层，作主键即漂移
FIELD_ALIASES = {
    "triv": "可信状态", "grade": "层级", "claim": "结论",
    "evidence": "依据", "derived_from": "来源", "supersedes": "推翻",
    "verified_at": "核验时间", "id": "标识",
}
VALUE_ALIASES = {
    "verified": "实", "inferred": "推", "uncertain": "疑",
    "ontology": "本体层", "rule": "规则层",
    "instance": "实例层", "evidence": "证据层",
}

# 「疑」条目结论中不得出现的断言词（硬判拦截）
_ASSERTIVE_MARKS = ("已确认", "已验证", "实测确权", "确证")


class TrivalError(ValueError):
    """真值状态编码违规。"""


# ---------- 单条校验 ----------

def validate_entry(entry: dict) -> list:
    """校验单条真值条目，返回问题列表；空列表即通过。
    漂移检测：英文字段名或英文取值作主键出现，一律拦截。"""
    problems = []
    if not isinstance(entry, dict):
        return ["条目须为对象（dict）"]
    for key in entry:
        if key in FIELD_ALIASES:
            problems.append(
                f"字段 {key!r} 为英文别名，语义已漂移，须用中文字段"
                f" {FIELD_ALIASES[key]!r}")
    triv = entry.get("可信状态")
    if triv not in TRIV_VALUES:
        if isinstance(triv, str) and triv in VALUE_ALIASES:
            problems.append(
                f"可信状态取值 {triv!r} 为英文别名，语义已漂移，须用"
                f" {VALUE_ALIASES[triv]!r}")
        else:
            problems.append(f"可信状态取值非法：{triv!r}（须 实/推/疑）")
    layer = entry.get("层级")
    if layer not in LAYER_VALUES:
        if isinstance(layer, str) and layer in VALUE_ALIASES:
            problems.append(
                f"层级取值 {layer!r} 为英文别名，语义已漂移，须用"
                f" {VALUE_ALIASES[layer]!r}")
        else:
            problems.append(f"层级取值非法：{layer!r}（须 本体层/规则层/实例层/证据层）")
    if not isinstance(entry.get("结论"), str) or not entry.get("结论"):
        problems.append("结论缺失或非文本")
    if triv == "实" and not entry.get("依据"):
        problems.append("可信状态=实 但依据为空：实测结论必须携带可复核依据")
    if layer == "证据层" and not entry.get("来源"):
        problems.append("层级=证据层 但来源为空：证据层条目须标注来源条目")
    if triv == "疑":
        claim = entry.get("结论", "")
        if isinstance(claim, str) and any(m in claim for m in _ASSERTIVE_MARKS):
            problems.append(
                f"可信状态=疑 但结论含断言词：疑不得硬判，须明说缺依据")
    return problems


# ---------- 成组校验：位阶冲突检测 ----------

def validate_entries(entries: list) -> list:
    """成组校验：逐条校验＋跨条位阶冲突检测。
    同一结论文本出现不同层级且不同可信状态的条目，标记须人工审批。"""
    problems = []
    if not isinstance(entries, list):
        return ["条目集须为数组（list）"]
    seen = {}
    for i, entry in enumerate(entries, 1):
        for p in validate_entry(entry):
            problems.append(f"第{i}条：{p}")
        claim = entry.get("结论")
        if isinstance(claim, str) and claim:
            key = claim.strip()
            if key in seen:
                prev = seen[key]
                if (prev["层级"] != entry.get("层级")
                        and prev["可信状态"] != entry.get("可信状态")):
                    problems.append(
                        f"第{i}条：与第{prev['_序号']}条结论相同但层级与可信状态"
                        f"均不同，位阶冲突，须人工审批")
            else:
                seen[key] = {"层级": entry.get("层级"),
                             "可信状态": entry.get("可信状态"),
                             "_序号": i}
    return problems


# ---------- 位阶裁定 ----------

def can_override(upper: str, lower: str) -> bool:
    """位阶裁定：上位可翻下位（True）；同层返回 False（冲突走人工审批，
    不在本函数判定）；低位翻高位抛错。取值非法抛错。"""
    for g in (upper, lower):
        if g not in LAYER_VALUES:
            raise TrivalError(f"非法层级取值：{g!r}")
    if upper == lower:
        return False  # 同层冲突，须人工审批，不在此判定
    return LAYER_RANK[upper] > LAYER_RANK[lower]


def adjudicate(entries: list) -> dict:
    """对一组条目给出裁定摘要：逐条问题、位阶冲突清单、通过条目数。
    只读不改，供人工审批参考。"""
    if not isinstance(entries, list):
        return {"条目数": 0, "问题": ["条目集须为数组（list）"],
                "位阶冲突": [], "须人工审批": False, "通过条目": 0}
    problems = validate_entries(entries)
    conflicts = [p for p in problems if "位阶冲突" in p]
    bad_indexes = set()
    for p in problems:
        if p.startswith("第") and "：" in p:
            bad_indexes.add(p.split("：", 1)[0])
    passed = len(entries) - len(bad_indexes)
    return {
        "条目数": len(entries),
        "问题": problems,
        "位阶冲突": conflicts,
        "须人工审批": bool(conflicts),
        "通过条目": passed,
    }
