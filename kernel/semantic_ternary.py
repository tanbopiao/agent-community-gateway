#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
三态语义基座 · 语义符号转译层可执行版（2026-12-03 宗源令「从全域提炼三态语义基座，
转译到网关仓」）

全域正源三份，本模块为其可执行提炼：
  1. 语义内核：三态语义（ZONGYUAN-ROOT 1102 号卷宗，候裁稿）——
     态【0】敛藏 / 态【1】中和 / 态【2】生发；0↔2 必经 1 中转；
     主态唯一；歧义入悬置态；耦合是语义耦合非算术加。
  2. 古典外壳：三方天地人、八十一首（3⁴）、每首九赞、
     逢五为枢（1107 号卷宗判定与三进制结构同构）。
  3. 现代外壳：体系语义符号层（540185 线《语义符号转译层设计 V0》＋《三态语义符号
     对照表 V1》，2026-11-15 宗源确认口径）——四重方·州·部·家，每重取
     天/地/人；一符一义、只增不覆盖、位序语义化。

天地人 → 三态映射（1107 号卷宗）：天＝【2】生发，地＝【0】敛藏，
人＝【1】中和。人位留给最终裁决权，与体系治理纪律一致。

边界声明（承 V0 设计）：语义符号约束力来自对照表与上下文约定，不进入通用模型
词表；离开对照表的裸语义符号无语义。本模块是确定性转译器，不是语义演算器。
"""
import json
import os

# ---------- 语义内核：三态 ----------

STATE_CONVERGE = 0      # 阴 · 敛藏
STATE_BALANCE = 1    # 中 · 枢和
STATE_EXPAND = 2     # 阳 · 生发

# 天地人 ↔ 三态（1107 号卷宗：天2生发 / 地0敛藏 / 人1中和）
POSITION_TO_STATE = {"天": 2, "地": 0, "人": 1}
STATE_TO_POSITION = {v: k for k, v in POSITION_TO_STATE.items()}

STATE_NAMES = {0: "敛藏", 1: "中和", 2: "生发"}

# 悬置态态（1102 第五节：歧义语义单元不强行赋值，标记 1* 待辨）
PENDING_STATE = "1*"


class SemanticError(ValueError):
    """语义符号编码/转译违规。"""


# ---------- 三态互化与耦合（只实现 1102 已封闭的规则） ----------

# 合法迁移：经枢中转 + 自守。自守注：1 自守为衡系 1102 第三节 3.2 明示；
# 0/2 自守为「持续态非转化」的实现外推（正源未明示），候 1102 销缺确认。
ALLOWED_TRANSITIONS = {
    (0, 0), (1, 1), (2, 2),          # 自守（0/2 系实现外推，见上注）
    (0, 1), (1, 0),                  # 沉降 / 归敛
    (1, 2), (2, 1),                  # 升发 / 出阳
}


def can_transition(src: int, dst: int) -> bool:
    """三态迁移判定：0↔2 必经 1 中转，禁止直转。"""
    for s in (src, dst):
        if s not in (0, 1, 2):
            raise SemanticError(f"非法三态取值：{s}")
    return (src, dst) in ALLOWED_TRANSITIONS


def couple(a: int, b: int):
    """语义耦合（非算术加法）。封闭规则（1102 第三节）：
    0+0→0；2+2→2；0+2→1（对冲而和）；1+1→1（自守为衡）。
    1+0 / 1+2 在正源中为「偏向敛/偏向发」，输出态未封闭
    （1102 评审缺口 G2，候裁），本基座按元规则第五节返回悬置态态，
    不擅自硬分配。
    返回类型：int（封闭规则）或 str（悬置态 "1*"），调用方须两判。
    非法入参（非 0/1/2）一律抛错，不并入悬置态。"""
    for v in (a, b):
        if v not in (0, 1, 2):
            raise SemanticError(f"非法耦合入参：{v}（须 0/1/2）")
    if {a, b} == {0, 2}:
        return STATE_BALANCE
    if a == b:
        return a
    return PENDING_STATE  # 悬置态：偏敛/偏发待上下文锁死，不硬分配


# ---------- 现代外壳：四重语义符号 ----------

# 位序语义化（对照表 V1 编码结构，只增不覆盖）
POSITIONS = ("方", "州", "部", "家")
POSITION_SEMANTICS = {
    "方": {"天": "演化域", "地": "治理域", "人": "资源域"},
    # 州位注：正源 V1 仅定义「州位＝子域：域内再分」，未作天地人三分；
    # 下列取值为实现占位，非正源口径，正源细化后随新版本更新。
    "州": {"天": "子域·天（实现占位）", "地": "子域·地（实现占位）",
           "人": "子域·人（实现占位）"},
    "部": {"天": "机制", "地": "门禁/检查", "人": "记录/凭证"},
    "家": {"天": "行（绿）", "地": "守（黄）", "人": "裁（红）"},
}
# 家位约定：非状态类概念固定记天（对照表 V1 口径）
JIA_NON_STATE = "天"


def validate_symbol(symbol: str) -> bool:
    """语义符号格式校验：四重、每重取天/地/人。"""
    if not isinstance(symbol, str) or len(symbol) != 4:
        raise SemanticError(f"语义符号须四重，收到：{symbol!r}")
    for i, ch in enumerate(symbol):
        if ch not in POSITION_TO_STATE:
            raise SemanticError(
                f"语义符号第 {i+1} 重（{POSITIONS[i]}位）非法取值：{ch!r}（须天/地/人）")
    return True


def symbol_to_index(symbol: str) -> int:
    """语义符号 → 0..80 序号（方州部家依序按三进制展开，天2人1地0）。"""
    validate_symbol(symbol)
    idx = 0
    for ch in symbol:
        idx = idx * 3 + POSITION_TO_STATE[ch]
    return idx


def index_to_symbol(idx: int) -> str:
    """0..80 序号 → 语义符号。"""
    if not 0 <= idx <= 80:
        raise SemanticError(f"序号超出八十一首空间：{idx}")
    digits = []
    for _ in range(4):
        digits.append(STATE_TO_POSITION[idx % 3])
        idx //= 3
    return "".join(reversed(digits))


def describe(symbol: str) -> dict:
    """语义符号位序语义解读（位序语义化）。"""
    validate_symbol(symbol)
    return {POSITIONS[i]: POSITION_SEMANTICS[POSITIONS[i]][ch]
            for i, ch in enumerate(symbol)}


# ---------- 古典外壳：八十一首 · 九赞 · 逢五为枢 ----------

def jiu_zan(shou_index: int) -> list:
    """给定首（0..80），展开九赞：每赞为 3² 组合（两重三态）。
    逢五为枢：第五赞两重皆【1】中枢，为全首枢位——与三态语义
    R1 闭环判定的枢标记结构等价（1107 号卷宗判定）。"""
    if not 0 <= shou_index <= 80:
        raise SemanticError(f"首序号超出八十一首空间：{shou_index}")
    zan = []
    for n in range(1, 10):
        v = n - 1
        d1, d2 = v // 3, v % 3
        zan.append({
            "赞位": n,
            "两重": [d1, d2],
            "为枢": d1 == STATE_BALANCE and d2 == STATE_BALANCE,
        })
    return zan


def pivot_positions() -> list:
    """全书 81 首中「逢五为枢」的恒常判定：每首第五赞两重皆【1】。"""
    return [z for z in jiu_zan(0) if z["为枢"]]


# ---------- 对照表账本（只增不覆盖） ----------

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEDGER_PATH = os.path.join(ROOT, "kernel", "symbol_ledger.json")


def load_ledger(path: str = LEDGER_PATH) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        raise SemanticError(f"对照表账本读取失败：{type(e).__name__}: {e}") from e


def validate_ledger(ledger: dict) -> list:
    """账本校验：一符一义（语义符号/中文定名/英文工作名三者各自唯一）、
    语义符号格式合法、域取值合法。返回问题列表，空列表即通过。"""
    problems = []
    seen_fu, seen_zh, seen_en = set(), set(), set()
    for i, e in enumerate(ledger.get("entries", []), 1):
        try:
            validate_symbol(e.get("symbol", ""))
        except SemanticError as ex:
            problems.append(f"第{i}条：{ex}")
            continue
        fu = e["symbol"]
        if fu in seen_fu:
            problems.append(f"第{i}条：语义符号 {fu} 重复（违一符一义）")
        seen_fu.add(fu)
        for key, seen in (("zhongwen", seen_zh), ("yingwen", seen_en)):
            v = e.get(key, "")
            if v in seen:
                problems.append(f"第{i}条：{key} {v!r} 重复（违一符一义）")
            seen.add(v)
        if e.get("domain") not in ("演化域", "治理域", "资源域"):
            problems.append(f"第{i}条：域取值非法：{e.get('domain')!r}")
    return problems


def encode(name: str, ledger: dict = None) -> str:
    """中文定名或英文工作名 → 语义符号。查无此名抛错（裸概念不入表不转译）。"""
    ledger = ledger or load_ledger()
    for e in ledger.get("entries", []):
        if name in (e.get("zhongwen"), e.get("yingwen")):
            return e["symbol"]
    raise SemanticError(f"对照表无此概念：{name!r}（裸语义符号无语义，增补须走新版本）")


def decode(symbol: str, ledger: dict = None) -> dict:
    """语义符号 → 对照表条目。查无此符抛错。"""
    validate_symbol(symbol)
    ledger = ledger or load_ledger()
    for e in ledger.get("entries", []):
        if e.get("symbol") == symbol:
            return e
    raise SemanticError(f"对照表无此语义符号：{symbol}（增补须走新版本，只增不覆盖）")


def main():
    ledger = load_ledger()
    problems = validate_ledger(ledger)
    n = len(ledger.get("entries", []))
    print(json.dumps({
        "status": "SEMANTIC_OK" if not problems else "SEMANTIC_FAULT",
        "ledger_version": ledger.get("version"),
        "entries": n,
        "problems": problems,
        "space": "3^4=81 首",
        "pivot_check": len(pivot_positions()) == 1
        and pivot_positions()[0]["赞位"] == 5,
    }, ensure_ascii=False))
    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
