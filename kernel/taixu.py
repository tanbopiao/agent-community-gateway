#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
太玄经编程基座 · 玄符转译层可执行版（2026-12-03 宗源令「从全域提炼太玄经编程基座，
转译到网关仓」）

全域正源三份，本模块为其可执行提炼：
  1. 语义内核：道统语义三进制（ZONGYUAN-ROOT 1102 号卷宗，候裁稿）——
     三态取值经 2026-12-03 宗源令改为衡系【-1】阴敛藏 / 【0】中枢和 /
     【1】阳生发（中为真零点，非插值）；-1↔1 必经 0 中转；
     主态唯一；歧义入悬枢；耦合是语义耦合非算术加。
  2. 古典外壳：扬雄《太玄》——三方天地人、八十一首（3⁴）、每首九赞、
     逢五为枢（1107 号卷宗判定与三进制结构同构）。
  3. 现代外壳：体系玄符层（540185 线《太玄符号转译层设计 V0》＋《太玄符号
     对照表 V1》，2026-11-15 宗源确认口径）——四重方·州·部·家，每重取
     天/地/人；一符一义、只增不覆盖、位序语义化。

天地人 → 三态映射（1107 号卷宗，取值随 2026-12-03 宗源令更新）：
天＝【1】阳生发，地＝【-1】阴敛藏，人＝【0】中枢和。
人位留给最终裁决权，与体系治理纪律一致。

取值变更注：V1 初版按正源原稿取 0/1/2；2026-12-03 宗源令改为 -1/0/1
衡系取值。位序展开用「态值＋1」偏移（地0/人1/天2），八十一首序号空间
与对照表账本玄符串完全兼容，历史序号不变。

边界声明（承 V0 设计）：玄符约束力来自对照表与上下文约定，不进入通用模型
词表；离开对照表的裸玄符无语义。本模块是确定性转译器，不是语义演算器。
"""
import json
import os

# ---------- 语义内核：三态（2026-12-03 宗源令：衡系 -1/0/1） ----------

STATE_YIN = -1     # 阴 · 敛藏
STATE_ZHONG = 0    # 中 · 枢和（真零点，非插值）
STATE_YANG = 1     # 阳 · 生发

# 天地人 ↔ 三态（1107 号卷宗：天1阳生发 / 地-1阴敛藏 / 人0中枢和）
TRIGRAM_TO_STATE = {"天": 1, "地": -1, "人": 0}
STATE_TO_TRIGRAM = {v: k for k, v in TRIGRAM_TO_STATE.items()}

STATE_NAMES = {-1: "阴·敛藏", 0: "中·枢和", 1: "阳·生发"}

# 悬枢态（1102 第五节：歧义语义单元不强行赋值，标记 0* 待辨；
# 标记随中态取值 0 而更新）
XUANSHU = "0*"


class TaixuError(ValueError):
    """玄符编码/转译违规。"""


# ---------- 三态互化与耦合（只实现 1102 已封闭的规则） ----------

# 合法迁移：经枢中转 + 自守。自守注：0（中）自守为衡系 1102 第三节 3.2 明示；
# -1/1 自守为「持续态非转化」的实现外推（正源未明示），候 1102 销缺确认。
ALLOWED_TRANSITIONS = {
    (-1, -1), (0, 0), (1, 1),        # 自守（-1/1 系实现外推，见上注）
    (-1, 0), (0, -1),                # 沉降 / 归敛
    (0, 1), (1, 0),                  # 升发 / 出阳
}


def can_transition(src: int, dst: int) -> bool:
    """三态迁移判定：-1↔1 必经 0 中转，禁止直转。"""
    for s in (src, dst):
        if s not in (-1, 0, 1):
            raise TaixuError(f"非法三态取值：{s}")
    return (src, dst) in ALLOWED_TRANSITIONS


def couple(a: int, b: int):
    """语义耦合（非算术加法）。封闭规则（1102 第三节）：
    -1+-1→-1；1+1→1；-1+1→0（对冲而和）；0+0→0（自守为衡）。
    0+-1 / 0+1 在正源中为「偏向敛/偏向发」，输出态未封闭
    （1102 评审缺口 G2，候裁），本基座按元规则第五节返回悬枢态，
    不擅自硬分配。
    返回类型：int（封闭规则）或 str（悬枢 "0*"），调用方须两判。
    非法入参（非 -1/0/1）一律抛错，不并入悬枢。"""
    for v in (a, b):
        if v not in (-1, 0, 1):
            raise TaixuError(f"非法耦合入参：{v}（须 -1/0/1）")
    if {a, b} == {-1, 1}:
        return STATE_ZHONG
    if a == b:
        return a
    return XUANSHU  # 悬枢：偏敛/偏发待上下文锁死，不硬分配


# ---------- 现代外壳：四重玄符 ----------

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


def validate_xuanfu(xuanfu: str) -> bool:
    """玄符格式校验：四重、每重取天/地/人。"""
    if not isinstance(xuanfu, str) or len(xuanfu) != 4:
        raise TaixuError(f"玄符须四重，收到：{xuanfu!r}")
    for i, ch in enumerate(xuanfu):
        if ch not in TRIGRAM_TO_STATE:
            raise TaixuError(
                f"玄符第 {i+1} 重（{POSITIONS[i]}位）非法取值：{ch!r}（须天/地/人）")
    return True


def xuanfu_to_index(xuanfu: str) -> int:
    """玄符 → 0..80 序号（方州部家依序按三进制展开，位权取「态值＋1」
    偏移：天2人1地0，与 V1 初版序号空间一致）。"""
    validate_xuanfu(xuanfu)
    idx = 0
    for ch in xuanfu:
        idx = idx * 3 + (TRIGRAM_TO_STATE[ch] + 1)
    return idx


def index_to_xuanfu(idx: int) -> str:
    """0..80 序号 → 玄符（位权偏移地0/人1/天2，还原态值减 1）。"""
    if not 0 <= idx <= 80:
        raise TaixuError(f"序号超出八十一首空间：{idx}")
    digits = []
    for _ in range(4):
        digits.append(STATE_TO_TRIGRAM[idx % 3 - 1])
        idx //= 3
    return "".join(reversed(digits))


def describe(xuanfu: str) -> dict:
    """玄符位序语义解读（位序语义化）。"""
    validate_xuanfu(xuanfu)
    return {POSITIONS[i]: POSITION_SEMANTICS[POSITIONS[i]][ch]
            for i, ch in enumerate(xuanfu)}


# ---------- 古典外壳：八十一首 · 九赞 · 逢五为枢 ----------

def jiu_zan(shou_index: int) -> list:
    """给定首（0..80），展开九赞：每赞为 3² 组合（两重三态，输出态值）。
    逢五为枢：第五赞两重皆【0】中枢，为全首枢位——与道统语义三进制
    R1 闭环判定的枢标记结构等价（1107 号卷宗判定）。"""
    if not 0 <= shou_index <= 80:
        raise TaixuError(f"首序号超出八十一首空间：{shou_index}")
    zan = []
    for n in range(1, 10):
        v = n - 1
        d1, d2 = v // 3, v % 3          # 位权偏移 0/1/2（地/人/天）
        zan.append({
            "赞位": n,
            "两重": [d1 - 1, d2 - 1],   # 还原为态值 -1/0/1
            "为枢": d1 == 1 and d2 == 1,  # 偏移 1 即中态
        })
    return zan


def pivot_positions() -> list:
    """全书 81 首中「逢五为枢」的恒常判定：每首第五赞两重皆【0】（中）。"""
    return [z for z in jiu_zan(0) if z["为枢"]]


# ---------- 对照表账本（只增不覆盖） ----------

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEDGER_PATH = os.path.join(ROOT, "kernel", "taixu_symbols.json")


def load_ledger(path: str = LEDGER_PATH) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        raise TaixuError(f"对照表账本读取失败：{type(e).__name__}: {e}") from e


def validate_ledger(ledger: dict) -> list:
    """账本校验：一符一义（玄符/中文定名/英文工作名三者各自唯一）、
    玄符格式合法、域取值合法。返回问题列表，空列表即通过。"""
    problems = []
    seen_fu, seen_zh, seen_en = set(), set(), set()
    for i, e in enumerate(ledger.get("entries", []), 1):
        try:
            validate_xuanfu(e.get("xuanfu", ""))
        except TaixuError as ex:
            problems.append(f"第{i}条：{ex}")
            continue
        fu = e["xuanfu"]
        if fu in seen_fu:
            problems.append(f"第{i}条：玄符 {fu} 重复（违一符一义）")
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
    """中文定名或英文工作名 → 玄符。查无此名抛错（裸概念不入表不转译）。"""
    ledger = ledger or load_ledger()
    for e in ledger.get("entries", []):
        if name in (e.get("zhongwen"), e.get("yingwen")):
            return e["xuanfu"]
    raise TaixuError(f"对照表无此概念：{name!r}（裸玄符无语义，增补须走新版本）")


def decode(xuanfu: str, ledger: dict = None) -> dict:
    """玄符 → 对照表条目。查无此符抛错。"""
    validate_xuanfu(xuanfu)
    ledger = ledger or load_ledger()
    for e in ledger.get("entries", []):
        if e.get("xuanfu") == xuanfu:
            return e
    raise TaixuError(f"对照表无此玄符：{xuanfu}（增补须走新版本，只增不覆盖）")


def main():
    ledger = load_ledger()
    problems = validate_ledger(ledger)
    n = len(ledger.get("entries", []))
    print(json.dumps({
        "status": "TAIXU_OK" if not problems else "TAIXU_FAULT",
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
