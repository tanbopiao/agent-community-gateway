#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""北极驱邪院指令集模块 · 命令层词汇与压缩令（v0.1，2026-12-03 入仓）。

职责：把《方案稿 北极驱邪院指令集 v0.1》的三件套映射落为网关侧可调用模块——
  敕令→指令（opcode）、符验→载荷哈希（SHA-256 前 16 位）、讳字→压缩令（紫微讳算子）。
口径：纯标准库、封闭域、fail-closed、零临场造规则；令名取道教科仪通行动词，不造新字。

与网关的关系：本模块是命令层词汇与判定词汇，只做解析、符验与品级判定，
不做身份判定（归 L1 身份层），不替代闸门审批（L2 行为闸）；不改 ath_gateway.py 正本、
不改转译闭环。品级与网关权限的对接属后续版本（诚实边界第 1 条）。

诚实边界（承方案稿第五节）：
  1. 十二令为 v0.1 提案，本模块未接入网关请求处理路径，接入属后续版本；
  2. 符验哈希只验载荷完整性，身份与权限判定仍归 L1 身份层；
  3. 「斩」的回滚语义未定义，v0.1 按「拍板＋二次确认」处理，回滚机制待立规；
  4. 紫微讳合文不取 Unicode 码位，仅以「雨＋聻」合文描述，避免字形与字体争议；
  5. 科仪动词取通行用法，宗教仪轨细节不入工程稿，只取治理隐喻。

API:
    payload_hash(payload)            -> str   规范化序列化 SHA-256 前 16 位
    parse_directive(text)            -> dict  解析指令行，fail-closed
    authorize(parsed, approved=...)  -> dict  品级判定（拍板/二次确认/留痕）
    hui_compress(name, payload)      -> str   登记新讳，返回压缩令
    hui_expand(token)                -> dict  展开压缩令，未知讳/哈希不符即拒
    hui_verify(token)                -> bool  只验不展开

运行本文件即执行自检演示（只打印，不写文件）。
"""
import hashlib
import json
from typing import Any, Dict, Optional, Tuple

# ---------- 指令集正本（v0.1，与《北极驱邪院指令集 v0.1.json》一致） ----------

DIRECTIVE_SET_ID = "BEIJI-QUXIEYUAN-INSTRUCTION-SET"
SET_VERSION = "v0.1"

# 指令格式：敕|<院版>|<品级>|<令名>|<对象>|<符验>
DIRECTIVE_FORMAT = "敕|<院版>|<品级>|<令名>|<对象>|<符验>"
DIRECTIVE_PREFIX = "敕"
DIRECTIVE_FIELDS = 6  # 含前缀「敕」共 6 段

# 品级三层（权限语义，非身份判定）
TIERS: Dict[str, Dict[str, str]] = {
    "品一·敕": {
        "meaning": "写操作与不可逆操作",
        "approval": "须用户拍板",
        "audit": "留痕",
    },
    "品二·令": {
        "meaning": "常规授权范围内操作",
        "approval": "常规授权",
        "audit": "留痕",
    },
    "品三·符": {
        "meaning": "只读与巡查",
        "approval": "默认放行",
        "audit": "留痕即可",
    },
}

# 十二令（令名/读音/品级/语义/边界，取科仪通行动词）
OPCODES: Tuple[Dict[str, str], ...] = (
    {"name": "召", "pinyin": "zhào", "tier": "品三·符", "semantics": "查询、取数", "boundary": "只读"},
    {"name": "勘", "pinyin": "kān", "tier": "品三·符", "semantics": "核验、对账", "boundary": "只读＋留痕"},
    {"name": "巡", "pinyin": "xún", "tier": "品三·符", "semantics": "定时巡查", "boundary": "只读＋留痕"},
    {"name": "录", "pinyin": "lù", "tier": "品二·令", "semantics": "记录、归档", "boundary": "只写留痕类存储"},
    {"name": "化", "pinyin": "huà", "tier": "品二·令", "semantics": "转译、格式变换", "boundary": "不改语义"},
    {"name": "传", "pinyin": "chuán", "tier": "品二·令", "semantics": "外发、传递", "boundary": "收件方与内容须留痕"},
    {"name": "拘", "pinyin": "jū", "tier": "品二·令", "semantics": "隔离、暂存", "boundary": "可逆，可赦回"},
    {"name": "镇", "pinyin": "zhèn", "tier": "品二·令", "semantics": "限流、压制", "boundary": "降速不终止"},
    {"name": "敕", "pinyin": "chì", "tier": "品一·敕", "semantics": "授权、委派", "boundary": "签发子任务，须拍板"},
    {"name": "封", "pinyin": "fēng", "tier": "品一·敕", "semantics": "冻结、停用", "boundary": "须拍板，可赦回"},
    {"name": "赦", "pinyin": "shè", "tier": "品一·敕", "semantics": "解禁、恢复", "boundary": "须拍板"},
    {"name": "斩", "pinyin": "zhǎn", "tier": "品一·敕", "semantics": "终止、撤销", "boundary": "须拍板＋二次确认；回滚语义待立规"},
)

_OPCODE_INDEX = {o["name"]: o for o in OPCODES}


class DirectiveError(ValueError):
    """指令解析/符验/品级判定失败。fail-closed：一切拒绝都归此类。"""


# ---------- 符验（载荷哈希） ----------

def _canonical(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def payload_hash(payload: Any) -> str:
    """符验：载荷规范化序列化的 SHA-256 前 16 位。只验完整性，不替代 L1。"""
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()[:16]


# ---------- 指令解析（fail-closed） ----------

def build_directive(opcode: str, target: str) -> str:
    """按正本格式构造指令行：敕|<院版>|<品级>|<令名>|<对象>|<符验>。"""
    op = _OPCODE_INDEX.get(opcode)
    if op is None:
        raise DirectiveError(f"令名不在表，fail-closed: {opcode!r}")
    if not target:
        raise DirectiveError("对象缺失，fail-closed")
    payload = {"院版": SET_VERSION, "品级": op["tier"], "令名": opcode, "对象": target}
    return "|".join([DIRECTIVE_PREFIX, SET_VERSION, op["tier"], opcode, target, payload_hash(payload)])


def parse_directive(text: str) -> Dict[str, Any]:
    """解析指令行。字段缺失、版本不符、令名不在表、品级越权、哈希不符一律拒绝。"""
    if not isinstance(text, str):
        raise DirectiveError("指令须为字符串，fail-closed")
    parts = text.split("|")
    if len(parts) != DIRECTIVE_FIELDS or parts[0] != DIRECTIVE_PREFIX:
        raise DirectiveError(f"指令格式不符（应为 {DIRECTIVE_FORMAT}），fail-closed: {text!r}")
    _, set_version, tier, opcode, target, fuyan = parts
    if set_version != SET_VERSION:
        raise DirectiveError(f"院版不符，fail-closed: {set_version!r}")
    op = _OPCODE_INDEX.get(opcode)
    if op is None:
        raise DirectiveError(f"令名不在表，fail-closed: {opcode!r}")
    if tier != op["tier"]:
        raise DirectiveError(f"品级越权（{opcode} 应为 {op['tier']}），fail-closed: {tier!r}")
    if not target:
        raise DirectiveError("对象缺失，fail-closed")
    payload = {"院版": set_version, "品级": tier, "令名": opcode, "对象": target}
    if payload_hash(payload) != fuyan:
        raise DirectiveError("符验不符，fail-closed")
    return {"set_version": set_version, "tier": tier, "opcode": opcode,
            "target": target, "fuyan": fuyan, "opcode_meta": dict(op)}


# ---------- 品级判定（命令层词汇，不替代 L1 身份层与 L2 闸门） ----------

def authorize(parsed: Dict[str, Any], approved: bool = False,
              double_confirmed: bool = False) -> Dict[str, Any]:
    """按品级给出判定。品一须拍板；「斩」另须二次确认；品二常规授权；品三默认放行。

    返回 {"allowed": bool, "reason": str, "audit": str}；拒绝一律留痕语义。
    """
    tier = parsed.get("tier")
    opcode = parsed.get("opcode")
    meta = TIERS.get(tier)
    if meta is None:
        return {"allowed": False, "reason": f"未知品级，fail-closed: {tier!r}", "audit": "留痕"}
    if tier == "品一·敕":
        if not approved:
            return {"allowed": False, "reason": "品一·敕须用户拍板，未拍板拒绝", "audit": "留痕"}
        if opcode == "斩" and not double_confirmed:
            return {"allowed": False, "reason": "「斩」须拍板＋二次确认（回滚语义待立规）", "audit": "留痕"}
        return {"allowed": True, "reason": f"品一·敕已拍板（{opcode}）", "audit": "留痕"}
    if tier == "品二·令":
        return {"allowed": True, "reason": f"品二·令常规授权（{opcode}）", "audit": "留痕"}
    return {"allowed": True, "reason": f"品三·符只读放行（{opcode}）", "audit": "留痕即可"}


# ---------- 紫微讳语义转译算子（压缩令） ----------

HUI_VERSION = "v0.1"

# 内置讳表（v0.1 仅一讳）：紫微讳（雨＋聻合文，不取码位）
_BUILTIN_HUI = {
    "紫微讳": {
        "glyph": "雨＋聻（合文，不取码位）",
        "payload": {
            "身份": "北极紫微大帝讳字",
            "权限": "品一·敕（全权，动用仍须拍板）",
            "展开": f"北极驱邪院指令集 {SET_VERSION} 全表引用",
            "纪律": "fail-closed；未知讳不展开，符验不符不执行",
        },
    }
}

# 运行期登记表：内置讳 + 本进程 hui_compress 登记的讳（封闭域，不覆盖）
_HUI_REGISTRY: Dict[str, Dict[str, Any]] = {k: dict(v) for k, v in _BUILTIN_HUI.items()}


def hui_compress(name: str, payload: Dict[str, Any]) -> str:
    """登记新讳并返回压缩令 讳|<讳版>|<讳名>|<hash16>。重名不覆盖（封闭域）。"""
    if not name or not name.endswith("讳"):
        raise DirectiveError(f"讳名须以「讳」结尾: {name!r}")
    if name in _HUI_REGISTRY:
        raise DirectiveError(f"讳名已存在，不覆盖: {name!r}")
    if not isinstance(payload, dict) or not payload:
        raise DirectiveError("载荷须为非空 dict")
    h16 = payload_hash(payload)
    _HUI_REGISTRY[name] = {"glyph": f"讳·{name}", "payload": payload, "hash": h16}
    return f"讳|{HUI_VERSION}|{name}|{h16}"


def hui_reset_registry() -> None:
    """重置登记表为内置讳（测试/运维辅助；运行期登记的讳不落盘，进程结束即失）。"""
    _HUI_REGISTRY.clear()
    _HUI_REGISTRY.update({k: dict(v) for k, v in _BUILTIN_HUI.items()})


def _hui_parse(token: str) -> Tuple[str, str]:
    parts = token.split("|")
    if len(parts) != 4 or parts[0] != "讳" or parts[1] != HUI_VERSION:
        raise DirectiveError(f"非本版压缩令: {token!r}")
    name, h16 = parts[2], parts[3]
    if name not in _HUI_REGISTRY:
        raise DirectiveError(f"未知讳，fail-closed: {name!r}")
    return name, h16


def hui_expand(token: str) -> Dict[str, Any]:
    """展开压缩令为载荷。未知讳或哈希不符一律拒绝（fail-closed）。"""
    name, h16 = _hui_parse(token)
    entry = _HUI_REGISTRY[name]
    if entry.get("hash") and entry["hash"] != h16:
        raise DirectiveError(f"符验不符，fail-closed: {name!r}")
    if payload_hash(entry["payload"]) != h16:
        raise DirectiveError(f"载荷哈希不符，fail-closed: {name!r}")
    return entry["payload"]


def hui_verify(token: str) -> bool:
    """只验不展开。"""
    try:
        hui_expand(token)
        return True
    except DirectiveError:
        return False


def builtin_hui_token() -> str:
    """内置紫微讳的压缩令（登记表内置，无需 compress）。"""
    return f"讳|{HUI_VERSION}|紫微讳|{payload_hash(_BUILTIN_HUI['紫微讳']['payload'])}"


# ---------- 自检演示 ----------

def selftest() -> Dict[str, Any]:
    """四类自检：指令构造/解析、fail-closed 拒绝、品级判定、讳算子。只返回结果，不写文件。"""
    results = []

    def case(name: str, ok: bool, detail: Any = None) -> None:
        results.append({"case": name, "ok": ok, "detail": detail})

    # 1. 指令构造与解析（品三·召）
    d = build_directive("召", "账本快照")
    p = parse_directive(d)
    case("指令构造与解析", p["opcode"] == "召" and p["tier"] == "品三·符")

    # 2. fail-closed：篡改符验 / 未知令名 / 品级越权
    tampered = d[:-1] + ("0" if d[-1] != "0" else "1")
    for name, fn in (
        ("篡改符验拒绝", lambda: parse_directive(tampered)),
        ("未知令名拒绝", lambda: parse_directive(build_directive("召", "x").replace("|召|", "|敕令|"))),
        ("品级越权拒绝", lambda: parse_directive(
            "|".join([DIRECTIVE_PREFIX, SET_VERSION, "品一·敕", "召", "x",
                      payload_hash({"院版": SET_VERSION, "品级": "品一·敕", "令名": "召", "对象": "x"})]))),
    ):
        try:
            fn()
            case(name, False, "未拒绝")
        except DirectiveError:
            case(name, True)

    # 3. 品级判定：品一未拍板拒绝、拍板放行、斩须二次确认、品三放行
    d_feng = parse_directive(build_directive("封", "示例服务实例"))
    case("品一未拍板拒绝", not authorize(d_feng)["allowed"])
    case("品一拍板放行", authorize(d_feng, approved=True)["allowed"])
    d_zhan = parse_directive(build_directive("斩", "示例任务"))
    case("斩无二次确认拒绝", not authorize(d_zhan, approved=True)["allowed"])
    case("斩二次确认放行", authorize(d_zhan, approved=True, double_confirmed=True)["allowed"])
    d_zhao = parse_directive(build_directive("召", "账本快照"))
    case("品三默认放行", authorize(d_zhao)["allowed"])

    # 4. 讳算子：内置讳展开、新讳登记/展开、篡改拒绝、未知讳拒绝
    tok = builtin_hui_token()
    case("内置紫微讳展开", hui_expand(tok).get("身份") == "北极紫微大帝讳字")
    new_tok = hui_compress("封禁示例讳", {"品级": "品一·敕", "令名": "封", "对象": "示例服务实例"})
    case("新讳登记并展开", hui_expand(new_tok).get("令名") == "封")
    bad = new_tok.split("|")
    bad[3] = "0" * 16
    case("篡改符验拒绝", not hui_verify("|".join(bad)))
    case("未知讳拒绝", not hui_verify(f"讳|{HUI_VERSION}|不存在的讳|{'a' * 16}"))

    return {"version": SET_VERSION, "hui_version": HUI_VERSION,
            "passed": all(r["ok"] for r in results), "cases": results}


if __name__ == "__main__":
    report = selftest()
    for c in report["cases"]:
        print(f" [{'✓' if c['ok'] else '✗'}] {c['case']}")
    print(f"selftest: {'ALL PASS' if report['passed'] else 'FAILED'}")
    raise SystemExit(0 if report["passed"] else 1)
