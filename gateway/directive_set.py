#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""命令层词汇与压缩令牌模块（v0.2 中性化命名，2026-12-03 入仓）。

职责：提供网关侧可调用的命令层词汇——原子指令（opcode）、载荷哈希绑定、
压缩令牌（一个短令牌展开为完整语义载荷）。
口径：纯标准库、封闭域、fail-closed、零临场造规则；指令名取通行动词。
本版为中性化公开命名（v0.2），语义与边界与 v0.1 内部稿一致，仅命名中性化。

与网关的关系：本模块是命令层词汇与判定词汇，只做解析、哈希校验与层级判定，
不做身份判定（归 L1 身份层），不替代闸门审批（L2 行为闸）；不改 ath_gateway.py 正本、
不改转译闭环。层级与网关权限的对接属后续版本（诚实边界第 1 条）。

诚实边界：
  1. 十二指令为词汇层提案，本模块未接入网关请求处理路径，接入属后续版本；
  2. 载荷哈希只验完整性，身份与权限判定仍归 L1 身份层；
  3. 「止」的回滚语义未定义，v0.2 按「审批＋二次确认」处理，回滚机制待立规；
  4. 压缩令牌的载荷绑定与哈希校验不替代加密签名机制。

API:
    payload_hash(payload)            -> str   规范化序列化 SHA-256 前 16 位
    build_directive(opcode, target)  -> str   构造指令行
    parse_directive(text)            -> dict  解析指令行，fail-closed
    authorize(parsed, approved=...)  -> dict  层级判定（审批/二次确认/留痕）
    token_compress(name, payload)    -> str   登记新令牌，返回 TOK|<版>|<名>|<hash16>
    token_expand(token)              -> dict  展开令牌，未知令牌/哈希不符即拒
    token_verify(token)              -> bool  只验不展开

运行本文件即执行自检演示（只打印，不写文件）。
"""
import hashlib
import json
from typing import Any, Dict, Optional, Tuple

# ---------- 指令集正本（v0.2 中性化命名） ----------

DIRECTIVE_SET_ID = "COMMAND-DIRECTIVE-SET"
SET_VERSION = "v0.2"

# 指令格式：CMD|<版本>|<层级>|<指令>|<对象>|<哈希>
DIRECTIVE_FORMAT = "CMD|<版本>|<层级>|<指令>|<对象>|<哈希>"
DIRECTIVE_PREFIX = "CMD"
DIRECTIVE_FIELDS = 6  # 含前缀 CMD 共 6 段

# 层级三层（权限语义，非身份判定）
TIERS: Dict[str, Dict[str, str]] = {
    "一级·审批": {
        "meaning": "写操作与不可逆操作",
        "approval": "须用户审批",
        "audit": "留痕",
    },
    "二级·常规": {
        "meaning": "常规授权范围内操作",
        "approval": "常规授权",
        "audit": "留痕",
    },
    "三级·只读": {
        "meaning": "只读与巡查",
        "approval": "默认放行",
        "audit": "留痕即可",
    },
}

# 十二指令（指令名/层级/语义/边界，取通行动词）
OPCODES: Tuple[Dict[str, str], ...] = (
    {"name": "查", "tier": "三级·只读", "semantics": "查询、取数", "boundary": "只读"},
    {"name": "验", "tier": "三级·只读", "semantics": "核验、对账", "boundary": "只读＋留痕"},
    {"name": "巡", "tier": "三级·只读", "semantics": "定时巡查", "boundary": "只读＋留痕"},
    {"name": "录", "tier": "二级·常规", "semantics": "记录、归档", "boundary": "只写留痕类存储"},
    {"name": "转", "tier": "二级·常规", "semantics": "转译、格式变换", "boundary": "不改语义"},
    {"name": "发", "tier": "二级·常规", "semantics": "外发、传递", "boundary": "收件方与内容须留痕"},
    {"name": "隔", "tier": "二级·常规", "semantics": "隔离、暂存", "boundary": "可逆，可恢复"},
    {"name": "限", "tier": "二级·常规", "semantics": "限流、压制", "boundary": "降速不终止"},
    {"name": "授", "tier": "一级·审批", "semantics": "授权、委派", "boundary": "签发子任务，须审批"},
    {"name": "停", "tier": "一级·审批", "semantics": "冻结、停用", "boundary": "须审批，可恢复"},
    {"name": "复", "tier": "一级·审批", "semantics": "解禁、恢复", "boundary": "须审批"},
    {"name": "止", "tier": "一级·审批", "semantics": "终止、撤销", "boundary": "须审批＋二次确认；回滚语义待立规"},
)

_OPCODE_INDEX = {o["name"]: o for o in OPCODES}


class DirectiveError(ValueError):
    """指令解析/哈希校验/层级判定失败。fail-closed：一切拒绝都归此类。"""


# ---------- 载荷哈希 ----------

def _canonical(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def payload_hash(payload: Any) -> str:
    """载荷哈希：规范化序列化的 SHA-256 前 16 位。只验完整性，不替代 L1。"""
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()[:16]


# ---------- 指令解析（fail-closed） ----------

def build_directive(opcode: str, target: str) -> str:
    """按正本格式构造指令行：CMD|<版本>|<层级>|<指令>|<对象>|<哈希>。"""
    op = _OPCODE_INDEX.get(opcode)
    if op is None:
        raise DirectiveError(f"指令不在表，fail-closed: {opcode!r}")
    if not target:
        raise DirectiveError("对象缺失，fail-closed")
    payload = {"版本": SET_VERSION, "层级": op["tier"], "指令": opcode, "对象": target}
    return "|".join([DIRECTIVE_PREFIX, SET_VERSION, op["tier"], opcode, target, payload_hash(payload)])


def parse_directive(text: str) -> Dict[str, Any]:
    """解析指令行。字段缺失、版本不符、指令不在表、层级越权、哈希不符一律拒绝。"""
    if not isinstance(text, str):
        raise DirectiveError("指令须为字符串，fail-closed")
    parts = text.split("|")
    if len(parts) != DIRECTIVE_FIELDS or parts[0] != DIRECTIVE_PREFIX:
        raise DirectiveError(f"指令格式不符（应为 {DIRECTIVE_FORMAT}），fail-closed: {text!r}")
    _, set_version, tier, opcode, target, digest = parts
    if set_version != SET_VERSION:
        raise DirectiveError(f"版本不符，fail-closed: {set_version!r}")
    op = _OPCODE_INDEX.get(opcode)
    if op is None:
        raise DirectiveError(f"指令不在表，fail-closed: {opcode!r}")
    if tier != op["tier"]:
        raise DirectiveError(f"层级越权（{opcode} 应为 {op['tier']}），fail-closed: {tier!r}")
    if not target:
        raise DirectiveError("对象缺失，fail-closed")
    payload = {"版本": set_version, "层级": tier, "指令": opcode, "对象": target}
    if payload_hash(payload) != digest:
        raise DirectiveError("哈希不符，fail-closed")
    return {"set_version": set_version, "tier": tier, "opcode": opcode,
            "target": target, "digest": digest, "opcode_meta": dict(op)}


# ---------- 层级判定（命令层词汇，不替代 L1 身份层与 L2 闸门） ----------

def authorize(parsed: Dict[str, Any], approved: bool = False,
              double_confirmed: bool = False) -> Dict[str, Any]:
    """按层级给出判定。一级须审批；「止」另须二次确认；二级常规授权；三级默认放行。

    返回 {"allowed": bool, "reason": str, "audit": str}；拒绝一律留痕语义。
    """
    tier = parsed.get("tier")
    opcode = parsed.get("opcode")
    if tier not in TIERS:
        return {"allowed": False, "reason": f"未知层级，fail-closed: {tier!r}", "audit": "留痕"}
    if tier == "一级·审批":
        if not approved:
            return {"allowed": False, "reason": "一级·审批须用户审批，未审批拒绝", "audit": "留痕"}
        if opcode == "止" and not double_confirmed:
            return {"allowed": False, "reason": "「止」须审批＋二次确认（回滚语义待立规）", "audit": "留痕"}
        return {"allowed": True, "reason": f"一级·审批已通过（{opcode}）", "audit": "留痕"}
    if tier == "二级·常规":
        return {"allowed": True, "reason": f"二级·常规授权（{opcode}）", "audit": "留痕"}
    return {"allowed": True, "reason": f"三级·只读放行（{opcode}）", "audit": "留痕即可"}


# ---------- 压缩令牌 ----------

TOKEN_VERSION = "v0.2"

# 内置令牌表（v0.2 仅一枚）：全权令牌（短令牌展开为完整语义载荷）
_BUILTIN_TOKENS = {
    "全权令牌": {
        "payload": {
            "身份": "内置全权令牌",
            "权限": "一级·审批（全权，动用仍须审批）",
            "展开": f"命令指令集 {SET_VERSION} 全表引用",
            "纪律": "fail-closed；未知令牌不展开，哈希不符不执行",
        },
    }
}

# 运行期登记表：内置令牌 + 本进程 token_compress 登记的令牌（封闭域，不覆盖）
_TOKEN_REGISTRY: Dict[str, Dict[str, Any]] = {k: dict(v) for k, v in _BUILTIN_TOKENS.items()}


def token_compress(name: str, payload: Dict[str, Any]) -> str:
    """登记新令牌并返回 TOK|<版>|<名>|<hash16>。重名不覆盖（封闭域）。"""
    if not name or not isinstance(name, str):
        raise DirectiveError(f"令牌名须为非空字符串: {name!r}")
    if name in _TOKEN_REGISTRY:
        raise DirectiveError(f"令牌名已存在，不覆盖: {name!r}")
    if not isinstance(payload, dict) or not payload:
        raise DirectiveError("载荷须为非空 dict")
    h16 = payload_hash(payload)
    _TOKEN_REGISTRY[name] = {"payload": payload, "hash": h16}
    return f"TOK|{TOKEN_VERSION}|{name}|{h16}"


def token_reset_registry() -> None:
    """重置登记表为内置令牌（测试/运维辅助；运行期登记的令牌不落盘，进程结束即失）。"""
    _TOKEN_REGISTRY.clear()
    _TOKEN_REGISTRY.update({k: dict(v) for k, v in _BUILTIN_TOKENS.items()})


def _token_parse(token: str) -> Tuple[str, str]:
    parts = token.split("|")
    if len(parts) != 4 or parts[0] != "TOK" or parts[1] != TOKEN_VERSION:
        raise DirectiveError(f"非本版压缩令牌: {token!r}")
    name, h16 = parts[2], parts[3]
    if name not in _TOKEN_REGISTRY:
        raise DirectiveError(f"未知令牌，fail-closed: {name!r}")
    return name, h16


def token_expand(token: str) -> Dict[str, Any]:
    """展开压缩令牌为载荷。未知令牌或哈希不符一律拒绝（fail-closed）。"""
    name, h16 = _token_parse(token)
    entry = _TOKEN_REGISTRY[name]
    if entry.get("hash") and entry["hash"] != h16:
        raise DirectiveError(f"哈希不符，fail-closed: {name!r}")
    if payload_hash(entry["payload"]) != h16:
        raise DirectiveError(f"载荷哈希不符，fail-closed: {name!r}")
    return entry["payload"]


def token_verify(token: str) -> bool:
    """只验不展开。"""
    try:
        token_expand(token)
        return True
    except DirectiveError:
        return False


def builtin_token() -> str:
    """内置全权令牌的压缩形式（登记表内置，无需 compress）。"""
    return f"TOK|{TOKEN_VERSION}|全权令牌|{payload_hash(_BUILTIN_TOKENS['全权令牌']['payload'])}"


# ---------- 自检演示 ----------

def selftest() -> Dict[str, Any]:
    """四类自检：指令构造/解析、fail-closed 拒绝、层级判定、令牌算子。只返回结果，不写文件。"""
    results = []

    def case(name: str, ok: bool, detail: Any = None) -> None:
        results.append({"case": name, "ok": ok, "detail": detail})

    # 1. 指令构造与解析（三级·查）
    d = build_directive("查", "账本快照")
    p = parse_directive(d)
    case("指令构造与解析", p["opcode"] == "查" and p["tier"] == "三级·只读")

    # 2. fail-closed：篡改哈希 / 未知指令 / 层级越权
    tampered = d[:-1] + ("0" if d[-1] != "0" else "1")
    for name, fn in (
        ("篡改哈希拒绝", lambda: parse_directive(tampered)),
        ("未知指令拒绝", lambda: parse_directive(build_directive("查", "x").replace("|查|", "|指令|"))),
        ("层级越权拒绝", lambda: parse_directive(
            "|".join([DIRECTIVE_PREFIX, SET_VERSION, "一级·审批", "查", "x",
                      payload_hash({"版本": SET_VERSION, "层级": "一级·审批", "指令": "查", "对象": "x"})]))),
    ):
        try:
            fn()
            case(name, False, "未拒绝")
        except DirectiveError:
            case(name, True)

    # 3. 层级判定：一级未审批拒绝、审批放行、止须二次确认、三级放行
    d_ting = parse_directive(build_directive("停", "示例服务实例"))
    case("一级未审批拒绝", not authorize(d_ting)["allowed"])
    case("一级审批放行", authorize(d_ting, approved=True)["allowed"])
    d_zhi = parse_directive(build_directive("止", "示例任务"))
    case("止无二次确认拒绝", not authorize(d_zhi, approved=True)["allowed"])
    case("止二次确认放行", authorize(d_zhi, approved=True, double_confirmed=True)["allowed"])
    d_cha = parse_directive(build_directive("查", "账本快照"))
    case("三级默认放行", authorize(d_cha)["allowed"])

    # 4. 令牌算子：内置展开、新登记/展开、篡改拒绝、未知拒绝
    tok = builtin_token()
    case("内置全权令牌展开", token_expand(tok).get("身份") == "内置全权令牌")
    new_tok = token_compress("停用示例令牌", {"层级": "一级·审批", "指令": "停", "对象": "示例服务实例"})
    case("新令牌登记并展开", token_expand(new_tok).get("指令") == "停")
    bad = new_tok.split("|")
    bad[3] = "0" * 16
    case("篡改哈希拒绝", not token_verify("|".join(bad)))
    case("未知令牌拒绝", not token_verify(f"TOK|{TOKEN_VERSION}|不存在的令牌|{'a' * 16}"))

    return {"version": SET_VERSION, "token_version": TOKEN_VERSION,
            "passed": all(r["ok"] for r in results), "cases": results}


if __name__ == "__main__":
    report = selftest()
    for c in report["cases"]:
        print(f" [{'✓' if c['ok'] else '✗'}] {c['case']}")
    print(f"selftest: {'ALL PASS' if report['passed'] else 'FAILED'}")
    raise SystemExit(0 if report["passed"] else 1)
