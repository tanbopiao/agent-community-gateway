#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""命令层词汇与压缩令牌模块测试（v0.2 中性化命名，2026-12-03 入仓）。

覆盖：指令构造/解析、fail-closed 五类拒绝（格式/版本/指令/层级/哈希）、
层级判定（审批/二次确认/常规授权/只读放行）、压缩令牌（内置展开/新登记/
篡改拒绝/未知拒绝/重名不覆盖）。
"""
import pytest

from gateway.directive_set import (
    DIRECTIVE_FORMAT,
    SET_VERSION,
    DirectiveError,
    OPCODES,
    TIERS,
    authorize,
    build_directive,
    builtin_token,
    parse_directive,
    payload_hash,
    selftest,
    token_compress,
    token_expand,
    token_reset_registry,
    token_verify,
)


@pytest.fixture(autouse=True)
def _fresh_token_registry():
    """每个用例前重置令牌登记表，避免用例间状态串扰。"""
    token_reset_registry()
    yield
    token_reset_registry()


# ---------- 指令集正本 ----------

def test_opcode_table_v02():
    """十二指令在表，层级三层齐备，一级四令/二级五令/三级三令。"""
    assert len(OPCODES) == 12
    assert set(TIERS) == {"一级·审批", "二级·常规", "三级·只读"}
    by_tier = {}
    for o in OPCODES:
        by_tier.setdefault(o["tier"], []).append(o["name"])
    assert len(by_tier["一级·审批"]) == 4 and set(by_tier["一级·审批"]) == {"授", "停", "复", "止"}
    assert len(by_tier["二级·常规"]) == 5 and set(by_tier["二级·常规"]) == {"录", "转", "发", "隔", "限"}
    assert len(by_tier["三级·只读"]) == 3 and set(by_tier["三级·只读"]) == {"查", "验", "巡"}


def test_format_constant():
    assert DIRECTIVE_FORMAT == "CMD|<版本>|<层级>|<指令>|<对象>|<哈希>"
    assert SET_VERSION == "v0.2"


# ---------- 指令构造与解析 ----------

def test_build_and_parse_roundtrip():
    d = build_directive("查", "账本快照")
    assert d.startswith("CMD|" + SET_VERSION + "|三级·只读|查|账本快照|")
    p = parse_directive(d)
    assert p["opcode"] == "查" and p["tier"] == "三级·只读" and p["target"] == "账本快照"
    assert p["opcode_meta"]["semantics"] == "查询、取数"


def test_payload_hash_deterministic():
    a = payload_hash({"b": 1, "a": "x"})
    b = payload_hash({"a": "x", "b": 1})
    assert a == b and len(a) == 16


# ---------- fail-closed 拒绝 ----------

def test_reject_malformed_format():
    for bad in ["", "CMD", "CMD|v0.2|三级·只读|查", "TOK|v0.2|三级·只读|查|x|0123456789abcdef"]:
        with pytest.raises(DirectiveError):
            parse_directive(bad)


def test_reject_wrong_set_version():
    d = build_directive("查", "x")
    bad = d.replace("|" + SET_VERSION + "|", "|v9.9|", 1)
    with pytest.raises(DirectiveError):
        parse_directive(bad)


def test_reject_unknown_opcode():
    with pytest.raises(DirectiveError):
        build_directive("指令", "x")  # 不在十二指令表
    with pytest.raises(DirectiveError):
        parse_directive("CMD|v0.2|三级·只读|指令|x|0123456789abcdef")


def test_reject_tier_mismatch():
    # 层级与指令正本不符（查应为三级·只读），即使哈希自洽也拒绝
    payload = {"版本": SET_VERSION, "层级": "一级·审批", "指令": "查", "对象": "x"}
    line = "|".join(["CMD", SET_VERSION, "一级·审批", "查", "x", payload_hash(payload)])
    with pytest.raises(DirectiveError):
        parse_directive(line)


def test_reject_tampered_digest():
    d = build_directive("查", "x")
    tampered = d[:-1] + ("0" if d[-1] != "0" else "1")
    with pytest.raises(DirectiveError):
        parse_directive(tampered)


def test_reject_empty_target():
    with pytest.raises(DirectiveError):
        build_directive("查", "")


# ---------- 层级判定 ----------

def test_tier1_requires_approval():
    p = parse_directive(build_directive("停", "示例服务实例"))
    assert not authorize(p)["allowed"]
    assert authorize(p, approved=True)["allowed"]


def test_zhi_requires_double_confirm():
    p = parse_directive(build_directive("止", "示例任务"))
    assert not authorize(p, approved=True)["allowed"]
    assert authorize(p, approved=True, double_confirmed=True)["allowed"]


def test_tier2_and_tier3_flow():
    p2 = parse_directive(build_directive("录", "审计留痕"))
    assert authorize(p2)["allowed"]
    p3 = parse_directive(build_directive("查", "账本快照"))
    assert authorize(p3)["allowed"]


# ---------- 压缩令牌 ----------

def test_builtin_token_expand():
    tok = builtin_token()
    payload = token_expand(tok)
    assert payload["身份"] == "内置全权令牌"
    assert payload["权限"].startswith("一级·审批")
    assert SET_VERSION in payload["展开"]
    assert token_verify(tok)


def test_token_compress_expand_roundtrip():
    tok = token_compress("停用示例令牌", {"层级": "一级·审批", "指令": "停", "对象": "示例服务实例"})
    assert tok.startswith("TOK|v0.2|停用示例令牌|")
    assert token_expand(tok)["指令"] == "停"


def test_token_reject_tampered():
    tok = token_compress("停用示例令牌", {"层级": "一级·审批", "指令": "停", "对象": "x"})
    parts = tok.split("|")
    parts[3] = "0" * 16
    assert not token_verify("|".join(parts))
    with pytest.raises(DirectiveError):
        token_expand("|".join(parts))


def test_token_reject_unknown():
    assert not token_verify(f"TOK|v0.2|不存在的令牌|{'a' * 16}")
    with pytest.raises(DirectiveError):
        token_expand(f"TOK|v0.2|不存在的令牌|{'a' * 16}")


def test_token_reject_duplicate_and_bad_name():
    payload = {"指令": "录", "对象": "x"}
    token_compress("记录示例令牌", payload)
    with pytest.raises(DirectiveError):
        token_compress("记录示例令牌", payload)  # 封闭域，重名不覆盖
    with pytest.raises(DirectiveError):
        token_compress("", payload)  # 令牌名须为非空字符串
    with pytest.raises(DirectiveError):
        token_compress("空载荷令牌", {})


# ---------- 自检 ----------

def test_selftest_all_pass():
    report = selftest()
    assert report["passed"], [c for c in report["cases"] if not c["ok"]]
