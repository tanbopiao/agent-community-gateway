#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""北极驱邪院指令集模块测试（v0.1，2026-12-03 入仓）。

覆盖：指令构造/解析、fail-closed 五类拒绝（格式/院版/令名/品级/符验）、
品级判定（拍板/二次确认/常规授权/只读放行）、紫微讳算子（内置展开/新讳登记/
篡改拒绝/未知讳拒绝/重名不覆盖）。
"""
import pytest

from gateway.beiji_directive import (
    DIRECTIVE_FORMAT,
    SET_VERSION,
    DirectiveError,
    OPCODES,
    TIERS,
    authorize,
    build_directive,
    builtin_hui_token,
    hui_compress,
    hui_expand,
    hui_reset_registry,
    hui_verify,
    parse_directive,
    payload_hash,
    selftest,
)


@pytest.fixture(autouse=True)
def _fresh_hui_registry():
    """每个用例前重置讳登记表，避免用例间状态串扰。"""
    hui_reset_registry()
    yield
    hui_reset_registry()


# ---------- 指令集正本 ----------

def test_opcode_table_v01():
    """十二令在表，品级三层齐备，品一四令/品二四令/品三四令。"""
    assert len(OPCODES) == 12
    assert set(TIERS) == {"品一·敕", "品二·令", "品三·符"}
    by_tier = {}
    for o in OPCODES:
        by_tier.setdefault(o["tier"], []).append(o["name"])
    assert len(by_tier["品一·敕"]) == 4 and set(by_tier["品一·敕"]) == {"敕", "封", "赦", "斩"}
    assert len(by_tier["品二·令"]) == 5 and set(by_tier["品二·令"]) == {"录", "化", "传", "拘", "镇"}
    assert len(by_tier["品三·符"]) == 3 and set(by_tier["品三·符"]) == {"召", "勘", "巡"}


def test_format_constant():
    assert DIRECTIVE_FORMAT == "敕|<院版>|<品级>|<令名>|<对象>|<符验>"
    assert SET_VERSION == "v0.1"


# ---------- 指令构造与解析 ----------

def test_build_and_parse_roundtrip():
    d = build_directive("召", "账本快照")
    assert d.startswith("敕|" + SET_VERSION + "|品三·符|召|账本快照|")
    p = parse_directive(d)
    assert p["opcode"] == "召" and p["tier"] == "品三·符" and p["target"] == "账本快照"
    assert p["opcode_meta"]["semantics"] == "查询、取数"


def test_payload_hash_deterministic():
    a = payload_hash({"b": 1, "a": "x"})
    b = payload_hash({"a": "x", "b": 1})
    assert a == b and len(a) == 16


# ---------- fail-closed 拒绝 ----------

def test_reject_malformed_format():
    for bad in ["", "敕", "敕|v0.1|品三·符|召", "令|v0.1|品三·符|召|x|0123456789abcdef"]:
        with pytest.raises(DirectiveError):
            parse_directive(bad)


def test_reject_wrong_set_version():
    d = build_directive("召", "x")
    bad = d.replace("|" + SET_VERSION + "|", "|v9.9|", 1)
    with pytest.raises(DirectiveError):
        parse_directive(bad)


def test_reject_unknown_opcode():
    with pytest.raises(DirectiveError):
        build_directive("敕令", "x")  # 不在十二令表
    with pytest.raises(DirectiveError):
        parse_directive("敕|v0.1|品三·符|敕令|x|0123456789abcdef")


def test_reject_tier_mismatch():
    # 品级与令名正本不符（召应为品三·符），即使哈希自洽也拒绝
    payload = {"院版": SET_VERSION, "品级": "品一·敕", "令名": "召", "对象": "x"}
    line = "|".join(["敕", SET_VERSION, "品一·敕", "召", "x", payload_hash(payload)])
    with pytest.raises(DirectiveError):
        parse_directive(line)


def test_reject_tampered_fuyan():
    d = build_directive("召", "x")
    tampered = d[:-1] + ("0" if d[-1] != "0" else "1")
    with pytest.raises(DirectiveError):
        parse_directive(tampered)


def test_reject_empty_target():
    with pytest.raises(DirectiveError):
        build_directive("召", "")


# ---------- 品级判定 ----------

def test_tier1_requires_approval():
    p = parse_directive(build_directive("封", "示例服务实例"))
    assert not authorize(p)["allowed"]
    assert authorize(p, approved=True)["allowed"]


def test_zhan_requires_double_confirm():
    p = parse_directive(build_directive("斩", "示例任务"))
    assert not authorize(p, approved=True)["allowed"]
    assert authorize(p, approved=True, double_confirmed=True)["allowed"]


def test_tier2_and_tier3_flow():
    p2 = parse_directive(build_directive("录", "审计留痕"))
    assert authorize(p2)["allowed"]
    p3 = parse_directive(build_directive("召", "账本快照"))
    assert authorize(p3)["allowed"]


# ---------- 紫微讳算子 ----------

def test_builtin_hui_expand():
    tok = builtin_hui_token()
    payload = hui_expand(tok)
    assert payload["身份"] == "北极紫微大帝讳字"
    assert payload["权限"].startswith("品一·敕")
    assert SET_VERSION in payload["展开"]
    assert hui_verify(tok)


def test_hui_compress_expand_roundtrip():
    tok = hui_compress("封禁示例讳", {"品级": "品一·敕", "令名": "封", "对象": "示例服务实例"})
    assert tok.startswith("讳|v0.1|封禁示例讳|")
    assert hui_expand(tok)["令名"] == "封"


def test_hui_reject_tampered():
    tok = hui_compress("封禁示例讳", {"品级": "品一·敕", "令名": "封", "对象": "x"})
    parts = tok.split("|")
    parts[3] = "0" * 16
    assert not hui_verify("|".join(parts))
    with pytest.raises(DirectiveError):
        hui_expand("|".join(parts))


def test_hui_reject_unknown():
    assert not hui_verify(f"讳|v0.1|不存在的讳|{'a' * 16}")
    with pytest.raises(DirectiveError):
        hui_expand(f"讳|v0.1|不存在的讳|{'a' * 16}")


def test_hui_reject_duplicate_and_bad_name():
    payload = {"令名": "录", "对象": "x"}
    hui_compress("记录示例讳", payload)
    with pytest.raises(DirectiveError):
        hui_compress("记录示例讳", payload)  # 封闭域，重名不覆盖
    with pytest.raises(DirectiveError):
        hui_compress("无讳后缀", payload)  # 讳名须以「讳」结尾
    with pytest.raises(DirectiveError):
        hui_compress("空载荷讳", {})


# ---------- 自检 ----------

def test_selftest_all_pass():
    report = selftest()
    assert report["passed"], [c for c in report["cases"] if not c["ok"]]
