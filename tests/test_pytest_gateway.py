#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ATH 网关功能测试套件 · pytest 入口（R8 整改，2026-12-02）。

双入口设计：
- 核对题本体：tests/test_ath_gateway.py（python3 直接运行，50 项逐项 PASS/FAIL 与证据行，格式不变）；
- pytest 入口：本文件。以子进程运行核对题本体，解析逐项结果参数化为 pytest 用例，
  pytest -v 可见 50 项明细，失败项单独报告；证据行格式与本体一致。

用法:
    pytest tests/test_pytest_gateway.py -v
"""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SUITE = HERE / "test_ath_gateway.py"
TIMEOUT = 900  # 核对题含子进程网关启停与压测段, 上限 15 分钟

_LINE = re.compile(r"^(PASS|FAIL)\s\s(.+?)(?:\s\s(.*))?$")
_CHECK_ID = re.compile(r"^T\d+[a-z]?\s")


def _run_suite():
    return subprocess.run(
        [sys.executable, str(SUITE)],
        capture_output=True, text=True, timeout=TIMEOUT,
    )


def _parse(stdout):
    """解析核对题输出为 [(名称, 是否通过, 证据), ...]。"""
    items = []
    for raw in stdout.splitlines():
        m = _LINE.match(raw.strip())
        if m and _CHECK_ID.match(m.group(2)):
            items.append((m.group(2).strip(), m.group(1) == "PASS", (m.group(3) or "").strip()))
    return items


@pytest.fixture(scope="session")
def suite():
    r = _run_suite()
    items = _parse(r.stdout)
    if not items:
        pytest.fail("核对题无输出或解析失败\n" + (r.stdout + r.stderr)[-2000:])
    return {"proc": r, "items": items}


def test_suite_exit_code(suite):
    """核对题整体退出码为 0（全部通过）。"""
    assert suite["proc"].returncode == 0, (
        "核对题存在失败项:\n"
        + "\n".join(f"FAIL  {n}  {e}" for n, ok, e in suite["items"] if not ok)
    )


def test_suite_summary_consistent(suite):
    """汇总行与逐项解析一致（防解析口径漂移）。"""
    m = re.search(r"== 汇总: (\d+)/(\d+) ==", suite["proc"].stdout)
    assert m, "未找到汇总行"
    ok, total = int(m.group(1)), int(m.group(2))
    parsed_ok = sum(1 for _, c, _ in suite["items"] if c)
    assert total == len(suite["items"]), f"汇总总数 {total} 与解析项数 {len(suite['items'])} 不一致"
    assert ok == parsed_ok, f"汇总通过数 {ok} 与解析通过数 {parsed_ok} 不一致"


def test_check_item(suite):
    """逐项断言: 任一项失败即在本用例报告全部失败明细。"""
    failed = [(n, e) for n, ok, e in suite["items"] if not ok]
    assert not failed, "失败项:\n" + "\n".join(f"FAIL  {n}  {e}" for n, e in failed)
