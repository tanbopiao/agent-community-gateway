#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""自证关：对本仓网关跑 ATH 一致性测试套件（对称标准自查）。

流程：拉起网关（临时数据目录，注册/确认通道启用，增强确认形态）→
注册一次性测试接入方 → 对 127.0.0.1 跑一致性套件 → 原样透传套件退出码。

用法：
    python3 tools/run_self_conformance.py --suite-dir /path/to/ath-conformance-suite
    python3 tools/run_self_conformance.py            # 套件缺省时按锁定版本克隆检出公开仓

退出码：套件全部通过为 0，任一失败为 1（与套件口径一致）。
"""
import argparse
import hashlib
import hmac
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.request

_HERE = os.path.dirname(os.path.abspath(__file__))
GATEWAY = os.path.join(_HERE, "..", "gateway", "ath_gateway.py")
SUITE_REPO = "https://github.com/tanbopiao/ath-conformance-suite.git"
# 锁定套件版本：套件漂移不再自动进自证关，升级须显式更新此 SHA。
# 当前锁定 61c1a42（发现文档版本断言动态化，接受 0.1/0.2——对齐网关评审硬伤①修复后版本升 0.2），本地实测 13/13 全过。
# 环境变量 SUITE_REF 可覆盖默认值，与工作流 env.SUITE_REF 同源，避免双处分叉。
SUITE_REF = os.environ.get(
    "SUITE_REF", "61c1a4233056ba680b0f12eef0c0c32b66149da4")


def wait_ready(url, proc, timeout=15):
    """等待网关发现文档可访问；进程提前退出或超时即失败。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            sys.exit(f"网关进程提前退出，退出码 {proc.returncode}")
        try:
            with urllib.request.urlopen(url, timeout=1) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.2)
    sys.exit("网关就绪超时")


def register_agent(base, reg_secret):
    """用注册凭证注册一次性测试接入方，返回 client_id/secret/did。
    K2 整改(2026-12-02): 注册凭证加时间戳——proof 覆盖 registered_at。"""
    name = "ci-self-conformance-" + secrets.token_hex(4)
    registered_at = int(time.time())
    proof = hmac.new(reg_secret.encode(),
                     ("register:" + name + ":" + str(registered_at)).encode(),
                     hashlib.sha256).hexdigest()
    req = urllib.request.Request(
        base + "/ath/agents/register",
        json.dumps({"name": name, "registered_at": registered_at,
                    "registration_proof": proof}).encode(),
        {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        reg = json.loads(r.read())
    return reg["client_id"], reg["client_secret"], reg["did"]


def main():
    ap = argparse.ArgumentParser(description="ATH 网关自证关（一致性套件接入）")
    ap.add_argument("--suite-dir", help="一致性套件目录；缺省时按锁定版本克隆检出公开仓")
    ap.add_argument("--port", type=int, default=9130)
    ap.add_argument("--base-url", help="被测网关基址；缺省 http://127.0.0.1:<port>")
    args = ap.parse_args()

    suite_dir = args.suite_dir
    if not suite_dir:
        suite_dir = os.path.join(tempfile.mkdtemp(prefix="ath-suite-"),
                                 "ath-conformance-suite")
        subprocess.run(["git", "clone", "--quiet", SUITE_REPO, suite_dir],
                       check=True)
        subprocess.run(["git", "-C", suite_dir, "checkout", "--quiet", SUITE_REF],
                       check=True)
    runner = os.path.join(suite_dir, "ath_conformance", "runner.py")
    if not os.path.isfile(runner):
        sys.exit("套件目录缺少 ath_conformance/runner.py: " + suite_dir)

    reg_secret = secrets.token_hex(16)
    confirm_secret = secrets.token_hex(16)
    data_dir = tempfile.mkdtemp(prefix="ath-gateway-data-")
    env = dict(os.environ,
               ATH_DATA_DIR=data_dir,
               ATH_SEED_DEMO="0",  # 不播种示例接入方，接入方由本脚本现场注册
               ATH_REGISTRATION_SECRET=reg_secret,
               ATH_USER_CONFIRM_SECRET=confirm_secret)  # 增强形态：确认需证明
    base = args.base_url or f"http://127.0.0.1:{args.port}"
    proc = subprocess.Popen([sys.executable, os.path.abspath(GATEWAY), str(args.port)],
                            env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.STDOUT)
    try:
        wait_ready(base + "/.well-known/ath.json", proc)
        cid, csec, did = register_agent(base, reg_secret)
        print(f"测试接入方已注册: client_id={cid} did={did}")
        suite_env = dict(os.environ,
                         ATH_CLIENT_ID=cid, ATH_CLIENT_SECRET=csec, ATH_CLIENT_DID=did,
                         ATH_USER_ID="user-ci", ATH_USER_CONFIRM_SECRET=confirm_secret)
        rc = subprocess.call([sys.executable, runner, base], env=suite_env)
        if rc != 0:
            # 诊断: 套件失败时打印审计账本, 便于定位是哪一步被网关拒绝
            audit_file = os.path.join(data_dir, "audit.jsonl")
            if os.path.exists(audit_file):
                print("---- 审计账本（诊断） ----")
                with open(audit_file, encoding="utf-8") as f:
                    print(f.read())
        sys.exit(rc)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    main()
