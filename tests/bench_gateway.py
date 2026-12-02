#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ATH 网关吞吐基准 v1.0 —— 压测证据件（可复现）

用法: python3 tests/bench_gateway.py [并发数] [总请求数]
默认: 并发 32, 总请求 16000。测 /health 轻端点与 /ath/handshake/init 完整握手两口径。
"""
import json, os, subprocess, sys, time, urllib.request, secrets, tempfile, shutil
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GW = os.path.join(ROOT, "gateway", "ath_gateway.py")
PORT = 19131
BASE = f"http://127.0.0.1:{PORT}"


def call(path, body=None):
    req = urllib.request.Request(BASE + path, method="POST" if body else "GET")
    if body:
        req.add_header("Content-Type", "application/json")
        data = json.dumps(body).encode()
    else:
        data = None
    try:
        with urllib.request.urlopen(req, data=data, timeout=10) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code  # 429 限流响应按有效响应计


def bench(fn, n, workers):
    t0 = time.time()
    with ThreadPoolExecutor(workers) as ex:
        list(ex.map(lambda i: fn(), range(n)))
    dt = time.time() - t0
    return n / dt, dt


def main():
    workers = int(sys.argv[1]) if len(sys.argv) > 1 else 32
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 16000
    tmp = tempfile.mkdtemp(prefix="ath-bench-")
    # R1 整改(2026-12-02): P3 后网关默认不播种, bench 显式开播种开关,
    # 与 tests/test_ath_gateway.py 同口径, 干净环境可直接运行
    env = dict(os.environ, ATH_DATA_DIR=tmp, ATH_SEED_DEMO="1")
    p = subprocess.Popen([sys.executable, GW, str(PORT)], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                call("/health"); break
            except Exception:
                time.sleep(0.2)
        rps, dt = bench(lambda: call("/health"), n, workers)
        print(f"lightweight /health: {rps:.0f} req/s  ({n} req, {workers} workers, {dt:.2f}s)")
        agents = json.load(open(os.path.join(tmp, "agents.json")))
        cid = next(iter(agents)); did = agents[cid]["did"]

        def hs():
            call("/ath/handshake/init", {"client_did": did, "nonce": secrets.token_hex(16)})
        rps2, dt2 = bench(hs, min(n, 8000), workers)
        print(f"handshake/init:      {rps2:.0f} req/s  ({min(n,8000)} req, {workers} workers, {dt2:.2f}s)")
        print(f"env: py={sys.version.split()[0]} workers={workers}")
    finally:
        p.terminate()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
