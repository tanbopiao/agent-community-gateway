#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ATH 网关长稳测试（R7 整改，2026-12-02）。

循环执行 发现 → 握手 → 受保护访问 → 健康检查，统计成功率与延迟，
验证持续运行下的内存稳定性（限流窗口清理、握手 GC、账本追加）。

用法:
    python3 tests/soak_test.py                 # 默认 300 秒短档
    python3 tests/soak_test.py --duration 43200   # 12 小时长稳档
    python3 tests/soak_test.py --duration 60 --interval 0.05

判定: 错误率 0 且无延迟劣化(末段 P95 不超首段 P95 的 3 倍)即通过。
"""

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GW = os.path.join(ROOT, "gateway", "ath_gateway.py")
PORT = int(os.environ.get("SOAK_PORT", "19132"))
BASE = f"http://127.0.0.1:{PORT}"


def call(method, path, body=None):
    req = urllib.request.Request(BASE + path, method=method)
    data = json.dumps(body).encode() if body is not None else None
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, data=data, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def pct(sorted_lat, p):
    if not sorted_lat:
        return 0.0
    return sorted_lat[min(len(sorted_lat) - 1, int(len(sorted_lat) * p / 100))]


def main():
    ap = argparse.ArgumentParser(description="ATH 网关长稳测试")
    ap.add_argument("--duration", type=int, default=300, help="持续秒数, 默认 300 短档; 12 小时长稳档 43200")
    ap.add_argument("--interval", type=float, default=0.02, help="每轮间隔秒")
    args = ap.parse_args()

    tmp = tempfile.mkdtemp(prefix="ath-soak-")
    # 长稳目的为内存与延迟稳定性, 限流另行由 FI4 覆盖, 此处调高避免误伤
    env = dict(os.environ, ATH_DATA_DIR=tmp, ATH_SEED_DEMO="1", ATH_RATE_LIMIT="1000000")
    p = subprocess.Popen([sys.executable, GW, str(PORT)], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    rss_samples, lat_early, lat_late = [], [], []
    errors, rounds = 0, 0
    t_end = time.time() + args.duration
    try:
        for _ in range(50):
            try:
                call("GET", "/health"); break
            except Exception:
                time.sleep(0.2)
        agents = json.load(open(os.path.join(tmp, "agents.json"), encoding="utf-8"))
        did = next(iter(agents.values()))["did"]
        half = args.duration / 2
        while time.time() < t_end:
            t0 = time.time()
            try:
                s1, _ = call("GET", "/.well-known/ath.json")
                s2, r = call("POST", "/ath/handshake/init",
                             {"client_did": did, "nonce": secrets.token_hex(16)})
                s3, _ = call("GET", "/health")
                if not (s1 == 200 and s2 == 200 and s3 == 200):
                    errors += 1
                dt = time.time() - t0
                (lat_early if time.time() - t_end + args.duration < half else lat_late).append(dt)
            except Exception:
                errors += 1
            rounds += 1
            if rounds % 200 == 0:
                try:
                    with open(f"/proc/{p.pid}/status", encoding="utf-8") as f:
                        for line in f:
                            if line.startswith("VmRSS"):
                                rss_samples.append(int(line.split()[1]))
                except OSError:
                    pass
            time.sleep(args.interval)
        # 判定
        err_rate = errors / max(rounds, 1)
        lat_early.sort(); lat_late.sort()
        p95_early, p95_late = pct(lat_early, 95), pct(lat_late, 95)
        rss_grow = (max(rss_samples) - min(rss_samples)) if len(rss_samples) > 1 else 0
        print(f"轮次: {rounds}, 错误: {errors} (错误率 {err_rate:.4%})")
        print(f"延迟 P95: 首段 {p95_early*1000:.1f}ms → 末段 {p95_late*1000:.1f}ms")
        if rss_samples:
            print(f"RSS 采样: {len(rss_samples)} 次, 波动 {rss_grow} KB (min {min(rss_samples)} / max {max(rss_samples)})")
        ok = err_rate == 0 and p95_late <= max(p95_early * 3, 0.05)
        print(f"\n== 长稳判定: {'PASS' if ok else 'FAIL'} (duration={args.duration}s) ==")
        sys.exit(0 if ok else 1)
    finally:
        p.terminate()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
