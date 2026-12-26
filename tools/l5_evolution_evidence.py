#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L5 自治进化闭环证据固化工具（2026-12-08, 信通院OS评价·L5备料）

定位：把进化内核（evolve.yml 每小时班）的自治运行证据收成一份
可复算的证据报告，支撑 L5「自治进化闭环」判据备料。证据四类：
    A. 工作流实跑   GitHub Actions evolve.yml 全量运行记录
                    （总班次、成功率、连续绿班、首末班时间）
    B. 归档产出     archive 分支归档文件（每日进化档案）
    C. 提案台账     proposals/pending.json 待评估台账（只增不覆盖）
    D. 裁决闭环     proposals/adjudications.json 裁决册（提案→裁决→入册）

口径：只读采集，不改任何运行状态；凭据走环境变量 GITHUB_TOKEN，
本地兜底读内核凭据路径（不入仓、不打印）；输出落 reports/，
JSON+Markdown 双格式，逐条带可回查指针（run URL / 分支文件路径）。

CLI:
    python3 tools/l5_evolution_evidence.py            # 采集并写报告
    python3 tools/l5_evolution_evidence.py --stdout   # 只打印不落盘
"""
import json
import os
import subprocess
import sys
import urllib.request
import urllib.error
from datetime import datetime, timezone, timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = "tanbopiao/agent-community-gateway"
WORKFLOW = "evolve.yml"
ARCHIVE_BRANCH = "origin/archive"
KERNEL_TOKEN_PATH = os.environ.get("KERNEL_TOKEN_PATH", "~/.kernel/token")
REPORTS_DIR = os.path.join(ROOT, "reports")

CST = timezone(timedelta(hours=8))


def get_token() -> str:
    tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if tok:
        return tok
    try:
        with open(KERNEL_TOKEN_PATH, encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def gh_get(url: str, token: str):
    req = urllib.request.Request(url)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("User-Agent", "l5-evidence/0.1")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def collect_workflow_runs(token: str) -> dict:
    """A. 工作流实跑：翻全量运行记录（每页100，最多翻10页）。"""
    runs = []
    page = 1
    while page <= 10:
        url = (f"https://api.github.com/repos/{REPO}/actions/workflows/"
               f"{WORKFLOW}/runs?per_page=100&page={page}")
        try:
            data = gh_get(url, token)
        except (urllib.error.URLError, urllib.error.HTTPError) as e:
            return {"error": f"workflow API 不可达: {e}", "runs": []}
        batch = data.get("workflow_runs", [])
        runs.extend(batch)
        if len(batch) < 100:
            break
        page += 1
    if not runs:
        return {"error": "无运行记录", "runs": []}
    completed = [r for r in runs if r.get("status") == "completed"]
    success = [r for r in completed if r.get("conclusion") == "success"]
    # 连续绿班：从最新一班往前数
    streak = 0
    for r in completed:
        if r.get("conclusion") == "success":
            streak += 1
        else:
            break
    per_day = {}
    for r in completed:
        day = r["created_at"][:10]
        per_day[day] = per_day.get(day, 0) + 1
    return {
        "total_runs": data.get("total_count", len(runs)),
        "completed_sampled": len(completed),
        "success_count": len(success),
        "success_rate": round(len(success) / len(completed), 4) if completed else None,
        "current_green_streak": streak,
        "first_run_at": min(r["created_at"] for r in completed),
        "latest_run_at": max(r["created_at"] for r in completed),
        "latest_run_url": max(completed, key=lambda r: r["created_at"])["html_url"],
        "runs_per_day": dict(sorted(per_day.items())),
        "sample_run_urls": [r["html_url"] for r in completed[:5]],
    }


def collect_archive_branch(token: str) -> dict:
    """B/C/D. 归档产出、提案台账、裁决闭环（走 GitHub 内容接口，不依赖本地引用）。"""
    out = {"archive_files": [], "pending_proposals": 0,
           "adjudications": 0, "adjudication_rulings": []}

    def list_dir(ref: str, path: str):
        url = f"https://api.github.com/repos/{REPO}/contents/{path}?ref={ref}"
        return gh_get(url, token)

    # B. archive 分支每日进化档案
    try:
        entries = list_dir("archive", "archive")
        out["archive_files"] = [
            {"name": e["name"], "size": e["size"]} for e in entries
        ]
    except (urllib.error.URLError, urllib.error.HTTPError) as e:
        out["archive_error"] = f"archive 目录不可达: {e}"

    # C/D. 待评估台账在 archive 分支（随班追加）；裁决册在 main（评审稳定基线）
    for ref, path, key in (("archive", "proposals/pending.json", "pending_proposals"),
                           ("main", "proposals/adjudications.json", "adjudications")):
        try:
            url = f"https://api.github.com/repos/{REPO}/contents/{path}?ref={ref}"
            data = gh_get(url, token)
            import base64
            raw = base64.b64decode(data.get("content", "")).decode("utf-8")
            arr = json.loads(raw) if raw.strip() else []
            out[key] = len(arr)
            if key == "adjudications":
                out["adjudication_rulings"] = [
                    {"repo": a.get("repo"), "ruling": a.get("ruling"),
                     "ruled_at": a.get("ruled_at")} for a in arr
                ]
        except (urllib.error.URLError, urllib.error.HTTPError,
                json.JSONDecodeError) as e:
            out[f"{key}_error"] = str(e)
    return out


def build_report() -> dict:
    token = get_token()
    report = {
        "title": "L5 自治进化闭环证据报告",
        "generated_at": datetime.now(CST).strftime("%Y-%m-%dT%H:%M:%S%z"),
        "scope": f"{REPO} evolve.yml 每小时班（2026-12-01 项目决策）",
        "workflow_runs": collect_workflow_runs(token),
        "archive": collect_archive_branch(token),
        "verdict_note": (
            "L5 判据锚点：进化内核无人值守按小时自治运行（A），"
            "产出每日进化档案（B）、待评估提案（C）并经裁决入册闭环（D）。"
            "连续绿班数与档案天数为主要证据指标。"
        ),
    }
    return report


def to_markdown(rep: dict) -> str:
    a = rep["workflow_runs"]
    b = rep["archive"]
    lines = [
        f"# {rep['title']}",
        f"",
        f"- 生成时间：{rep['generated_at']}",
        f"- 范围：{rep['scope']}",
        f"",
        f"## A. 工作流实跑",
    ]
    if "error" in a:
        lines.append(f"- 采集失败：{a['error']}")
    else:
        lines += [
            f"- 总班次：{a['total_runs']}（采样完成 {a['completed_sampled']}，"
            f"成功 {a['success_count']}，成功率 {a['success_rate']}）",
            f"- 当前连续绿班：{a['current_green_streak']} 班",
            f"- 首班：{a['first_run_at']}；最新班：{a['latest_run_at']}"
            f"（{a['latest_run_url']}）",
            f"- 按日班次：{json.dumps(a['runs_per_day'], ensure_ascii=False)}",
        ]
    lines += [
        f"",
        f"## B. 归档产出（archive 分支每日进化档案）",
    ]
    files = b.get("archive_files", [])
    if files:
        lines.append(f"- 档案 {len(files)} 天："
                     f"{', '.join(f['name'] for f in files)}")
    elif b.get("archive_error"):
        lines.append(f"- 采集失败：{b['archive_error']}")
    lines += [
        f"",
        f"## C/D. 提案与裁决闭环（main 基线）",
        f"- 待评估台账条目：{b.get('pending_proposals', 0)}"
        f"{'（' + b['pending_proposals_error'] + '）' if b.get('pending_proposals_error') else ''}",
        f"- 裁决册条目：{b.get('adjudications', 0)}"
        f"{'（' + b['adjudications_error'] + '）' if b.get('adjudications_error') else ''}",
    ]
    for r in b.get("adjudication_rulings", []):
        lines.append(f"  - {r.get('ruled_at')} {r.get('repo')} → {r.get('ruling')}")
    lines += ["", f"## 判据锚点", rep["verdict_note"], ""]
    return "\n".join(lines)


def main(argv):
    rep = build_report()
    md = to_markdown(rep)
    if "--stdout" in argv:
        print(md)
        return 0
    os.makedirs(REPORTS_DIR, exist_ok=True)
    day = datetime.now(CST).strftime("%Y%m%d")
    jpath = os.path.join(REPORTS_DIR, f"l5_evolution_evidence_{day}.json")
    mpath = os.path.join(REPORTS_DIR, f"l5_evolution_evidence_{day}.md")
    with open(jpath, "w", encoding="utf-8") as f:
        json.dump(rep, f, ensure_ascii=False, indent=2)
    with open(mpath, "w", encoding="utf-8") as f:
        f.write(md)
    print(f"report written: {jpath}")
    print(f"report written: {mpath}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
