#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
evolve-kernel 寄生内核 · 采集器/判读器/归档器/提案器
流程：读 watchlist.json -> 逐仓调 GitHub 公开 API 取最近动态 -> 规则打分 ->
     高价值仓（得分>=5）交思考核 Xing4.1 语义判读 -> 生成 markdown 档案
     archive/YYYY-MM-DD.md -> 高价值判读自动生成候裁提案（proposals/，含建议
     动作与依据，pending.json 台账只增不覆盖，指纹去重防重复提案）
提交：本脚本只负责落盘，git 提交由 .github/workflows/evolve.yml 统一执行——
     档案与提案提交到独立 archive 分支，main 保持只读稳定（评审锚定基线）。
凭据：全部走平台 Secrets（GITHUB_TOKEN 可选；XING41_API_KEY 思考核，本地用
     TIANYI_XING41_API_KEY 兜底），不入仓明文。思考核失败自动降级为纯规则打分。
"""
import json
import os
import sys
import urllib.request
import urllib.error
from datetime import datetime, timezone, timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WATCHLIST = os.path.join(ROOT, "kernel", "watchlist.json")
ARCHIVE_DIR = os.path.join(ROOT, "archive")
PROPOSALS_DIR = os.path.join(ROOT, "proposals")

# 裁决册口径（2026-12-02）：proposals/adjudications.json 只增不覆盖，每条记
# {fingerprint, repo, ruling, ruled_at, source}。读账合并视图：台账（pending.json）
# 与裁决册取并集——指纹已裁或仓级已裁（该仓最新一条裁决非「重开观察」）的案子
# 不再进候裁清单；重开观察须新增裁决册条目，不改写旧条目。

# 思考核（天翼 Xing4.1-Preview，OpenAI 兼容接口；免费额度至 2026-12-30）
XING41_BASE = "https://api-maas.teleai.com.cn/v1"
XING41_MODEL = "Xing4.1-Preview"
XING41_MAX_TOKENS = 8192  # 思考型输出，max_tokens 须 >= 8192

# 关键词加分表（判读器规则，候宗源裁决后可调）
KEYWORDS = ["architecture", "kernel", "breaking", "redesign", "rewrite", "major"]

CST = timezone(timedelta(hours=8))


def log(msg: str):
    print(f"[evolve] {msg}", flush=True)


def http_get(url: str) -> dict:
    """GET JSON；带可选 GITHUB_TOKEN（平台 Secrets 注入，不入仓）。"""
    req = urllib.request.Request(url)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("User-Agent", "evolve-kernel/0.1")
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def load_watchlist() -> list:
    with open(WATCHLIST, "r", encoding="utf-8") as f:
        data = json.load(f)
    repos = data.get("repos", [])
    if not repos:
        raise SystemExit("watchlist 为空，退出")
    return repos


def fetch_repo_activity(repo: str, since: datetime) -> dict:
    """取单仓最近动态：releases + commits。"""
    out = {"repo": repo, "releases": [], "commits": [], "error": None}
    try:
        rel = http_get(f"https://api.github.com/repos/{repo}/releases?per_page=5")
        for r in rel:
            published = r.get("published_at")
            if published:
                dt = datetime.fromisoformat(published.replace("Z", "+00:00"))
                if dt >= since:
                    out["releases"].append({
                        "tag": r.get("tag_name", ""),
                        "name": r.get("name", ""),
                        "published_at": published,
                        "url": r.get("html_url", ""),
                    })
    except urllib.error.HTTPError as e:
        out["error"] = f"releases HTTP {e.code}"
    except Exception as e:
        out["error"] = f"releases {type(e).__name__}: {e}"

    try:
        commits = http_get(f"https://api.github.com/repos/{repo}/commits?per_page=30")
        for c in commits:
            date = c.get("commit", {}).get("committer", {}).get("date", "")
            if date:
                dt = datetime.fromisoformat(date.replace("Z", "+00:00"))
                if dt >= since:
                    msg = c.get("commit", {}).get("message", "").split("\n")[0][:120]
                    out["commits"].append({
                        "sha": c.get("sha", "")[:8],
                        "date": date,
                        "message": msg,
                        "url": c.get("html_url", ""),
                    })
    except urllib.error.HTTPError as e:
        if not out["error"]:
            out["error"] = f"commits HTTP {e.code}"
    except Exception as e:
        if not out["error"]:
            out["error"] = f"commits {type(e).__name__}: {e}"
    return out


def score(repo: dict, activity: dict) -> dict:
    """规则打分：新 release +3；新 commit 每条 +1 上限 5；关键词命中 +2。"""
    s = 0
    reasons = []
    n_rel = len(activity["releases"])
    if n_rel:
        s += 3 * n_rel
        reasons.append(f"新 release x{n_rel} (+{3*n_rel})")
    n_com = len(activity["commits"])
    if n_com:
        add = min(5, n_com)
        s += add
        reasons.append(f"新 commit x{n_com} (+{add})")
    kw_hits = set()
    for c in activity["commits"]:
        low = c["message"].lower()
        for kw in KEYWORDS:
            if kw in low:
                kw_hits.add(kw)
    if kw_hits:
        s += 2
        reasons.append(f"关键词命中 {sorted(kw_hits)} (+2)")
    return {"score": s, "reasons": reasons}


def xing41_key() -> str:
    """思考核凭据：平台 Secret XING41_API_KEY 优先，本地 TIANYI_XING41_API_KEY 兜底。"""
    for name in ("XING41_API_KEY", "TIANYI_XING41_API_KEY"):
        v = os.environ.get(name, "").strip()
        if v:
            return v
    return ""


def judge(repo: str, activity: dict, score: int):
    """思考核语义判读：对高价值仓产出 2-3 句带观点的判读意见。
    失败时返回 None（调用方降级为纯规则打分，档案标注）。"""
    key = xing41_key()
    if not key:
        log("思考核凭据缺失，判读降级为纯规则打分")
        return None

    parts = []
    for rel in activity["releases"]:
        parts.append(f"release [{rel['tag']}] {rel['name']}")
    for c in activity["commits"][:15]:
        parts.append(f"commit: {c['message']}")
    if activity["error"]:
        parts.append(f"采集异常: {activity['error']}")
    digest = "\n".join(parts) if parts else "（窗口内无 release/commit 明细）"

    prompt = (
        f"你是开源仓库动态判读器。以下是 {repo} 最近 24 小时的动态摘要"
        f"（规则打分 {score} 分）。请用 2-3 句中文给出带观点的判读意见："
        "这批动态说明该仓库处于什么阶段、值不值得跟进、下一步该关注什么。"
        "直接给结论，不要客套，不要复述摘要。\n\n动态摘要：\n" + digest
    )
    body = json.dumps({
        "model": XING41_MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": XING41_MAX_TOKENS,
        "stream": False,
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{XING41_BASE}/chat/completions", data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Authorization", f"Bearer {key}")
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        content = (data.get("choices") or [{}])[0].get("message", {}).get("content", "").strip()
        if not content:
            raise ValueError("空回复")
        log(f"思考核判读完成：{repo}")
        return content
    except Exception as e:
        log(f"思考核调用失败（{type(e).__name__}: {e}），判读降级为纯规则打分")
        return None


def render_archive(results: list, since: datetime) -> str:
    now = datetime.now(CST)
    lines = [
        f"# 进化档案 {now.strftime('%Y-%m-%d %H:%M')} CST",
        "",
        f"- 观察窗口：最近 {since.strftime('%Y-%m-%d %H:%M')} 之后的动态",
        f"- 观察对象：{len(results)} 仓",
        "",
    ]
    for r in sorted(results, key=lambda x: -x["score"]):
        lines.append(f"## {r['repo']}（得分 {r['score']}）")
        if r["reasons"]:
            for why in r["reasons"]:
                lines.append(f"- {why}")
        else:
            lines.append("- 无显著动态")
        for rel in r["releases"]:
            lines.append(f"  - release [{rel['tag']}] {rel['name']} ({rel['published_at']}) {rel['url']}")
        for c in r["commits"][:10]:
            lines.append(f"  - commit {c['sha']} {c['message']} ({c['date']})")
        if r["error"]:
            lines.append(f"  - 采集异常：{r['error']}")
        # 判读意见（思考核 Xing4.1；仅高价值仓；失败降级标注）
        if r["score"] >= 5:
            if r.get("judge"):
                lines.append("  - **判读意见**（思考核 Xing4.1）：" + r["judge"].replace("\n", " "))
            else:
                lines.append("  - 判读意见：思考核不可用，本次降级为纯规则打分")
        lines.append("")
    lines.append("> 本档案由 evolve-kernel 自动生成，只增不覆盖。")
    lines.append("")
    return "\n".join(lines)


def fingerprint(entry: dict) -> str:
    """提案指纹（分层，2026-12-02）：动作文案不进指纹，避免文案漂移导致重复。
    观察类＝仓+「持续观察」；版本类＝仓+release tag（逐批 tag 一案，新版本
    仍能作为新案子入账）；关键词类＝仓+命中 commit sha（逐批 sha 一案，
    新架构提交仍能入账）。"""
    repo = entry["repo"]
    if entry["releases"]:
        tags = "|".join(sorted(r["tag"] for r in entry["releases"]))
        return f"{repo}|release:{tags}"
    kw_shas = sorted(
        c["sha"] for c in entry["commits"]
        if any(k in c["message"].lower() for k in KEYWORDS))
    if kw_shas:
        return f"{repo}|kw:{','.join(kw_shas)}"
    return f"{repo}|持续观察"


def load_adjudications() -> dict:
    """读裁决册（只增不覆盖）：返回 {fingerprints, repos}。
    fingerprints＝已裁指纹集合；repos＝{仓: 最新裁决}，最新裁决为
    「重开观察」视为该仓重新开放提案，其余裁决视为仓级已裁。"""
    out = {"fingerprints": set(), "repos": {}}
    path = os.path.join(PROPOSALS_DIR, "adjudications.json")
    if not os.path.exists(path):
        return out
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        log(f"裁决册读取失败（{type(e).__name__}: {e}），按无裁决处理")
        return out
    for item in data if isinstance(data, list) else []:
        if not isinstance(item, dict):
            continue
        if item.get("fingerprint"):
            out["fingerprints"].add(item["fingerprint"])
        repo = item.get("repo", "")
        if repo:
            prev = out["repos"].get(repo)
            if prev is None or str(item.get("ruled_at", "")) >= str(prev.get("ruled_at", "")):
                out["repos"][repo] = item
    return out


def is_ruled(repo: str, fp: str, ruled: dict) -> bool:
    """合并视图判定：指纹已裁，或仓级最新裁决非「重开观察」。"""
    if fp in ruled["fingerprints"]:
        return True
    latest = ruled["repos"].get(repo)
    return bool(latest and latest.get("ruling") != "重开观察")


def load_pending_fingerprints() -> set:
    """台账用 pending.json（JSON 数组；仓规则 *.jsonl 严禁入库，故不用 jsonl）。"""
    path = os.path.join(PROPOSALS_DIR, "pending.json")
    if not os.path.exists(path):
        return set()
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return {item.get("fingerprint", "") for item in data if isinstance(item, dict)}
    except Exception:
        return set()


def append_pending(item: dict):
    """台账只追加不删改（条目永不移除，状态由宗源裁决后另行更新）。"""
    path = os.path.join(PROPOSALS_DIR, "pending.json")
    data = []
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, list):
                data = []
        except Exception:
            data = []
    data.append(item)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")


def suggest_action(entry: dict) -> str:
    """按动态类型给建议动作（确定性规则，候宗源当次令后才执行）。"""
    if entry["releases"]:
        tags = ", ".join(r["tag"] for r in entry["releases"])
        return (f"关注新版本（{tags}），候裁是否评估其对网关标准/"
                f"信通院评估材料的影响")
    kw = set()
    for c in entry["commits"]:
        low = c["message"].lower()
        for k in KEYWORDS:
            if k in low:
                kw.add(k)
    if kw:
        return (f"命中架构级关键词 {sorted(kw)}，候裁是否列入深扫/收编雷达")
    return "持续观察，暂不建议动作"


def render_proposal(entry: dict) -> str:
    now = datetime.now(CST)
    lines = [
        f"## 候裁提案：{entry['repo']}",
        f"- 提出时间：{now.strftime('%Y-%m-%d %H:%M')} CST（evolve-kernel 自动生成）",
        f"- 得分：{entry['score']}（{'；'.join(entry['reasons']) or '无'}）",
    ]
    if entry.get("judge"):
        lines.append("- 判读意见（思考核 Xing4.1）：" + entry["judge"].replace("\n", " "))
    else:
        lines.append("- 判读意见：思考核不可用，本次按规则打分提案")
    lines.append(f"- 建议动作：{suggest_action(entry)}")
    for rel in entry["releases"]:
        lines.append(f"- 依据：release [{rel['tag']}] {rel['url']}")
    for c in entry["commits"][:5]:
        lines.append(f"- 依据：commit {c['sha']} {c['message']} {c['url']}")
    lines.append("- 状态：候宗源当次令，公开动作一个不做")
    lines.append("")
    return "\n".join(lines)


def write_proposals(results: list) -> list:
    """高价值判读 -> 候裁提案落盘（只增不覆盖，指纹去重＋裁决册合并视图）。
    返回新提案条目。"""
    os.makedirs(PROPOSALS_DIR, exist_ok=True)
    seen = load_pending_fingerprints()
    ruled = load_adjudications()
    new_items = []
    for entry in sorted(results, key=lambda x: -x["score"]):
        if entry["score"] < 5:
            continue
        fp = fingerprint(entry)
        if is_ruled(entry["repo"], fp, ruled):
            log(f"提案跳过：{entry['repo']}（裁决册已裁，不进候裁清单）")
            continue
        if fp in seen:
            log(f"提案去重跳过：{entry['repo']}（指纹已入台账）")
            continue
        item = {
            "ts": datetime.now(CST).isoformat(),
            "repo": entry["repo"],
            "score": entry["score"],
            "fingerprint": fp,
            "action": suggest_action(entry),
            "status": "pending",
        }
        # 台账追加（只增不覆盖）
        append_pending(item)
        # 可读提案稿按日追加
        ppath = os.path.join(
            PROPOSALS_DIR, f"{datetime.now(CST).strftime('%Y-%m-%d')}.md")
        block = render_proposal(entry)
        if os.path.exists(ppath):
            with open(ppath, "a", encoding="utf-8") as f:
                f.write("\n---\n\n" + block)
        else:
            with open(ppath, "w", encoding="utf-8") as f:
                f.write(f"# 候裁提案 {datetime.now(CST).strftime('%Y-%m-%d')}\n\n" + block)
        seen.add(fp)
        new_items.append(item)
        log(f"候裁提案已生成：{entry['repo']}（{item['action']}）")
    return new_items


def main():
    repos = load_watchlist()
    window_hours = 24
    since = datetime.now(timezone.utc) - timedelta(hours=window_hours)
    log(f"观察 {len(repos)} 仓，窗口 {window_hours}h（自 {since.isoformat()}）")

    results = []
    for item in repos:
        repo = item["repo"] if isinstance(item, dict) else str(item)
        activity = fetch_repo_activity(repo, since)
        sc = score(item if isinstance(item, dict) else {}, activity)
        entry = {**activity, **sc, "judge": None}
        # 高价值仓交思考核语义判读（失败自动降级，档案标注）
        if sc["score"] >= 5:
            entry["judge"] = judge(repo, activity, sc["score"])
        results.append(entry)
        log(f"{repo}: score={sc['score']} releases={len(activity['releases'])} commits={len(activity['commits'])}"
            + (f" error={activity['error']}" if activity["error"] else ""))

    os.makedirs(ARCHIVE_DIR, exist_ok=True)
    path = os.path.join(ARCHIVE_DIR, f"{datetime.now(CST).strftime('%Y-%m-%d')}.md")
    content = render_archive(results, since)
    if os.path.exists(path):
        # 只增不覆盖：同日追加
        with open(path, "a", encoding="utf-8") as f:
            f.write("\n---\n\n" + content)
    else:
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
    log(f"档案落盘：{path}")

    # 判读 -> 候裁提案回流闭环：高价值判读自动成提案，候宗源当次令
    proposals = write_proposals(results)
    ruled = load_adjudications()
    ruled_total = len(ruled["fingerprints"]) + len(ruled["repos"])

    high = [r["repo"] for r in results if r["score"] >= 5]
    log(f"EXPLORE_OK 高价值候选（得分>=5）：{high if high else '无'}；"
        f"新提案 {len(proposals)} 条；裁决册已裁 {ruled_total} 条"
        f"（提交由工作流统一执行，落 archive 分支）")
    print(json.dumps({
        "status": "EXPLORE_OK",
        "archive": path,
        "high_value": high,
        "new_proposals": proposals,
        "ruled_total": ruled_total,
        "repos": len(results),
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
