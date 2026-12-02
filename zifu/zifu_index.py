#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
紫府 · 语义检索层（V0.2）

设计立场：
  - 可插拔芯：embed(text) 接口统一。当前芯为零依赖字符二元（char-bigram）
    TF-IDF 余弦——离线可用、中文友好；将来接入真向量模型（云端或本地）
    只换这一个函数，索引结构不变。
  - 增量索引：索引落盘 index.json，按事件流最新时间戳判断增量，新事件只补不重建。
  - 混合检索：关键词命中（memory_machine.lookup）与文义余弦 top-k 合并去重。

仅依赖 Python 标准库。
"""

from __future__ import annotations

import json
import math
import os
import re

import memory_machine as mm
import zifu_scope

INDEX_PATH = os.path.join(os.environ.get("ZIFU_HOME", os.path.join(os.path.expanduser("~"), ".zifu")), "index.json")

# ---- 可插拔向量芯 -------------------------------------------------------
# 将来接入真向量模型时，实现 embed_batch(texts) -> list[list[float]] 并替换
# _fallback_embed 的调用点；余弦检索逻辑不变。

def embed_text(text: str) -> dict:
    """字符二元词袋：{bigram: tf}。中文按字切，英文按词切后再取二元。"""
    text = re.sub(r"\s+", " ", str(text)).strip().lower()
    tokens = re.findall(r"[a-z0-9]+|[\u4e00-\u9fff]", text)
    grams: dict[str, int] = {}
    for tok in tokens:
        if len(tok) == 1:
            grams[tok] = grams.get(tok, 0) + 1
        else:
            for i in range(len(tok) - 1):
                g = tok[i:i + 2]
                grams[g] = grams.get(g, 0) + 1
    return grams


def _fallback_embed(text: str) -> dict:
    return embed_text(text)


# ---- 索引 ---------------------------------------------------------------

def _event_text(ev: dict) -> str:
    return " ".join([str(ev.get("entity", "")), str(ev.get("kind", "")),
                     json.dumps(ev.get("payload", {}), ensure_ascii=False)])


def _load_index() -> dict:
    if os.path.exists(INDEX_PATH):
        try:
            with open(INDEX_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {"docs": [], "last_ts": 0.0}


def _save_index(idx: dict) -> None:
    tmp = INDEX_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(idx, f, ensure_ascii=False)
    os.replace(tmp, INDEX_PATH)


def build_index() -> dict:
    """增量构建：新事件追加进索引，返回索引元信息。
    S6 整改(2026-12-03, 深扫稿 v0.2): 增量游标由 last_ts 改为事件指纹集合——
    原「ts <= last_ts 即跳过」会漏掉同时间戳事件与乱序到达的更早事件；
    指纹去重对写入顺序无单调假设。旧格式索引（无指纹游标）重建一次。"""
    idx = _load_index()
    docs = idx.get("docs", [])
    seen = idx.get("seen")
    if seen is None:  # 旧格式索引: 重建, 换用指纹游标
        docs, seen = [], []
    seen_set = set(seen)
    events = mm.read_events()
    added = 0
    for ev in events:
        fp = mm.state_fingerprint(ev)
        if fp in seen_set:
            continue
        text = _event_text(ev)
        grams = _fallback_embed(text)
        docs.append({"ts": ev.get("ts"), "entity": ev.get("entity"),
                     "kind": ev.get("kind"), "source": ev.get("source"),
                     "payload": ev.get("payload"), "grams": grams,
                     "scope": ev.get("scope", "org"),
                     "session_id": ev.get("session_id"),
                     "agent_id": ev.get("agent_id"),
                     "user_id": ev.get("user_id")})
        seen_set.add(fp)
        seen.append(fp)
        added += 1
    idx["docs"] = docs
    idx["seen"] = seen
    idx.pop("last_ts", None)
    if added:
        _save_index(idx)
    return {"docs": len(docs), "added": added}


def _cosine(qg: dict, dg: dict, q_norm: float, d_norm: float) -> float:
    if q_norm <= 0 or d_norm <= 0:
        return 0.0
    dot = 0.0
    for g, tf in qg.items():
        dv = dg.get(g)
        if dv:
            dot += tf * dv
    return dot / (q_norm * d_norm)


def semantic_search(query: str, top_k: int = 5, reader: dict | None = None) -> list[dict]:
    """文义检索：查询与每条记忆算余弦，返回 top-k（含得分）。
    reader 提供时按分级读取过滤（fail-closed：无身份只读 org 级）。"""
    build_index()
    idx = _load_index()
    qg = _fallback_embed(query)
    q_norm = math.sqrt(sum(v * v for v in qg.values()))
    scored = []
    for i, d in enumerate(idx.get("docs", [])):
        d_norm = math.sqrt(sum(v * v for v in d["grams"].values()))
        s = _cosine(qg, d["grams"], q_norm, d_norm)
        if s <= 0:
            continue
        doc = {"rank": i, "score": round(s, 4),
               "ts": d["ts"], "entity": d["entity"],
               "kind": d["kind"], "source": d["source"],
               "payload": d["payload"]}
        if not zifu_scope.visible(d, reader):
            continue
        scored.append(doc)
    scored.sort(key=lambda x: -x["score"])
    return scored[:max(1, top_k)]


def hybrid_search(query: str, top_k: int = 5, reader: dict | None = None) -> dict:
    """混合检索：关键词实体命中（置顶）+ 文义 top-k，按实体去重。
    reader 提供时按分级读取过滤。"""
    kw = mm.lookup(query)
    entities = kw.get("entities", {}) if isinstance(kw, dict) else {}
    merged, kw_entities = [], set()
    for ent, info in entities.items():
        latest = info.get("latest", {})
        probe = {"scope": latest.get("scope", "org"),
                 "session_id": latest.get("session_id"),
                 "agent_id": latest.get("agent_id"),
                 "user_id": latest.get("user_id")}
        if not zifu_scope.visible(probe, reader):
            continue
        kw_entities.add(ent)
        merged.append({"match": "keyword", "entity": ent,
                       "event_count": info.get("event_count"),
                       "last_at": info.get("last_at"),
                       "kinds": info.get("kinds"),
                       "latest": info.get("latest")})
    for item in semantic_search(query, top_k=top_k, reader=reader):
        if item.get("entity") in kw_entities:
            continue
        merged.append({"match": "semantic", **item})
    return {"query": query, "count": len(merged), "results": merged[:top_k]}


if __name__ == "__main__":
    import sys
    q = sys.argv[1] if len(sys.argv) > 1 else "紫府"
    print(json.dumps(hybrid_search(q), ensure_ascii=False, indent=2, default=str))
