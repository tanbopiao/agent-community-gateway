#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""意图分类演示钩子（2026-12-04, 信通院OS评价缺口补齐第二项·可选加分件）

定位：应用层规则级意图分类桩，演示「任务接入 → 意图分类 → 路由」动线。
只作演示，不宣称意图理解能力——网关侧已在发现文档声明 intent_boundary
（意图识别 out_of_scope），本桩是接入方应用层的最小示例实现。

用法:
    python3 examples/intent_demo.py "帮我查一下明天的天气"     # 单条演示
    python3 examples/intent_demo.py --demo                     # 内置样例批量演示
"""
import json
import sys

# 规则级意图分类表: 关键词 → 意图 → 建议路由(scope/通道)
RULES = [
    (["查", "查询", "搜索", "看看"], "query", {"scope": "a2a:discover", "channel": "sync"}),
    (["上报", "提交", "报告"], "report", {"scope": "truth:report", "channel": "sync"}),
    (["流式", "边想边", "实时"], "stream", {"scope": "stream:invoke", "channel": "stream"}),
    (["读", "读取", "状态"], "tasks_read", {"scope": "a2a:tasks:read", "channel": "sync"}),
    (["执行", "跑", "创建"], "tasks_write", {"scope": "a2a:tasks:write", "channel": "async"}),
]


def classify(text: str) -> dict:
    """规则级分类: 命中关键词即返回意图与建议路由; 未命中归 unknown。"""
    for keywords, intent, route in RULES:
        if any(k in text for k in keywords):
            return {"text": text, "intent": intent, "route": route, "matcher": "rule"}
    return {"text": text, "intent": "unknown", "route": None, "matcher": "none"}


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "--demo":
        samples = ["帮我查一下明天的天气", "提交今天的真值上报", "流式给我讲个故事",
                   "读取任务状态", "跑一下这个任务", "你好"]
        for s in samples:
            print(json.dumps(classify(s), ensure_ascii=False))
    elif len(sys.argv) > 1:
        print(json.dumps(classify(" ".join(sys.argv[1:])), ensure_ascii=False))
    else:
        print(__doc__)
        sys.exit(1)


if __name__ == "__main__":
    main()
