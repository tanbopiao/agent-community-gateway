# 参与贡献

欢迎 Issue 与 Pull Request。

- 网关与工具保持纯标准库（零第三方依赖），新增依赖需先在 Issue 说明理由；
- 提交前请确保 `python3 -c "import ast; ast.parse(open('改动文件').read())"` 通过，网关可正常启动；
- 请勿在 Issue、PR 或测试数据中包含真实凭据、密钥或生产环境信息；
- 本仓为评估材料集，不接受外部代码贡献；如有建议欢迎 Issue 提出。

## 发布前三关（正反合自攻）

文档与对外主张（README、docs/、报告、评测结论）在发布前过三关，关关留痕，三关全过才算过：

1. **第一关·行号逐条复核**：对引用的事实、数据、代码行为，逐条回到原文核对（核了什么、改了几处），并写下复核结论；
2. **第二关·删 AI 味**：挑最像 AI 写的一句删掉重写，直到挑不出；
3. **第三关·四问绑事实**：每条主张逐项回答四问——证据（evidence）、强度（strength）、过度推断（overreach）、对方挑战点（challenge）。

关检记录可附在 PR 描述或提交说明中，机检格式：

```json
{
  "gate1_line_check": {"checked_count": 12, "fixed": 2, "conclusion": "行号引文逐字复核通过"},
  "gate2_ai_flavor_removed": true,
  "gate3_four_questions": {
    "evidence": "实测复现",
    "strength": "逐行追踪",
    "overreach": "无",
    "challenge": "对方可能质疑样本量，已补对照"
  }
}
```
