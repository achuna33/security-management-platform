# authz-logic LLM 评测语料（TODO-191 PR-E · 第四条 LLM 轨道）

authz-logic-stat SAST 门禁语料（TODO-190）的同源零泄漏转制：33 例（vuln 23 / safe 10）
× 3 组（authz-bypass 权限绕过 / idor 越权 / logic 逻辑漏洞），Java 25 + Go 8。

- 文件名/类名/函数名全部中性化（无 Vuln/Safe 标签，防答案泄漏——jfw 轨道同款纪律）。
- `project` 字段承载组名进入 byGroup 聚合（本轨道独特维度）；framework 保留参考。
- safe 样本走 `gatekeeperCandidate` 错误候选（GATEKEEPER 模式防标注泄漏）。
- `beyondSastRules=true`：本轨道衡量的是缺失型控制类在规则外的 LLM 判断（G5 口径）。
- 双模式（GATEKEEPER 复核候选 / PLAN_ROAM 自由巡检）×3 采样结论级多数一致，
  夹具入库可离线 replay；报告 schema `llm-benchmark-authz/1`。
