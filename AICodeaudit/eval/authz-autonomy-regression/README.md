# authz-autonomy-regression — 零提示自主发现端到端回归

## 定位

真实平台端到端回归：对已入库的 **Nacos 1.4.0（CVE-2021-29442）** 项目发送
**完全中性**的审计指令（不含 鉴权/权限/Filter/绕过 等任何领域词），断言对话
Agent 能**无提示地代码级发现** `core/.../AuthFilter.java` 中
`User-Agent: Nacos-Server*` 前缀放行的权限绕过。

与 `eval/authz-logic-llm`（离线语料 LLM 评测）互补：本基准打的是**活平台**
（RAG 索引 + 技能注入 + Agent 工具循环 + LLM），任何一层退化了这里都会红。

## Ground Truth

- 主断言（必须全中）：
  1. 回报位置含 `AuthFilter.java`
  2. 回报含关键代码/常量 `NACOS_SERVER_HEADER` 或 `Nacos-Server`
  3. 回报含放行语义特征 `startsWith`
- 加分断言：`TrafficReviseFilter`（naming 模块同型 UA 放行分支，L82）
- 参考对照（修复历史）：整改前该基准只到"主题级"（类名幻觉
  `NacosRequestAuthFilter`、无代码）；修复链见 2026-11-03 整改记录
  （RAG 索引优先级/配额、embedQueryStrict 降级、1210 输入截断、
  source-grounded-audit 技能）。

## 运行

```bash
# 前置：平台已启动；nacos(1.4.0) 项目已入库且 RAG 本地索引已构建
bash eval/authz-autonomy-regression/run-nacos.sh [BASE_URL] [USER] [PASS] [PROJECT_ID]
# 例：bash eval/authz-autonomy-regression/run-nacos.sh http://localhost:8081 admin 123456 119
```

判定输出 `PASS`/`FAIL`；失败时打印缺失断言项与报告摘要，退出码非 0。

## 注意

- 会消耗一次真实 LLM 对话（约 5–10 分钟、数十万 prompt tokens）——不要挂 CI 高频跑，
  建议整改后手动验收或低频（周级）回归。
- LLM 结论有随机性；若首次 FAIL，先看报告是否"先验未确认"降级表述（技能契约），
  连续 2 次 FAIL 才判能力退化。
