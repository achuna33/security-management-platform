# authz-logic LLM 评测语料（TODO-191 PR-E · 第四条 LLM 轨道）

## 当前评分边界（2026-11-19）

本目录是**历史候选/弱锚点诊断语料，不是独立根因盲测或生产验收主榜**。报告外壳仍为`llm-benchmark-authz/1`，当前必须同时检查`scoring.version=legacy-llm-diagnostic-score/2`、`independentSemanticAcceptance=false`及scope状态，不能把旧评分结果与新口径直接同比。

- FPR为`FP_cases/(FP_cases+TN_cases)`，召回只计正例匹配；未匹配告警仍保留，不贡献召回。finding级precision不由case告警代理填充。
- 只有明确完成元数据、结构化布尔且全部采样稳定才记诊断完成；未知、矛盾、截断、调用失败保留REVIEW/FAILED。缺源码和缺候选不伪装安全，limit保留全集NOT_EXECUTED分母。
- `COMPLETE_LEGACY_DIAGNOSTIC`只表示诊断执行完整，`semanticStatus=NOT_INDEPENDENTLY_EVALUATED`不授予独立安全结论。新报告保留逐样本/逐采样状态及缺失usage计数。
- 原提示词与请求字节仅为历史replay兼容保留，其中候选引导不符合中性发现评测要求；不将本语料的“无文件名标签”宣传为语义零泄漏。
- 独立评分继续使用`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/eval/root-cause-contract-v2.md:1`的实物来源、根因匹配与外部正负裁决；历史诊断报告不能冒充runs/2输入。没有计费授权不运行record/live。

实现、离线回归、失败过程和残余见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent历史诊断评测指标与未决分母整改-2026-11-19.md:1`。以下保留历史语料说明，旧“多数一致”不再是当前评分规则。

authz-logic-stat SAST 门禁语料（TODO-190）的同源零泄漏转制：33 例（vuln 23 / safe 10）
× 3 组（authz-bypass 权限绕过 / idor 越权 / logic 逻辑漏洞），Java 25 + Go 8。

- 文件名/类名/函数名全部中性化（无 Vuln/Safe 标签，防答案泄漏——jfw 轨道同款纪律）。
- `project` 字段承载组名进入 byGroup 聚合（本轨道独特维度）；framework 保留参考。
- safe 样本走 `gatekeeperCandidate` 错误候选（GATEKEEPER 模式防标注泄漏）。
- `beyondSastRules=true`：本轨道衡量的是缺失型控制类在规则外的 LLM 判断（G5 口径）。
- 双模式（GATEKEEPER 复核候选 / PLAN_ROAM 自由巡检）×3 采样结论级多数一致，
  夹具入库可离线 replay；报告 schema `llm-benchmark-authz/1`。
