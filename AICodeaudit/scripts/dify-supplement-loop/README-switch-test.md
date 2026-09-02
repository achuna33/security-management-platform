# 备用补码模版 + 流程切换测试（方案 A）

默认项目仍用 `AI代码审计应用.template.yml` → `AI代码审计应用.yml` 创建一次。  
灰度项目走备用模版 `AI代码审计应用.supplement.template.yml`（由草稿固化，含补码全链）。

## 固化备用模版

```bash
cd AICodeaudit/scripts/dify-supplement-loop
EXPORT_DSL=1 node apply-supplement-loop-flow.mjs
```

写出：`backend/src/main/resources/AI代码审计应用.supplement.template.yml`（**不 publish**）。

## 切换到补码流程（灰度）

1. 保持全局 `ai.audit.supplement-in-dify=false`
2. 配置白名单：`ai.audit.supplement-in-dify-project-ids=<projectId>`
3. 调用 `POST /api/ai-audit/workflow/ensure`（或开审触发 `ensureReady`）
   - 白名单项目即使已有 `difyApiKey` 也会 **强制** 按备用模版 import+publish
   - 响应/就绪状态含 `dslFlavor=supplement`、`supplementInDify=true`
4. 同缺陷对拍：白名单开 vs 关（旧 Java 补码）

## 回滚到默认模版

1. 从白名单移除该 `projectId`
2. **清空** 项目的 `difyApiKey`（建议同时清空 `difyDslAppId`）
3. 再 `ensure` → 从默认 DSL 重建

不要在默认流量上静默改模版；不要把全局开关改为 `true`，直至 Cutover Checklist。
