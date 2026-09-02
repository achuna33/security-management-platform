# 功能测试报告 — 备用补码模版 / 流程切换（方案 A）

日期：2026-08-31  
环境：本机 backend `:8082`（已重启并加载白名单），Dify `:80`  
配置：`ai.audit.supplement-in-dify=false`，`ai.audit.supplement-in-dify-project-ids=40`

## 结果总览

| 项 | 结果 | 说明 |
|----|------|------|
| 补码相关自动化（56） | PASS | Maven Failures=0 |
| 备用模版结构/边 | PASS | supplement.template.yml 补码链齐全 |
| Dify 草稿 VERIFY | PASS | `live draft validateFlow OK` |
| 匿名 `supplement-methods` | PASS | 空 token → **400** `auditToken required`；坏 token → **401** |
| 默认项目 readiness | PASS | project 56/55/42 → `dslFlavor=default`，`supplementInDify=false` |
| 灰度 project **40** readiness | PASS | `dslFlavor=supplement`，`needsSupplementResync=true` |
| 灰度 project **40** ensure | PASS | `success=true`，消息「已按备用补码模版同步项目 Dify 工作流」 |
| 真实缺陷审计对拍 | 未跑 | 需在 UI 对同一缺陷开/关白名单各审一轮 |

## 冒烟明细

```text
POST /api/ai-audit/supplement-methods  {"auditToken":""}     → 400 auditToken required
POST /api/ai-audit/supplement-methods  {"auditToken":"dead"} → 401 invalid or expired auditToken
GET  /workflow/readiness?projectId=40 → supplementInDify=true, dslFlavor=supplement
POST /workflow/ensure?projectId=40    → success=true（备用模版强制重同步）
GET  /workflow/readiness?projectId=56 → dslFlavor=default（非白名单未误伤）
```

灰度应用仍绑定：`difyDslAppId=0e43b1ad-31c3-4453-8be9-5053f75cf9d6`（batch-git）。

## 本地配置变更（gitignored）

`config/application-local.properties` 已追加：

```properties
ai.audit.supplement-in-dify=false
ai.audit.supplement-in-dify-project-ids=40
```

backend 已用 `mvn spring-boot:run` 拉起（日志 `/tmp/aicodeaudit-backend-ft.log`）。若你改回 IDEA 启动，请保留上述白名单或按需清空。

## 建议下一步（手工对拍）

1. 在 UI 对 project 40 跑一轮会点名补码的缺陷（观察 Dify 内 HTTP 补码）。  
2. 临时清空白名单并重启 → 同缺陷走 Java `resolveSupplementChunks`。  
3. 对比结论分布与补码次数；通过后再考虑 Phase D。

## 结论

- **流程切换（模版选源 + 强制 ensure）功能测试通过。**  
- 全局默认仍为 false，非白名单项目未误切。  
- 剩余缺口仅「同缺陷真实模型对拍」，不阻塞建设期门禁中的切换能力验收。
