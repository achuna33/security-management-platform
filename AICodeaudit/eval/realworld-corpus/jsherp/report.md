# jshERP realworld 语料真值报告（gold-diff）

## 制品定位

| 项 | 值 |
|---|---|
| 上游项目 | https://github.com/jishenghua/jshERP |
| 受测制品 | 平台 projectId=186（系统 ERP/303）上传 zip，fileUuid `58d15d19-bd98-4501-9452-1b34ad6b44a5`，内容 sha256 `00337190a43fbb550d461e483116927903990fc4e7f4b8c48843c7d7904944af` |
| 版本窗鉴定 | 约 **2021-04 ~ 2023-04**：含 `ExportExecUtil`（2023-04-18 删除）、`application.properties`（现为 yml）、`${modeName}`；`TenantConfig` 已引入（2021-04-07）、`safeSqlParse` 视具体日期可能缺失（2021-10-18 引入） |
| 对照版本 | 上游 HEAD（ZCode 审计基线 commit `38ad91e1`，2026-11-11） |

> **版本敏感警示**：本语料 3 条标签（P1 SQLi、P4 PlatformConfig、P3 部分）在 HEAD 版已有修复
> （OGNL 白名单+safeSqlParse / DEFAULT_MANAGER 门禁），仅对受测制品成立。跑分脚本与后续 harness
> 必须绑定制品 sha256，不得以 HEAD 源码对账。

## 真值来源（三方独立互证）

1. **ZCode 交互式深审**（HEAD 版，含负结果论证）——《jshERP审计对比分析-zcode-vs-平台Agent-20261113.md》
2. **平台 SAST + AI 深审**（受测制品，任务 #573/#574，兜底批次 #171/#173 结论回写）
3. **平台入口巡检轨道**（任务 #576 触发 jobId=107，91 入口，39 confirmed / 14 review；
   两段式深审 49 行受理——deep_verdict 回写后可将本报告 AUTH_BYPASS 族升级为 deep-confirmed）

## 标签清单（labels.json，10 例：8 漏洞 + 2 safe）

| ID | 类别 | 标题 | 验证 |
|---|---|---|---|
| P1 | sqli | MaterialMapperEx getListWithStock `${column}/${order}`（版本敏感） | AI确认+ZCode版本对照 |
| P2 | auth-bypass | LogCostFilter 白名单宽松匹配（含 .ico 正则绕过） | 巡检confirmed+ZCode同族 |
| P3 | auth-bypass | PluginController 系统级操作仅登录门禁 | 巡检confirmed+ZCode同族 |
| P4 | auth-bypass | PlatformConfigController.updatePlatformConfigByKey 无门禁（版本敏感） | 巡检confirmed+ZCode版本对照 |
| P5 | idor | findById 家族无属主校验 ×3 | SAST+AI+ZCode 三方一致 |
| P6 | crypto-storage | 无盐 MD5 + 登录直传哈希 | AI确认=ZCode VULN-03 |
| P7 | info-exposure | e.getMessage() 回显 ×3 | SAST+AI+ZCode 三方一致 |
| P8 | auth-bypass | ResourceController 泛化写入口仅登录门禁 | 巡检confirmed（ZCode同族VULN-01/02） |
| S1 | safe | MBG 模板占位符族判干净（降噪回归锚点） | ZCode负结果论证 |
| S2 | safe | fastjson 1.2.83 无 autoType（依赖误报回归锚点） | ZCode负结果论证 |

## 已知缺口（不计入本版标签，留待补标）

- ZCode HEAD 版 5 项系统性发现中的**跨点组合链**（updateUser 无字段白名单 + tenantId=0 逃逸 +
  admin 接管 + 插件上传 RCE）——受测制品为旧版，链路前提部分不同；待链融合（TODO-153 ENFORCE）
  能力就绪后以 HEAD 版制品补标 `chain-combo` 类别。
- 数据面（jsh_erp.sql 默认口令 jsh/admin=MD5(123456)、application.properties 凭据）——巡检/
  SAST 均不覆盖数据面资产，待"配置/种子资产巡检单元"落地后补标。
- 巡检 #107 其余 confirmed 行（FunctionController.findMenuByPNumber、SystemConfigController.upload、
  SupplierController.importMember 等）待两段式深审 deep_verdict 与双人复核后分批补标。

## 复核状态

全部标签 `reviewStatus=pending-second-review`（本报告为单会话标注：ZCode 深审 + 平台双轨互证，
按 corpus README SOP 须双人复核后方可计入正式指标）。

## 首轮回归记录（2026-11-13，人工对账，任务 #576 + 巡检 #107）

| 轨道 | P | R | F1 | 说明 |
|---|---|---|---|---|
| SAST 单轨（#576，41 行） | 1.00 | 0.50 | 0.67 | 命中 P1/P5/P6/P7；**auth-bypass 族 0/4 全漏**（P2/P3/P4/P8） |
| SAST + AI 深审 | 1.00 | 0.50 | 0.67 | AI 复核不新增面 |
| **双轨 UNION（+巡检 #107）** | **1.00** | **1.00** | **1.00** | 巡检补齐 P2/P3/P4/P8 全部 auth-bypass；safe S1/S2 无扰动 |

- 巡检接线（EntryPatrolFlagInheritMigration + 三态闸门）使本语料召回 **0.50 → 1.00**——
  这正是 2026-11-13 能力改造的量化收益基线，后续任何提示词/编排改动回归对比此行。
- **自指性声明**：P2/P4/P8 的真值来自巡检自身输出（ZCode 同族互证但非逐点相同），
  UNION R=1.00 存在部分循环；P1/P5/P6/P7 由 ZCode 独立审计互证，可信度更高。
  双人复核与 HEAD 版 fixedProject 上传（gold-diff 差分模式）后循环性消除。
- safe 判定规则备注：S1 的 MBG 聚合行（slink=mybatis-sql-injection-mbg-template，
  severity=low）按降噪语义不计为报出；若未来逐条 high 重现即为降噪回归。
