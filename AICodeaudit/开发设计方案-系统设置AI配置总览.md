# 开发设计方案：系统设置 · AI 配置总览

## 决议信息

| 项 | 内容 |
|----|------|
| 议题 | 系统设置「AI 审计」部分缺少查看已配置 API/Key 等信息的入口 |
| 审阅结论 | ⚠️ 有条件通过（终审，前置条件见行动项 P0） |
| 闸门历史 | 立项 ▶️ → 粗方案 ▶️ → 终审 ⚠️ 有条件通过 → 费瑟斯复查 ✅ |
| 决议日期 | 2026-09-19 |
| 方案基线 | 后端聚合只读端点 + Collector 适配 + 前端总览 tab（零存量改动、零迁移） |
| 参会专家 | 沃格尔、诺曼、林纳斯、福勒、施奈尔、费瑟斯（跳过：卡根、科哈维、梅杰斯） |

### 红线清单（确认版）
1. 任何接口/页面不得返回或展示 API Key 明文，只给脱敏摘要；脱敏必须发生在后端序列化层
2. 总览只读，不引入第二份配置写入路径
3. 新增聚合端点复用现有设置页权限模型（`@PreAuthorize('ROLE_SUPER_ADMIN','ROLE_ADMIN')`）
4. 不改变现有各面板保存行为
5. Key 脱敏摘要规则全平台统一（后端 `MaskingUtil`）

---

## 一、方案概述

- **目标**：管理员在设置页 AI 审计组一个入口，≤1 次点击看到全部已配置 AI 上游：模块归属、用途、Provider、Endpoint、模型名、Key 脱敏摘要、配置状态、最近更新时间。
- **范围**：AI 审计组 6 个配置源（AI 模型配置、Security Agent 模型、审计技能、技能检测引擎、AI 技能文档、补码内容库存储）。漏洞运营/Webhook/凭证域后续按同一模式扩展（二期）。
- **约束**：量级 S（4.5 人天）；无新表、无迁移、无新依赖；总览绝不主动外呼上游。

## 二、需求与验收标准（唐·诺曼）

### MoSCoW 功能表
| 优先级 | 功能 | 说明 |
|--------|------|------|
| Must | AI 配置总览只读表格（模块、用途、Provider、Endpoint、模型名、Key 脱敏摘要、配置状态、最近更新时间） | 置于 AI 审计组首位 tab |
| Must | 每行「去配置」跳转到对应原 tab | 复用 `/settings?tab=<key>` 深链（先例 ProjectConfig.tsx:1249） |
| Should | 回显最近一次测试连接结果与时间（若有缓存） | 无则显示 `-`，不主动探测 |
| Should | 未配置项灰显 + 「未配置」标签 | 盘点可见缺口 |
| Could | 一键全量测试连接 | **二期 backlog**（涉及上游外呼） |
| Won't | 总览内直接编辑/新建；明文查看/复制 Key；纳入非 AI 域 | 红线 1/2 与范围控制 |

### 验收标准
- [ ] 6 个配置源全部出现在总览表
- [ ] 每行含必填展示字段；缺数据字段显示 `-`
- [ ] 全程无任何接口响应或 DOM 中出现 Key 明文（自动化断言）
- [ ] 「去配置」正确跳转对应设置 tab
- [ ] 未配置项灰显不隐藏
- [ ] 单源读取失败仅该行降级（固定文案），其余行正常
- [ ] 非 ADMIN 角色调用聚合端点返回 403
- [ ] audit.log 出现「查看 AI 配置总览」记录（用户/IP/时间）

## 三、系统设计（马丁·福勒）

### 3.1 架构与模块
数据流：前端总览 tab → `GET /api/system/ai-config/overview` → `AiConfigOverviewService` 遍历 Collector（每个 try/catch 隔离）→ 白名单 DTO 列表返回。无写路径、无缓存、无外呼。

| 模块 | 类型 | 职责 | 依赖 |
|------|------|------|------|
| `AiConfigOverviewController` | 新增 | 只读聚合端点，同款 @PreAuthorize | Service |
| `AiConfigOverviewService` | 新增 | 遍历 Collector、隔离失败、组装响应、写审计日志 | 各 Collector |
| `AiConfigSourceCollector` | 新增接口 | `sourceKey()` + `List<EntryDTO> collect()`；**禁止外呼** | — |
| 6 个 Collector 实现 | 新增 | 复用各自现有 Service 只读字段映射（AiModelSettingsService、SecurityAgentModelSettingsService 等） | 各配置 Service |
| `MaskingUtil` | 新增 | 统一脱敏规则（见 3.3） | — |
| `AiConfigOverviewPanel.tsx` | 新增前端 | 表格 + 模块分组 + 跳转 + 单源降级 | overview API |

> ⚠️ 开发首日核实项（费瑟斯）：审计技能、技能检测引擎、AI 技能文档、补码内容库四源的读取入口与 `updatedAt` 有无；若无独立 Service 允许读配置 Bean，但不得另写读取逻辑。

### 3.2 接口契约
| 接口 | 方法 | 入参 | 出参 | 错误处理 | 鉴权 |
|------|------|------|------|----------|------|
| `/api/system/ai-config/overview` | GET | 无 | `{ entries: Entry[], generatedAt }` | 单源失败 → 该源条目 `readStatus=FAILED` + 固定文案；整体 500 仅当聚合框架自身异常 | `hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')` |

**Entry 字段（白名单，严禁透传源 DTO）**：`sourceKey`(对应设置 tab key)、`module`(模块名)、`purpose`(用途)、`provider`、`endpoint`、`modelName`、`keyConfigured`(boolean)、`keyMasked`(String, 可空)、`configured`(整体就绪)、`lastTestResult`/`lastTestAt`(可空)、`updatedAt`(可空)、`readStatus`(OK/FAILED)、`extra`(Map，白名单补充如 sidecarState)。

### 3.3 数据模型
无数据库变更。脱敏规则（`MaskingUtil`，施奈尔 I1）：
- 长度 ≥12：保留前 3 后 4（如 `sk-****abcd`）
- 长度 8–11：仅保留后 2
- 长度 <8：全掩码 `****`
- 与前端凭证 tab 的 `maskValue`（Settings.tsx:343 局部函数）互不影响，凭证 tab 不改（红线 4）。

### 3.4 关键时序与边界
1. 进入总览 tab → GET overview
2. Service 顺序调 Collector；某源抛异常 → 该源条目 `readStatus=FAILED`（固定文案「配置源读取失败」，详细异常仅入服务端日志并带 requestId），继续其余源
3. 前端渲染：FAILED 行降级占位；未配置行灰显
4. 「去配置」→ `navigate('/settings?tab=<sourceKey>')`（复用既有深链校验 `SETTINGS_TAB_KEYS.includes`）
5. 性能目标 P95 < 1s（全部本地读取，无外呼）

### 3.5 技术决策记录（ADR）
| # | 决策 | 备选 | 理由 | 可逆性 |
|---|------|------|------|--------|
| ADR-1 | 后端聚合端点（方案 A） | 前端并行调 6 个既有 GET 拼装（方案 B） | 脱敏与权限单点强制；新增源零前端契约变更；1 次往返；方案 B 把红线 1 执行点分散到 6 个 DTO 演化上 | 低（一旦上线即权威读路径） |
| ADR-2 | Collector 小接口适配异构源 | 直接在 Service 里写 6 段 if/else | 隔离失败语义 + 后续 vuln-ops/webhook 扩展只需新增实现 | 高 |
| ADR-3 | 跳转复用 `?tab=` 深链 | 全局状态管理 | 已有先例（ProjectConfig.tsx:1249），零新机制 | 高 |

## 四、安全设计（布鲁斯·施奈尔）

### Blocker 修复落实表
| # | Blocker | 修复方案 | 落实点 |
|---|---------|----------|--------|
| B1 | DTO 演化导致密钥明文泄漏 | Collector 显式 set 白名单字段（不逐字段透传）+ 集成测试断言 overview 响应 JSON 不含任何已保存 Key 明文子串（≥8 字符窗口） | 实施计划任务 2、6 |
| B2 | 密钥可见性无审计留痕 | overview GET 写 audit.log（操作=查看 AI 配置总览，用户/IP/时间，不含内容）。⚠️ 实施前先定位审计写入接缝：DB 审计先例在 `RbacServiceImpl` + `RolePermissionAuditLogEntity`（`SystemLogService` 仅是日志读取器，勿误用） | 实施计划任务 1、6 |

### 安全机制设计
- 脱敏分档规则见 3.3；FAILED 固定文案不泄内部细节（I2）
- 前端 tab 沿用现有模式：能进 /settings 即可见导航，鉴权以后端 @PreAuthorize 为准（与既有 6 个 tab 行为一致，I3 结论：不做差异化过滤）
- Collector 禁止外呼列入代码评审 Checklist
- 摘要列禁用选择/复制（I4，一行 CSS）

### 安全验收标准
- [ ] 集成测试：响应 JSON 无任何已保存 Key 明文子串
- [ ] 非 ADMIN 调用返回 403
- [ ] MaskingUtil 单测覆盖 <8 / 8–11 / ≥12 三档
- [ ] 失败响应无堆栈/路径/内网地址
- [ ] audit.log 记录总览访问

## 五、实施计划（林纳斯·托瓦兹）

### 5.1 任务拆解（ticket 级）
| # | 任务 | 模块 | 工作量（人天） | 依赖 | DoD |
|---|------|------|----------------|------|-----|
| 1 | 契约冻结：Entry/响应 DTO + MaskingUtil（含三档单测）+ Collector 接口 + 审计写入接缝定位 | 后端 | 0.5 | — | DTO 评审通过；MaskingUtil 单测绿；审计写入点确认并记录 |
| 2 | ai-model + security-agent-model 两个主力 Collector + Service + Controller + @PreAuthorize | 后端 | 0.5 | 1 | 本地 curl：ADMIN 200 / 普通用户 403；响应仅白名单字段 |
| 3 | 其余 4 个 Collector（首日盘点入口后实施；缺 updatedAt 置 null） | 后端 | 0.5 | 1 | 6 源全通；单源失败注入返回 FAILED 固定文案 |
| 4 | AiConfigOverviewPanel.tsx（分组表格/灰显/降级/摘要列禁复制/去配置跳转） | 前端 | 1.0 | 2 契约 | 验收标准 1–6 全过 |
| 5 | Settings.tsx **三处同步登记**：`SETTINGS_TAB_KEYS`(L107) / `SETTINGS_NAV_GROUPS` AI 审计组首位(L156) / tab 内容 items 数组(L870 起) | 前端 | 0.25 | 4 | 导航可见且内容非空；`?tab=ai-config-overview` 深链直达 |
| 6 | 集成测试：泄漏断言 + 403 用例 + 审计日志断言 + 单源失败注入 | 后端/测试 | 0.5 | 2,3 | 安全验收标准全绿 |
| 7 | 回归（各设置面板加载/保存抽查、凭证 tab maskValue 不变、深链抽查）+ 文档 | 全局 | 0.5 | 5,6 | 回归清单全过；README/设置页说明更新 |

总计 3.75–4.5 人天（±20%）。

### 5.2 里程碑与关键路径
| 里程碑 | 内容 | 任务 | 验收点 |
|--------|------|------|--------|
| M1（D1） | 契约冻结 + 2 主力源打通 | 1–2 | 端到端 curl 可见 2 源 |
| M2（D3） | 6 源全通 | 3 | 单源失败隔离验证 |
| M3（D4） | 前端完成 | 4–5 | 验收标准 1–6 |
| M4（D5） | 测试+回归+发布 | 6–7 | 安全验收全绿 |

关键路径：契约 → Collector → 前端联调 → 泄漏断言。超期先砍：`lastTestResult` 回显（显示 `-`）。

### 5.3 测试计划
| 层级 | 范围 | 通过标准 | 自动化 |
|------|------|----------|--------|
| 单元 | MaskingUtil 三档；Collector 字段映射（不透传） | 全绿 | ✅ |
| 集成 | @PreAuthorize 403；泄漏断言（JSON 无 Key 子串）；审计日志；单源失败 | 全绿 | ✅ |
| 手工 | DOM 搜 `sk-` 无明文；深链跳转；降级展示 | 清单勾选 | ❌ |

### 5.4 分支与发布
常规 feature 分支随版本发布；纯增量只读，回滚 = 移除 Settings.tsx 三处登记（导航即消失），无数据风险。

## 六、影响面复查（迈克尔·费瑟斯）✅

- 🔴 必改联动 1 项：Settings.tsx 三处同步登记（已落任务 5 的 DoD）
- 🟡 核对 2 项：审计写入接缝定位（任务 1）；4 源读取入口盘点（任务 3 前置）
- 🟢 零波及确认：`maskValue`（凭证 tab）、appMenuConfig 应用菜单、既有端点行为、既有前端测试（Settings 无测试，全为净新增）
- 回归范围：Settings 深链 / 凭证 tab 展示 / 各面板保存行为抽查

## 七、风险登记
| # | 风险 | 等级 | 接受理由 | 跟进 |
|---|------|------|----------|------|
| 1 | 4 个非模型源缺独立 Service/updatedAt | 🟡 | 缺则 null 显示 `-`，不反向改存量端点 | M1 盘点闭环 |
| 2 | 管理员可见全部上游密钥摘要 | 🟢 | ADMIN 本就可重写这些 Key，可见性不提权 | 审计日志兜底 |
| 3 | Collector 误触发外呼 | 🟢 | 契约禁止 + 评审 Checklist | M2 验证 |

## 附录

### 决议速览
立项 ▶️ → 粗方案 ▶️ → 终审 ⚠️ 有条件通过（B1/B2/I3 随功能同 PR，DoD 勾选放行）→ 费瑟斯复查 ✅ 定稿。

### 各方意见一句话
- **诺曼**：系统状态可见性缺失；只读总览 + 跳转闭环，7 条可测验收。
- **福勒**：后端聚合端点（ADR-1），脱敏权威单点化，Collector 做异构适配。
- **林纳斯**：S 量级 4.5 人天；关键路径 Collector→前端联调；泄漏断言必须自动化。
- **施奈尔**：B1 白名单防漂移、B2 审计留痕，均便宜且不可砍；脱敏三档规则。
- **费瑟斯**：波及收敛于 Settings.tsx 三处常量；深链先例可复用；凭证 tab 零波及。

### 行动项清单
| # | 事项 | 优先级 | 状态 |
|---|------|--------|------|
| 1 | B1 白名单机制 + 泄漏自动化断言 | P0 | 已入任务 2/6 |
| 2 | B2 总览访问审计日志（先定位写入接缝） | P0 | 已入任务 1/6 |
| 3 | 前端三处同步登记 | P0 | 已入任务 5 |
| 4 | MaskingUtil 三档单测 / FAILED 固定文案 | P1 | 已入任务 1/3 |
| 5 | 4 源读取入口与 updatedAt 盘点 | P1 | 已入任务 3 前置 |
| 6 | 摘要列禁复制 | P2 | 已入任务 4 |
| 7 | 一键全量测试连接；vuln-ops/webhook 域扩展 | P2 | 二期 backlog |
