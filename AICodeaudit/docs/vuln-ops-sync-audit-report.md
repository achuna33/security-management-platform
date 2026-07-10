# 代码审计系统与漏洞管理系统同步排查报告

## 1. 背景与范围

当前主系统已经接入漏洞管理/漏洞运营系统，已存在以下两类集成能力：

1. 系统档案同步：将代码审计系统中的应用系统信息同步到漏洞管理系统。
2. 漏洞台账同步：将代码审计系统中的 SAST/SCA 台账推送到漏洞管理系统。
3. 页面嵌入与导航：在主系统中嵌入漏洞运营页面，统一入口与登录态。

本报告仅梳理当前同步链路、检查需要同步的位置、识别同步后与现有功能结合不完整的部分，暂不做代码整改。

## 2. 当前同步功能梳理

### 2.1 系统档案同步

当前系统档案同步由 `VulnOpsSystemSyncService` 负责，支持：

1. 查看映射关系
2. 自动匹配建议
3. 手工确认映射
4. 单个系统同步
5. 全量系统同步
6. 按系统开关自动同步

同步时推送的字段包括：

1. `sastSystemId`
2. `systemName`
3. `systemAbbreviation`
4. `businessLineName`
5. `systemOwner`
6. `versions`，这里会从该系统下的项目版本列表聚合生成

关键代码：

1. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/integration/vulnops/VulnOpsSystemSyncService.java:124`
2. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/integration/vulnops/VulnOpsSystemSyncService.java:246`
3. `AICodeaudit/backend/src/main/resources/schema.sql:1`

### 2.2 漏洞台账同步

当前漏洞台账同步由 `VulnOpsFindingSyncService` 负责，数据源是 `project_findings`，覆盖：

1. `kind=sast`
2. `kind=sca`

同步流程：

1. 读取项目下 SAST/SCA 的 `project_findings`
2. 按允许状态筛选可同步项
3. 为 finding 分配统一漏洞编号 `vuln_no`
4. 组装批量请求
5. 调用漏洞管理系统 upsert 接口

当前默认仅同步 `confirmed` 状态的台账。

关键代码：

1. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/integration/vulnops/VulnOpsFindingSyncService.java:74`
2. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/integration/vulnops/FindingSyncEligibility.java:13`
3. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/integration/vulnops/VulnOpsIntegrationProperties.java:21`

### 2.3 页面嵌入与导航

主系统中已经提供“进入漏洞运营”入口，并通过 iframe + postMessage 方式复用登录态与导航。

这部分解决的是：

1. 统一菜单入口
2. 子系统页面嵌入
3. 登录态传递

这部分不等于业务数据已经闭环同步。

关键代码：

1. `AICodeaudit/frontend/src/pages/VulnOpsEmbed.tsx:17`
2. `AICodeaudit/frontend/src/pages/DefectAudit.tsx:344`

## 3. 当前同步触发点

### 3.1 系统档案自动同步触发点

当前自动触发只挂在“系统新增/修改”：

1. `createSystem()` 保存后触发同步
2. `updateSystem()` 保存后触发同步

关键代码：

1. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/service/impl/SystemServiceImpl.java:47`
2. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/service/impl/SystemServiceImpl.java:55`
3. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/service/impl/SystemServiceImpl.java:72`

### 3.2 系统档案手动同步触发点

当前手动触发在系统管理页，支持：

1. 单个系统点击“同步”
2. 映射确认时可选择立即同步
3. 服务端支持全量同步

关键代码：

1. `AICodeaudit/frontend/src/pages/SystemManagement.tsx:478`
2. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/integration/vulnops/VulnOpsSystemSyncService.java:106`
3. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/integration/vulnops/VulnOpsSystemSyncService.java:164`

### 3.3 漏洞台账自动同步触发点

当前自动触发挂在扫描流水线收尾阶段，发生在 finding merge 之后。

关键代码：

1. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/scan/ScanPipelineWorker.java:207`
2. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/integration/vulnops/VulnOpsFindingSyncService.java:146`

### 3.4 漏洞台账手动同步触发点

当前手动触发位于项目运营看板页面。

关键代码：

1. `AICodeaudit/frontend/src/pages/ProjectFindingsBoard.tsx:479`

## 4. 当前落库与承接情况

### 4.1 已有承接

#### 4.1.1 系统映射有本地承接

`system_mappings` 表已承接以下同步信息：

1. 远端系统 ID
2. 映射状态
3. 自动同步开关
4. 最近同步时间
5. 最近同步错误

关键代码：

1. `AICodeaudit/backend/src/main/resources/schema.sql:1`
2. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/integration/vulnops/SystemMapping.java`

#### 4.1.2 漏洞台账仅承接统一漏洞编号

`project_findings` 当前只保留了统一漏洞编号 `vuln_no`，用于双系统公共标识。

关键代码：

1. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/model/ProjectFinding.java:99`
2. `AICodeaudit/backend/src/main/resources/schema.sql:22`

### 4.2 缺失承接

`project_findings` 当前未承接以下同步状态：

1. 远端漏洞记录 ID
2. 最近同步时间
3. 最近同步结果
4. 最近同步错误
5. 远端状态/处置结果快照
6. 是否已同步到漏洞管理系统

这意味着：

1. 主系统无法按 finding 维度展示“是否已推送”
2. 无法区分“未同步”“同步失败”“已同步后远端被修改”
3. 手工复核时无法直接判断本地数据与远端台账是否一致

关键证据：

1. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/model/ProjectFinding.java:26`
2. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/dto/ProjectFindingDTO.java:8`

## 5. 排查发现的同步缺口

### 5.1 系统档案版本字段会变，但项目变更不会触发系统重同步

现状：

1. 系统同步请求中的 `versions` 来源于系统下全部项目版本
2. 但自动同步只在系统表新增/修改时触发
3. 项目新增、项目版本修改并不会触发 `VulnOpsSystemSyncService.syncIfEnabled()`

结果：

1. 漏洞管理系统中的系统版本列表可能过期
2. 新增项目版本后，远端系统档案与本地项目实际状态不一致

关键证据：

1. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/integration/vulnops/VulnOpsSystemSyncService.java:246`
2. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/service/impl/SystemServiceImpl.java:47`
3. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/service/impl/ProjectServiceImpl.java:58`
4. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/service/impl/ProjectServiceImpl.java:71`

结论：

需要同步的位置不仅是“系统档案变更”，还包括“会影响系统档案快照的数据变更”，至少应覆盖项目版本变化。

### 5.2 漏洞同步默认只推送 `confirmed`，但该规则没有在配置与页面上完整表达

现状：

1. 后端属性存在 `syncFindingStatuses`
2. 默认值是 `confirmed`
3. eligibility 判定也按该集合执行
4. 但设置 DTO、设置持久化服务、前端设置页都没有暴露该配置项

结果：

1. 用户在页面上看到“扫描完成后自动同步漏洞”，容易理解为所有漏洞都会同步
2. 实际只有已确认漏洞会进入漏洞管理系统
3. 这会造成“为什么有漏洞但远端没有数据”的认知偏差

关键证据：

1. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/integration/vulnops/VulnOpsIntegrationProperties.java:32`
2. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/integration/vulnops/FindingSyncEligibility.java:19`
3. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/integration/vulnops/VulnOpsIntegrationSettingsService.java:55`
4. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/dto/VulnOpsIntegrationSettingsDTO.java:6`
5. `AICodeaudit/frontend/src/pages/settings/VulnOpsSettings.tsx:19`

结论：

当前同步规则存在，但没有被配置层和界面层完整承接。

### 5.3 漏洞推送是单向 upsert，本地缺少每条 finding 的同步状态闭环

现状：

1. `syncProject()` 会组装批量 upsert 请求
2. 返回结果只汇总为创建、更新、失败数量
3. 没有把单条 finding 的同步结果写回本地

结果：

1. 前端只能看到一次“同步成功/失败”的消息提示
2. 页面刷新后无法知道哪条 finding 已经同步
3. 失败项无法在主系统中按记录回看与重试

关键证据：

1. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/integration/vulnops/VulnOpsFindingSyncService.java:117`
2. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/integration/vulnops/VulnOpsFindingSyncService.java:133`
3. `AICodeaudit/frontend/src/pages/ProjectFindingsBoard.tsx:483`
4. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/model/ProjectFinding.java:26`

结论：

台账推送已经打通，但主系统没有完整消费同步结果。

### 5.4 本地台账的人工处置动作没有看到自动回推漏洞管理系统

现状：

本地已经支持以下台账动作：

1. 修改状态
2. 修改严重级别
3. 指派负责人
4. 添加备注
5. 接受 AI 建议
6. 自动关闭确认/驳回

但在 `FindingTriageService` 中未看到这些动作调用 `VulnOpsFindingSyncService`。

结果：

1. 首次扫描推送后的状态变化，可能不会实时反映到漏洞管理系统
2. 需要等待下一次扫描自动同步，或用户手动点击“同步到漏洞运营”
3. 主系统与漏洞管理系统可能出现状态漂移

关键证据：

1. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/finding/FindingTriageService.java:76`
2. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/finding/FindingTriageService.java:320`
3. `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/integration/vulnops/VulnOpsFindingSyncService.java:146`

结论：

当前“扫描结果入库 -> 推送远端”打通了，但“运营动作变更 -> 回推远端”没有形成显式闭环。

### 5.5 漏洞管理系统侧状态回流未发现落地链路

现状：

当前代码中已确认的方向主要是主系统向漏洞管理系统推送，没有发现：

1. 远端回调 webhook
2. 主系统主动拉取远端变更
3. 按 `vuln_no` 对账并回写本地状态

结果：

1. 如果漏洞管理系统侧做了认领、关闭、审批、复测等动作，本地主系统可能无感知
2. 页面嵌入只能看到远端页面，不代表本地数据已更新

关键证据：

1. 已检视集成入口主要集中在 `VulnOpsSystemSyncService`、`VulnOpsFindingSyncService`、`VulnOpsEmbed`
2. 未发现 finding 反向同步服务、回调控制器或远端状态落库字段

结论：

当前更接近“单向推送集成”，还不是“双向数据闭环”。

### 5.6 缺陷审计页与漏洞同步能力结合较弱

现状：

1. 缺陷审计页提供“进入漏洞运营”按钮
2. 手动“同步到漏洞运营”操作在项目运营看板页
3. 缺陷审计页没有直接展示同步状态、同步结果或远端关联情况

结果：

1. 用户在缺陷审计主工作流中看不到本条缺陷是否已进入漏洞管理系统
2. 容易把“能进入漏洞运营页面”误认为“当前数据已经完成同步”

关键证据：

1. `AICodeaudit/frontend/src/pages/DefectAudit.tsx:344`
2. `AICodeaudit/frontend/src/pages/ProjectFindingsBoard.tsx:479`

结论：

导航集成强于数据状态集成。

### 5.7 系统级同步有状态面板，但 finding 级同步没有等价可视化

现状：

1. 系统管理页可以看到映射状态、自动同步开关、手动同步入口
2. finding 同步只有一个按钮和一次性消息提示

结果：

1. 系统档案的同步可观测性较好
2. 漏洞台账的同步可观测性较弱
3. 出问题时排查粒度不一致

关键证据：

1. `AICodeaudit/frontend/src/pages/SystemManagement.tsx:445`
2. `AICodeaudit/frontend/src/pages/ProjectFindingsBoard.tsx:479`

结论：

档案同步和漏洞同步的“运维可见性”不在一个水平面上。

## 6. 需要重点排查/对齐的同步范围

结合现状，建议后续整改前先按以下范围做逐项确认。

### 6.1 系统档案类

应确认以下变化是否都需要触发远端同步：

1. 系统名称变化
2. 系统简称变化
3. 业务线变化
4. 系统负责人变化
5. 项目新增
6. 项目版本变化
7. 项目删除后版本集合变化

### 6.2 漏洞台账类

应确认以下动作是否需要回推远端：

1. finding 首次生成
2. finding 状态变更
3. 严重级别变更
4. 处置备注变更
5. 指派变更
6. 自动关闭确认/驳回
7. AI 结论采纳后状态变化

### 6.3 远端回流类

应确认以下远端动作是否需要回流本地：

1. 远端漏洞关闭
2. 远端漏洞驳回/误报判定
3. 远端负责人变更
4. 远端审批结论
5. 远端复测结论

### 6.4 可观测性类

应确认主系统是否需要持久化并展示：

1. 每条 finding 的最近同步时间
2. 每条 finding 的同步状态
3. 每条 finding 的同步错误
4. 每条 finding 的远端记录标识
5. 项目级最近一次同步统计

## 7. 优先级建议

仅从排查和后续整改顺序看，建议优先级如下：

### P1

1. 系统档案同步触发范围是否覆盖项目版本变化
2. finding 同步状态是否需要本地落库
3. 本地台账处置动作是否需要回推远端

### P2

1. `syncFindingStatuses` 是否需要纳入设置页和持久化配置
2. 缺陷审计页是否需要展示同步状态/远端关联
3. finding 维度是否需要同步错误明细

### P3

1. 远端状态回流机制
2. 双系统对账机制
3. finding 级同步监控面板

## 8. 结论

当前代码审计系统与漏洞管理系统之间，已经具备了“系统档案同步”“漏洞台账推送”“页面嵌入导航”三条主链路，但整体仍偏向单向推送，主要问题不在“完全没有同步”，而在以下几类结合不完整：

1. 会影响远端档案的数据变化没有全部挂接同步触发
2. finding 推送结果没有在本地形成可追踪状态
3. 本地运营动作与远端漏洞状态之间缺少显式闭环
4. 页面集成强于数据状态集成

后续如果进入整改，建议先补同步边界与状态承接，再补双向闭环。

## 9. 关键代码索引

1. 系统同步配置：
   `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/integration/vulnops/VulnOpsIntegrationProperties.java`
2. 系统同步设置服务：
   `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/integration/vulnops/VulnOpsIntegrationSettingsService.java`
3. 系统档案同步：
   `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/integration/vulnops/VulnOpsSystemSyncService.java`
4. 系统自动同步触发：
   `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/service/impl/SystemServiceImpl.java`
5. 项目服务：
   `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/service/impl/ProjectServiceImpl.java`
6. 漏洞台账同步：
   `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/integration/vulnops/VulnOpsFindingSyncService.java`
7. 漏洞同步筛选规则：
   `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/integration/vulnops/FindingSyncEligibility.java`
8. 本地台账处置：
   `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/finding/FindingTriageService.java`
9. 项目运营看板：
   `AICodeaudit/frontend/src/pages/ProjectFindingsBoard.tsx`
10. 缺陷审计页：
   `AICodeaudit/frontend/src/pages/DefectAudit.tsx`
11. 漏洞运营设置页：
   `AICodeaudit/frontend/src/pages/settings/VulnOpsSettings.tsx`
12. 漏洞运营嵌入页：
   `AICodeaudit/frontend/src/pages/VulnOpsEmbed.tsx`
