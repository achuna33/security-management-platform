# 事故报告：`GET /api/audit-tasks` 列表 OOM 导致 500

> 事故日期：2026-09-21  
> 环境：本地 Vite `http://localhost:5173` 代理到 Docker 后端 `127.0.0.1:18082`（容器 `aicodeaudit-backend-1`）  
> 审阅结论：⚠️ 读侧已止血，写侧根因未关闭  
> 来源：专家会议室事故复盘（主 `ops` / T6）

---

## 1. 现象

| 项 | 内容 |
|----|------|
| 用户请求 | `GET http://localhost:5173/api/audit-tasks` |
| 浏览器/代理 | `500 Internal Server Error`，`Content-Type: text/plain`，body 为空 |
| Vite 日志 | `http proxy error: /api/audit-tasks` — `socket hang up` / `read ECONNRESET` |
| 后端容器 | `aicodeaudit-backend-1` **unhealthy**，健康检查连续超时（failing streak 52） |
| 后端日志 | `java.lang.OutOfMemoryError: Java heap space`；`SQLException: Java heap space`；`could not extract ResultSet`（`SimpleJpaRepository.findAll`） |

无登录直连 `http://127.0.0.1:18082/api/audit-tasks` 为 **403**（进不了列表查询）。带登录后旧代码走进全表 `findAll`，进程级 OOM。

IDE 本地 `8082` 当时不是故障面；Vite 进程环境为 `VITE_API_TARGET=http://127.0.0.1:18082`。

---

## 2. 影响

- 用户旅程「打开审计任务列表」可用性当时为 **0**。
- OOM 的故障域是**整个 backend JVM**，不单是这一条路由：其它 `/api/*` 同样 hang / 被重置。
- 用户第一现场看到的是 Vite 空 body 500，不是堆耗尽，延长定位。

容器限制 3GiB 是保险丝熔断，不是根因。

---

## 3. 责任结论

责任按**模块与契约**计，不按 git 最后提交人。

| 归属 | 模块 | 责任性质 |
|------|------|----------|
| **主责** | 扫描编排结果汇总 `ScanPipelineResult.fromCombined` | 把完整 `engineResult`（发现 Map）写入列名 `result_summary` 的 JSON，使「摘要」变成无界结果库 |
| **次责** | 任务列表读路径 `AuditTaskServiceImpl.getAllAuditTasks`（及按项目/版本的列表） | 对全表 `findAll()` 再 `objectMapper.readValue` 每一行摘要，一次读请求加载约 137MB JSON 并展开为堆对象 |
| **加重（非根因）** | 生产可观测性 | 无 heap / 列表 payload 告警；健康检查连超时 52 次；用户面被代理翻译成 500 |
| **不归责** | 前端 `get('/api/audit-tasks')` | 列表页请求列表是正当用法 |
| **不归责** | Vite 代理 | 后端连接被重置后的 500 是症状 |
| **不归责** | 容器 3GiB 内存上限 | 容量限制暴露了无界载荷，不是把全量结果写入摘要的原因 |

**结案口径：** 扫描汇总把全量发现写入摘要列（主责），任务列表又按全列 `findAll` 一次读出（次责），导致进程级 OOM。前端和代理只是把故障抬到用户眼前。

主责是写入破坏「摘要」契约；`findAll` 是引爆装置。两者缺一不一定打成全进程死亡，但写入无界则其它全列读路径仍可能再炸。

---

## 4. 原因链

### 4.1 直接原因（引爆）

打开任务列表 → `GET /api/audit-tasks` 无过滤 → Hibernate `findAll` 选出含 `result_summary` 的全部行 → 每行 JSON 反序列化为 `Map` → 堆耗尽 → Tomcat 处理失败 / 连接重置 → 浏览器/Vite 报 500。

旧列表实现：

```java
return auditTaskRepository.findAll().stream()
        .map(this::convertToDTO)
        .collect(Collectors.toList());
```

`convertToDTO` 对非空 `resultSummary` 执行 `objectMapper.readValue(..., Map.class)`。

### 4.2 根本原因（装弹）

扫描成功时 `AuditTaskProcessor` 调用：

```text
completeAuditTask(taskId, pipelineResult.getResultSummaryJson())
```

`ScanPipelineResult.fromCombined` 在摘要里写入完整引擎结果：

```119:121:AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/scan/ScanPipelineResult.java
        if (result != null) {
            summary.put("engineResult", result);
        }
```

`result` 类型为 `Map<Long, List<Map<String, Object>>>`。发现已经落入漏洞表之后，又整包进「摘要」。列的语义（摘要）与内容（全量结果）不一致。这是数据所有权错误，不是偶发大数据。

### 4.3 放大原因（检测失败）

- 无 heap used、列表响应字节、`result_summary` 列大小等高基数信号。
- 健康检查 `curl /api/license/status` 超时只能说「坏了」，不能说「列表把摘要读爆」。
- 代理层没有堆信息，现场像前端/网关故障。

### 4.4 排除的假说

| 假说 | 为何排除 |
|------|----------|
| 任务行数太多 | 当时仅 **172** 行；投影后同样 172 条约 **195KB**、HTTP 200 |
| Docker 内存没给够 | 修复后列表堆约 582MB / 3GiB；致死的是每行体积不是容器上限 |
| Vite / 5173 配置错误 | 代理目标正确（18082）；500 是后端死后的包装 |

---

## 5. 运行证据（事故当时）

| 指标 | 值 |
|------|----|
| `audit_tasks` 行数 | 172 |
| 表体积 | 约 144.6 MB（几乎全是 `result_summary`） |
| `result_summary` 合计 | 约 137 MB |
| 单行最大 | 约 13.5 MB（如 id 87、89） |
| 平均 | 约 818 KB |
| 其它大表（对照） | `finding_evidence` ~347 MB、`vuln_intel_entries` ~156 MB，**不在本次列表查询路径** |

抽样大行（字节）：87=13 525 095，89=13 531 036，107–108≈7.4 MB，150/152/171/238≈5.5 MB。

---

## 6. 已落地的止血（读侧）

列表改为 JPQL 投影，**SELECT 不含** `resultSummary` / `scanOptionsJson`：

- `AuditTaskRepository.findAllListRows` / `findListRowsByProjectId` / `findListRowsByProjectIdAndRevision`
- `AuditTaskServiceImpl.convertListRowToDTO`
- 回归：`AuditTaskListQueryTest` 断言列表 `never().findAll()` 且 DTO `resultSummary == null`

详情 `GET /api/audit-tasks/{id}` 仍走全量 `convertToDTO`。

验证（修复后，带登录）：

| 入口 | 结果 |
|------|------|
| `GET http://127.0.0.1:18082/api/audit-tasks` | 200，172 条，约 195KB，`resultSummary` 为 null |
| `GET http://localhost:5173/api/audit-tasks` | 同上 |
| 容器 | `healthy`，内存约 582MB / 3GiB |

副作用：任务列表页依赖 `resultSummary` 的附加统计（漏洞数、组件数等）暂时为空；名称/状态/进度不受影响。

---

## 7. 未关闭项

| # | 事项 | 优先级 | 说明 |
|---|------|--------|------|
| 1 | 写入侧停止 `summary.put("engineResult", result)`，并补 JSON 长度/键反向测试 | **P0** | 不修则详情、导出、以后任何全列读仍可能再炸 |
| 2 | 列表 5xx / heap / 摘要列大小可查询信号 | P1 | 下次不应靠页面 500 才发现 |
| 3 | 历史超大行是否瘦身，或详情对超大 JSON 降级 | P1 | 单行 13MB 详情仍可能尖峰 |
| 4 | 卡片统计改标量列或 count 查询，避免把大 JSON 拉回列表 | P2 | 需要 UI 数字时再做 |

**不变量（写侧尚未用测试锁住）：**

- `result_summary` 是有界摘要，不含 `engineResult` 全量 map。
- 列表查询的 SELECT 列表不含 `result_summary`（读侧已锁）。
- 单条用户读请求不得打满堆。

---

## 8. 复盘备忘（若再发）

1. 看 `aicodeaudit-backend-1` 是否 unhealthy，日志搜 `Java heap space`。
2. 确认 Vite `VITE_API_TARGET` 是否指向该容器。
3. MySQL：`SELECT id, CHAR_LENGTH(result_summary) FROM audit_tasks;`（不要 `ORDER BY CHAR_LENGTH` 全表排序，MySQL 也可能撑爆 sort buffer）。
4. 列表必须走投影；禁止为卡片数字改回 `findAll()`。
5. 根因在写入契约，加堆只能推迟复发。
