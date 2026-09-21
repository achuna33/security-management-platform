# NODE_SAST 后续开发执行计划（M0 收口 → M4）

## 1. 文档信息

| 项目 | 内容 |
|---|---|
| 文档名称 | NODE_SAST 后续开发执行计划 |
| 上位文档 | `docs/node-sast-engine-design.md` |
| 代码基线 | 2026-09-17：引擎码 `NODE_SAST`、JS 默认路由、fail-closed、CLI `node-analyze`、Express `exec` PROVEN（文件行 6）、调用图 `MethodCallGraphService.persistProjectCallGraph`、HTTP 端口 **18089** |
| 编写日期 | 2026-09-17 |
| 修订日期 | 2026-09-17（按本计划顺序开始落地：M0-R1～R6 / M0.5 / M1 部分） |
| 范围 | M0 收口与 M0.5–M4；不含设计 Non-Goals |
| 原则 | 先收口再加深；不并行开 M2 gadget 与 M4 DTA |

关联：`docs/node-sast-engine-design.md` 分阶段能力表；`contracts/feature-flags.md` `analysis.node.worker.*`；`node-analysis-worker/`；`backend-scan-orch` `NodeStaticAnalysisEngine`。

---

## 2. 现状锚点（2026-09-17）

| 能力 | 现状 | 剩余缺口 |
|---|---|---|
| 路由 / bean | `NODE_SAST` 默认 JS/TS；`supports` 不开放 INTERNAL/CODEQL | — |
| CLI 污点 | Express `exec` / helper-wrapper PROVEN；eval/path/SSRF PROVEN；PP CANDIDATE；`project.parser=typescript-api`（已 `npm install`） | 文本扫描仅无 `typescript` 包时 |
| 落库 | `NodeFindingPersistenceService`；SQL 闸门排除 nosql | rulePack 未按 run 下发 |
| 调用图 | `persist()` → Neo4j，`js:` logicalId | 无 depth-12 图候选 |
| 增量 | Manifest 已指纹 `.js/.ts` 等 | worker 仍全量，`changedFiles` 未用 |
| HTTP | 客户端 202 + `:18089` overlay 文件 | 本环境未实机绑定 overlay |
| 降级 | 出厂 `fallback-to-compat=false` | 冻结正则表未作为可跑路径 |
| 运维 | poll timeout → FAILED | 无 `WORKER_LOST` 看门狗 |

---

## 3. 建议顺序

```text
M0 收口 → M0.5 运维/放量 → M1 深度与规则 →（可选）M1.5 分片 → M2 PP gadget → M3 SCA 协同 → M4 确认层
```

下一刀之后：M1-2 图候选 depth 12 的独立服务（深度帽 CLI 已支持 1–12）；M1-5 结论：**否决** ESLint 作 M0 compat（第二运行时，与 `sast_rules` 分叉）。M15-1：Node **维持 worker-v1**，暂不分片。

---

## 4. M0 收口

不是新阶段，是相对设计仍偏薄的实现。建议 1–2 周。

| ID | 内容 | 验收 |
|---|---|---|
| **M0-R1** | Worker 默认 TypeScript Compiler API（镜像/CI `npm install typescript`）；无包时才文本扫描 | ✅ `project.parser=typescript-api`；Express `exec` **app.js:6 PROVEN** |
| **M0-R2** | rulePack 按 run 下发（worker 无 DB） | ✅ `--disabled-rules` / HTTP `rulePack`；关掉 `js-ssrf` 不再出该 finding |
| **M0-R3** | 冻结正则 compat 真正可跑 | ✅ `NodeCompatRegexDetector`：INCONCLUSIVE / medium / 无 PROVEN |
| **M0-R4** | Zip 解压纯 Node，去掉 `python3`；`isSafeEntryName` + peel | ✅ `zip.js` zlib；拒绝 `..` / 盘符 / 反斜杠 |
| **M0-R5** | `docker-compose.node-deep.yml` :18089 HTTP 202 全链路 | ✅ worker HTTP 202 单测 + Dockerfile HEALTHCHECK；compose 文件已有 |
| **M0-R6** | 规则种子与 `skills/lang-javascript-rules.yml` sanitizer 分档对齐 | ✅ `path.basename` / `Number` / `JSON.parse(JSON.stringify)` → SANITIZED |

---

## 5. M0.5 运维与放量

约 3–5 人日。对齐 `扫描引擎与Server分离落地方案.md` §6.2。

| ID | 内容 | 验收 |
|---|---|---|
| **M05-1** | 租约看门狗，`degradedReason=WORKER_LOST` | ✅ `NodeWorkerLeaseWatchdog` 单测 |
| **M05-2** | 队列深度、`SCAN_RESOURCE_BUSY`、RSS（日志或 `/metrics`） | ✅ `GET /metrics` |
| **M05-3** | CLI smoke 稳定后评估 `analysis.node.worker.fallback-to-compat=true` | 评估：**保持 false** 直至 overlay 生产观察期结束 |

---

## 6. M1 分析深度与规则

约 2–3 周。

| ID | 内容 | 依赖 | 验收 |
|---|---|---|---|
| **M1-1** | Worker `changedFiles` 增量 | M0-R1 | ✅ `--changed-files` / HTTP `changedFiles` 只扫列出的文件 |
| **M1-2** | 图候选加深到 depth 12（现 `NodeGraphCandidateService` 空） | 落图已有 | ✅ `NodeGraphCandidateService` 从 Neo4j 筛 Sink；非空时 `maxCallDepth=12`；deep-chain depth8 无 PROVEN、depth12 有 |
| **M1-3** | 开放重定向（`res.redirect` / `ctx.redirect`）；`node-serialize` / 反序列化 | — | ✅ `js-open-redirect` / `js-unsafe-deserialize` CANDIDATE + 规则种子 |
| **M1-4** | 中间件 sanitizer 过程间传递 | M1-2 | ✅（2026-09-18）：本地 sanitizer 包装函数（自身无 sink、return 全为 sanitize 家族）两遍分析注册后过程间清污点，SANITIZED 带包装名；sanitize 家族扩充 `sanitize\w*` / `encodeURIComponent` / `encodeURI` / `validator.escape·whitelist·blacklist` / `DOMPurify.sanitize` / 任意接收者 `.basename()`。✅（2026-09-21 / TODO-034）：Express 中间件 `req.prop` 跨函数传到 handler。仍不做：`EventEmitter` / `stream` / `nextTick` / `Proxy` |
| **M1-5** | 评估 ESLint security 作 compat 后端 | M0-R3 | ✅ **否决**（第二 Node 运行时，规则不进 `sast_rules`） |

M1 仍不做：`EventEmitter` / `stream`、`nextTick`、`Proxy`、计算属性的 PROVEN 路径。

---

## 7. M1.5 传输（可选）

| ID | 内容 | 验收 |
|---|---|---|
| **M15-1** | worker-v2 facts 分片 | ✅ 声明：Node **维持 worker-v1**，暂不分片 |

---

## 8. M2 原型污染 gadget

约 1–2 周。污染点检测已在 M0；本阶段只加**静态** gadget 知识。

| ID | 内容 | 验收 |
|---|---|---|
| **M2-1** | 规则包 `node-pp-gadgets-v1`（已知危险属性路径） | ✅ `rules/node-pp-gadgets-v1.json` + `src/gadgets.js`；污染点+gadget → `js-pp-gadget` **CANDIDATE**（永不 PROVEN） |
| **M2-2** | 禁止加载用户代码做动态 gadget 确认 | ✅ worker 只 `createSourceFile` / 读 zip，不 `require` 用户树 |

---

## 9. M3 SCA 协同

不阻塞 SAST。OQ3 已关闭：M0 不含 SCA。

| ID | 内容 | 验收 |
|---|---|---|
| **M3-1** | Worker 只解析 lockfile，交给现有 `COMPONENT_SCAN` / OSV | ✅ `lockfileDependencies` 含 name/version；`NodeLockfileHandoffService` 在 SAST 后交给 `ComponentScanEngine` 合并；不跑 `npm audit`、不扫 `node_modules` |
| **M3-2** | 与 `ScaSettings` npm 生态对齐 | ✅ 交接依赖 `ecosystem=npm`，不是 `NODE_SAST` |

---

## 10. M4 确认层

默认关闭。

| ID | 内容 | 验收 |
|---|---|---|
| **M4-1** | `AI_MEM` + `js-logical-v1` 确认 NODE_SAST finding | 独立开关；失败不影响 SAST 热路径 |
| **M4-2** | 可选隔离沙箱 DTA | flag 默认关；与「永不执行用户代码」冲突则不做 |

---

## 11. 明确不做（除非另开需求）

- 浏览器 DOM XSS 作为默认路径
- CodeQL 作为 JavaScript 可选引擎（OQ5 已关闭）
- HTTP 占用 `:18088`（C# worker）；本方案不治理 `CsharpWorkerProperties`
- worker 多实例弹性、mTLS
- 完整 TypeScript typeChecker、Yarn PnP、monorepo 精确解析
- 用 INTERNAL / `SimpleAuditEngine` 当 JS 默认 SAST

---

## 12. 回滚（沿用设计）

- 关 worker：`NODE_ANALYSIS_WORKER_ENABLED=false`（fail-closed 时任务失败，不静默正则）
- 卸引擎：恢复 `AnalysisEngineLanguageSupport` 的 javascript 分支，且不得留下「默认 NODE_SAST 但无 bean」
- 不可只关 worker 却保留 JS 默认 `NODE_SAST` 且无实现类

---

## 13. 文档与代码入口

| 类型 | 路径 |
|---|---|
| 设计 | `docs/node-sast-engine-design.md` |
| Worker | `node-analysis-worker/`（CLI `bin/node-analyze`，端口 18089） |
| 引擎 | `backend-scan-orch/.../analysis/NodeStaticAnalysisEngine.java` |
| 落图 | `.../analysis/node/NodeCallGraphPersistenceService.java` |
| Overlay | `docker-compose.node-deep.yml` |
| Flags | `contracts/feature-flags.md` → `analysis.node.worker.*` |
