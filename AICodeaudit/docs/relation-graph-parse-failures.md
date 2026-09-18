# 关系图生成：解析失败原因分析

> **状态**：待修复（排查清单）  
> **分析日期**：2026-05-30  
> **关联文档**：[java-source-callgraph-algorithm-switch-plan.md](./java-source-callgraph-algorithm-switch-plan.md) · [ast-callgraph-duplicate-method-rootcause-analysis.md](./ast-callgraph-duplicate-method-rootcause-analysis.md) · [controller/对比.md](../backend/src/main/java/com/codeaudit/code_audit_backend/controller/对比.md)  
> **影响范围**：`Neo4jController` · `MethodCallGraphGenerator` · `MethodCallGraphService` · `neo4jRelationGraphUtils.ts`

---

## 1. 总览

关系图（方法调用图）从「上传制品 → 解析 → 写入 Neo4j → 前端 ReactFlow 渲染」共四段。  
**解析失败**在此语境下包含两类：

1. **硬失败**：抛异常、日志 `[失败]`、该文件零边写入；
2. **软失败**：流程不报错，但调用关系缺失、键名错误、或前端图不完整（更常见，也更难发现）。

| 编号 | 描述 | 严重度 | 类型 | 修复状态 |
|------|------|--------|------|----------|
| F1 | 解析策略误选（源码 vs 字节码） | 🔴 高 | 软失败 | 待修复 |
| F2 | JavaParser 语法/版本不支持，静默跳过 | 🔴 高 | 硬失败 | 待修复 |
| F3 | 单文件异常被吞掉，成功计数仍递增 | 🟠 中 | 软失败 | ✅ 写库失败抛 CallGraphFileSaveException |
| F4 | 源码路径 className 与包名不一致 | 🟡 低 | 软失败 | 待修复 |
| F5 | JavaParser 算法类型推断弱，关系键失真 | 🔴 高 | 软失败 | 部分缓解（AST 算法） |
| F6 | 静态 import / 同包类未解析 | 🟠 中 | 软失败 | 待修复 |
| F7 | 预扫描 key 冲突或 normalize 覆盖 | 🟠 中 | 软失败 | 待修复 |
| F8 | Neo4j 写入失败不向上抛出 | 🟠 中 | 软失败 | ✅ REQUIRES_NEW + 重试 + 显式异常 |
| F9 | 前端 `buildGraphFromNeo4jResults` 丢边 | 🟠 中 | 软失败 | 待修复 |
| F10 | 线程池 4 秒超时逻辑无效 | 🟡 低 | 代码缺陷 | 待修复 |
| F11 | `createMethodFromId` 对内部类 `$` 解析错误 | 🟡 低 | 软失败 | 待修复 |
| F12 | 黑名单 / 上传路径导致零文件 | 🟠 中 | 硬失败 | 待排查 |
| F13 | 上传/落盘无完整性校验，损坏文件进入解析 | 🔴 高 | 硬失败 | ✅ SHA-256 上传校验 + 解析前 assertIntact |
| F14 | `@Transactional` 内吞异常 → Transaction can't be committed | 🔴 高 | 硬失败 | ✅ 解析/写库事务分离 |

---

## 2. 链路说明

```mermaid
flowchart LR
  A[上传 ZIP/JAR/目录] --> B[readZipEntries / readDirectoryEntries]
  B --> C{detectJavaSourceByContent<br/>或 language=java源码}
  C -->|是| D[Phase1 预扫描声明]
  D --> E[Phase2 JavaParser 或 AST]
  C -->|否| F[ASM 解析 .class]
  E --> G[MethodCallGraphService.saveMethodCallGraph]
  F --> G
  G --> H[(Neo4j :Method -[:CALLS]-> :Method)]
  H --> I[/api/neo4j/execute-query]
  I --> J[buildGraphFromNeo4jResults]
```

入口：`GET /api/neo4j/save-method-call-graph?filename=&projectId=`（`Neo4jController` 后台线程）。

---

## 3. 各失败点详情

### F1 — 解析策略误选（🔴 高）

**文件**：`Neo4jController.java:233-247` · `detectJavaSourceByContent`

**现象**

- 上传 **仅含 .class** 的 JAR，但项目 `language=java源码` → 走 JavaParser，**.class 全部被忽略**，关系图为空或极 sparse。
- ZIP **同时含 .java 与 .class**，且路径不含 `src/main/java/` → `hasJava && hasClass` 为 true，**强制走 ASM**，`.java` 被丢弃。
- 纯源码 ZIP 路径不规范（无 `src/main/java/` 前缀、且包内混有编译产物）→ 可能误判为字节码策略。

**根因**：策略判定依赖 `project_configs.language` 与启发式内容检测，未考虑「用户意图」与「制品实际形态」不一致的情况。

**影响**：整库关系图质量断崖式下降；SAST 调用链扩展、AI 审计上下文同步受损。

**修复方向**

- 增加显式策略参数或项目级「优先字节码 / 优先源码」配置；
- 混编包：`.java` 与 `.class` 共存时按文件类型分流，而非全局二选一；
- 日志输出最终策略及 `.java`/`.class` 计数，便于运维确认。

---

### F2 — JavaParser 语法/版本不支持，静默跳过（🔴 高）

**文件**：`MethodCallGraphGenerator.java:331-340` · `AstInstructionMethodCallGraphGenerator.java:76-78`

**现象**

- 使用 **Java 17+ 语法**（`record`、`sealed`、`switch` 表达式、`var` 等）时，JavaParser 默认配置可能 parse 失败。
- 失败仅 `System.err.println("JavaParser 解析失败 [...]")`，**不进入 SLF4J**，后台任务汇总里该文件仍可能被计为「成功」（见 F3）。
- AST 算法路径失败时直接 `return result`（空 Map），同样无应用级 warn。

**根因**

- `new JavaParser()` 未配置 Language Level / Lexical Preservation；
- 错误输出到 stderr，与 `runInThreadPool` 的 `[失败]` 列表脱节。

**影响**：单文件零边；大型项目中部分模块「消失」。

**修复方向**

- 统一改用带 Java 版本配置的 `ParserConfiguration`；
- 解析失败改为 `log.warn` 并计入 `failedNames`；
- 对 parse problems 做聚合统计（按 problem 类型 Top N）。

---

### F3 — 单文件异常被吞掉，成功计数仍递增（🟠 中）

**文件**：`MethodCallGraphService.java:158-161` · `Neo4jController.runInThreadPool:583-586`

**现象**

- `saveMethodCallGraph` 捕获所有异常后 **仅 warn，不 rethrow** → 线程池认为处理成功。
- `callGraph == null || isEmpty()` 时 `return`，同样算成功。

**根因**：设计为「单文件失败不影响批处理」，但缺少「空图 / 写库失败」与「真正成功」的区分。

**影响**：日志 `✅ 成功: N` 误导；用户以为解析完成，实际大量文件无数据。

**修复方向**

- 区分 `success` / `skipped_empty` / `failed` 三类计数；
- API 或 ProgressManager 暴露失败文件列表供前端展示。

---

### F4 — 源码路径 className 与包名不一致（🟡 低）

**文件**：`Neo4jController.toClassName` · `MethodCallGraphGenerator.doAnalyzeJavaSource`

**现象**

- `className` 由 ZIP entry 路径推导（如 `com/example/Foo.java` → `com.example.Foo`）。
- 实际 `package` 声明不一致时（少见），日志中的 `className` 与图中 FQN 不符。
- JavaParser 以 AST 内 `package` 为准建图，**hintClassName 主要影响日志**，一般不导致硬失败。

**影响**：排查时对不上文件名；极端情况下预扫描 globalKey 与 Phase2 类名错位。

**修复方向**

- 解析成功后以 CU 内 FQN 覆盖 hint；
- 路径与 package 不一致时 warn。

---

### F5 — JavaParser 算法类型推断弱，关系键失真（🔴 高）

**文件**：`MethodCallGraphGenerator.buildCalledMethodKey` · [对比.md](../backend/src/main/java/com/codeaudit/code_audit_backend/controller/对比.md)

**现象**（已有实测对比）

同一 `CommandExecutionService`：

| 维度 | JavaParser（默认） | ASM（.class） |
|------|-------------------|---------------|
| 方法签名 | `(Ljava/lang/Object;)Ljava/lang/Object;` | `(Ljava/lang/String;)Ljava/lang/String;` |
| 链式调用 owner | `output.append(...)` 挂在 **当前类** 上 | `java.lang.StringBuilder.append(...)` |
| 静态调用 | `Runtime.getRuntime().exec(D)` 描述符错误 | `java.lang.Runtime.exec(Ljava/lang/String;)` |

**根因**

- 无类型求解器（TypeSolver）；`inferArgJvmType` 大量回退 `Ljava/lang/Object;`；
- 链式调用 `scope.toString()` 无法还原真实 receiver 类型；
- 默认返回类型占位 `)Ljava/lang/Object;` 与 ASM 真实签名不一致 → **跨文件 MERGE 无法对齐同一节点**。

**影响**：关系图「看起来有边但连错对象」；调用链查询、SAST 规则匹配漏报。

**修复方向**

- 生产默认切换或 A/B：`JavaSource_graph=AST`（见 `AstInstructionMethodCallGraphGenerator`）；
- 长期：引入 `JavaSymbolSolver` + classpath；
- 验收：以 [对比.md](../backend/src/main/java/com/codeaudit/code_audit_backend/controller/对比.md) 样例为 golden test。

---

### F6 — 静态 import / 同包类未解析（🟠 中）

**文件**：`MethodCallGraphGenerator.buildImportMap:786` — `!imp.isStatic()` 过滤

**现象**

- `import static java.lang.Math.abs` 等静态导入的方法调用，owner 解析失败；
- 同包类未 import 时，`resolveTypeName` 可能保留短类名 → `LFoo;` 而非 FQN。

**根因**：import 映射 intentionally 跳过 static；同包解析在 JavaParser 路径弱于 AST 路径（AST 有 `currentPackageName`）。

**影响**：JDK/工具类静态方法调用边缺失或指向错误 owner。

**修复方向**

- AST 算法已部分解决同包问题；JavaParser 路径对齐 `currentPackageName`；
- 扩展 import 映射支持 static import。

---

### F7 — 预扫描 key 冲突或 normalize 覆盖（🟠 中）

**文件**：`Neo4jController.normalizeJavaSourceKeys` · `MethodCallGraphGenerator.globalDeclarationIndex`

**现象**

- 多个 entry 规范化后 **相同 key**（如不同模块下重复路径）→ `HashMap.put` **后者覆盖前者**， silently 丢文件。
- 重载仅按 `methodName#argCount` 索引，冲突时置 `null` 哨兵 → 回退 Object 占位（与 F5 叠加）。

**根因**：规范化未检测冲突；重载索引粒度不足。

**修复方向**

- normalize 阶段检测 duplicate key 并 warn；
- 预扫描改用完整参数类型签名作 key（与 ASM 对齐）。

---

### F8 — Neo4j 写入失败不向上抛出（🟠 中）✅ 已修复

**文件**：`MethodCallGraphService` · `MethodCallGraphWriteService` · [ast-callgraph-duplicate-method-rootcause-analysis.md](./ast-callgraph-duplicate-method-rootcause-analysis.md)

**原现象**

- `batchMerge*` 异常被 catch 吞掉 → 事务 rollback-only 仍尝试 commit → `Transaction can't be committed`；
- 失败文件关系图未写入，但日志难以定位根因。

**修复**（2026-05-30）

1. **解析与写库分离**：`analyzeFile` 在事务外；`MethodCallGraphWriteService.mergeCallGraph` 使用 `REQUIRES_NEW` 短事务。
2. **失败显式抛出** `CallGraphFileSaveException`，线程池计入 `[失败]` 并打印 root cause。
3. **写库重试 1 次**（150ms 间隔），缓解瞬时 Neo4j 锁/连接抖动。
4. **`projectId` 非空校验**，避免 `storageId` NPE。

**仍须运维侧**：确保 `:Method(id)` 唯一约束生效（见 ast-callgraph 文档）。

---

### F14 — Transaction can't be committed（🔴 高）✅ 已修复

**根因**：旧代码在 `@Transactional` 方法内 catch 异常不 rethrow，Spring 标记 rollback-only 后仍 commit。

**影响**：单文件整批 MERGE 回滚；其它线程文件不受影响，但该文件调用边全部丢失。

**修复**：同 F8；不再在事务方法内吞异常。

---

### F9 — 前端 `buildGraphFromNeo4jResults` 丢边（🟠 中）

**文件**：`frontend/src/utils/neo4jRelationGraphUtils.ts:266-272`

**现象**

- 仅当 `row.r` 存在且 **起点/终点节点已在同一 row 中渲染** 时才 `pushEdge`。
- Cypher 若 `RETURN a, b, r` 但节点列名不是 `m/n`，或分次 RETURN，边被丢弃。
- 查询 `RETURN count(*)` 等无数节点时图空白（预期行为，但 UX 无提示）。

**根因**：边构建强依赖「同行双端节点已 addNode」顺序；未做二次 pass 补全孤立边端点。

**修复方向**

- 第一遍收集所有节点与边，第二遍补缺失端点占位节点；
- 支持任意列名的 Node/Relationship 字段。

---

### F10 — 线程池 4 秒超时逻辑无效（🟡 低）

**文件**：`Neo4jController.java:571-574`

**现象**

```java
long t0 = System.currentTimeMillis();
// ...
if (System.currentTimeMillis() - t0 > 4000) {
    log.warn("处理文件 {} 超过 4 秒，跳过", entryName);
    return;
}
action.process(bytes, className);  // 超时判断在 process 之前
```

**根因**：超时检查在 `action.process` **之前**，几乎永远为 false。

**影响**： intended 的大文件保护未生效；误导维护者以为有超时跳过。

**修复方向**

- 将计时移到 `process` 之后，或使用 `Future.get(timeout)`。

---

### F11 — `createMethodFromId` 对内部类解析错误（🟡 低）

**文件**：`MethodCallGraphService.java:173-180`

**现象**

- 使用 `lastIndexOf('.')` 拆分 className 与 methodSignature。
- 内部类 `com.foo.Outer$Inner.method()` → className 被错拆为 `com.foo.Outer$Inner` 尚可，但 **带 `$` 的嵌套层级** 与 method 名边界在极端签名下可能出错。

**影响**：Neo4j 节点 `name`/`className` 展示字段不准；一般不阻断 CALLS 边。

**修复方向**

- 从最后一个 `.` 后首个 `(` 定位 method 段（与 `MethodNeo4jIds.logicalId` 解析一致）。

---

---

### F13 — 上传/落盘无完整性校验（🔴 高）✅ 已修复

**实现**（2026-05-30）

1. **上传**：流式写入同时计算 SHA-256；可选 `expectedSha256`（前端 Web Crypto）与服务端结果比对；不一致则删除落盘文件并返回 400。
2. **持久化**：`file_info.content_sha256` + `file_size`。
3. **解析前**：`Neo4jController` 调用 `UploadArtifactIntegrityService.assertIntact`。
4. **Git 拉取打包**：`GitSourceServiceImpl` 落盘后同样写入 hash。
5. **API**：`GET /api/files/verify?filename=&projectId=` 供运维抽检。

**文件**：`FileContentHashUtil` · `UploadArtifactIntegrityService` · `FileUploadController` · `Neo4jController`

---

### F12 — 黑名单 / 上传路径导致零文件（🟠 中）

**文件**：`Neo4jController.loadBlackList` · `resolveUploadedArtifactPath`

**现象**

- 环境变量 `Unzip_file_blackList` 前缀匹配过宽 → 全部 `.java`/`.class` 被跳过；
- 上传路径回退失败 → 400「文件不存在」；
- Git 目录结构与 `normalizeJavaSourceKeys` 不匹配 → Phase2 文件列表为空。

**排查**

- 日志：`[黑名单] 跳过`、`ZIP/JAR 读取完成，共 N 个文件`、`[Java源码] 共 M 个 .java 文件`；
- 确认 `uploadFilePath` 与 `filename` 参数。

---

## 4. 推荐排查顺序

1. **确认策略**：日志中 `解析策略: java源码` vs `字节码`；`.java`/`.class` 数量。
2. **确认开关**：`JavaSource_graph` = `AST` 还是 `JavaParser`（环境变量表）。
3. **扫失败列表**：后台线程结束日志 `❌ 失败: N` 与 `失败文件列表`；stderr 中 `JavaParser 解析失败`。
4. **抽样对比**：对同一类分别用源码/字节码构建，对比 [对比.md](../backend/src/main/java/com/codeaudit/code_audit_backend/controller/对比.md) 中 CALL_GRAPH 日志。
5. **Neo4j 约束**：执行 [ast-callgraph-duplicate-method-rootcause-analysis.md](./ast-callgraph-duplicate-method-rootcause-analysis.md) §8 核查 Cypher。
6. **前端查询**：使用 `MATCH (m:Method)-[r:CALLS]->(n:Method) RETURN m, r, n LIMIT …` 确保列名含节点 + 关系。

---

## 5. 方案 A 落地（2026-05-30）

关系图主链路已改为 **解析并发 + 写库串行**：

| 阶段 | 行为 |
|------|------|
| Phase1 | 预扫描方法声明（源码模式，不变） |
| Phase2a | 5 线程 `parseCallGraphFile`，结果写入 `CallGraphProjectAccumulator` 去重 |
| Phase2b | 单线程 `persistProjectCallGraph`，节点/边各按 500 条分批 `REQUIRES_NEW` MERGE |

**关键类**：`CallGraphFilePayload` · `CallGraphProjectAccumulator` · `MethodCallGraphWriteService` · `Neo4jController#runParseThenPersistPipeline`

---

## 6. 与改进目标的对应

| 开发目标 ID | 说明 | 本文相关项 |
|-------------|------|-----------|
| ENG-1 | 提升 AST 调用图准确度 | F5、F6、对比样例 |
| ENG-3 | （development-goals）污点/图关键问题 | F1、F8 影响下游污点 |

---

## 7. 下一步实施建议（优先级）

| 优先级 | 动作 | 预期收益 |
|--------|------|----------|
| P0 | 默认或按项目启用 `JavaSource_graph=AST`，并用 CommandExecutionService golden test 回归 | 关系键与 ASM 对齐 |
| P0 | 解析失败/空图改为结构化日志 + failed 计数 | 可观测 |
| P1 | 混编 ZIP 分流策略；normalize duplicate key 检测 | 减少 silent 丢文件 |
| P1 | 前端补边第二遍；Neo4j 写库失败上抛 | 图可视化完整 |
| P2 | JavaParser Language Level；static import；修复 4s 超时位置 | 边缘语法与健壮性 |

---

## 8. 日志与配置速查

| 配置 / 日志 | 含义 |
|-------------|------|
| `project_configs.language = java源码` | 强制源码策略 |
| `env JavaSource_graph` | `JavaParser`（默认）/ `AST` |
| `env Print_Graph_Log = YES` | 逐文件输出 `[CALL_GRAPH]` 明细 |
| `env Unzip_file_blackList` | ZIP 内跳过的目录前缀 |
| `[失败] entry \| message` | 线程池捕获的硬异常 |
| `JavaParser 解析失败 [class]: problems` | stderr，需单独收集 |
| `No call graph data for class` | debug，空图跳过 |
