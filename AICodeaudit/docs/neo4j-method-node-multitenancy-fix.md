# Neo4j `:Method` 节点多项目隔离修复

## 根因

- 历史上 `MERGE (n:Method {id: …})` 的 `id` 仅为 JVM 风格方法键，**不含 `projectId`**，跨项目相同签名会合并为同一节点。
- `ON MATCH SET` 覆盖 `name` / `className` / `signature` / `line`，且未同步更新 `projectId`，造成**展示字段与项目属性不一致**。
- `CALLS` 关系仅按端点 `id` 匹配，导致**跨项目边串线**。

## 方案（方案 A）

- **存储主键** `Method.id` = `projectId + '\u001f' + logicalId`（见 `MethodNeo4jIds`）。
- **`logicalId`**：与调用图生成器一致的方法逻辑键（原 `id` 语义），单独存属性，供 SAST 等 Cypher 按签名匹配。
- **关系与批量写入**：`callerId` / `calleeId` 使用上述存储主键（与节点 `id` 一致）。

## 代码修改清单

| 区域 | 说明 |
|------|------|
| `MethodNeo4jIds` | 编码/解析/旧数据识别 |
| `Method` | 新增 `logicalId`；构造器根据 `projectId`+`logicalId` 生成 `id` |
| `MethodRepository` | `batchMergeMethodNodes` 写入 `logicalId`且 `ON MATCH` 更新 `projectId`；查询兼容存储 id 与旧 `logicalId` |
| `MethodCallGraphService` | 批量节点 Map 含 `logicalId`；`getMethodWithCalledMethods(methodId, projectId)` |
| `SastRuleNeo4jEngine` | Cypher 使用 `coalesce(z.logicalId, z.id)`；链路去重用 `logicalId` 优先 |
| `TaintGraphService` / `CPGParserEngine` | 与 `Method` 构造语义一致 |
| 前端 `neo4jRelationGraphUtils` | 展示优先 `logicalId` |

## 数据迁移与发布

1. **不要**在同一库中混用旧 `id`（纯逻辑键）与新存储主键边；否则 `MATCH (a:Method {id: r.callerId})` 会失效。
2. 推荐：按项目执行已有删除接口（如 `deleteByProjectId`）清空 `:Method` / `CALLS`，再**全量重扫**写入调用图与污点数据。
3. 若有必须保留的历史图：需自定义迁移（按旧 `id`+`projectId` 生成新节点、迁边、删旧节点），成本较高，一般不如重扫。

## 验收用例（最小集）

| 步骤 | 预期 |
|------|------|
| 项目 P1、P2 均含同一 JVM 签名方法 | 图中存在**两个** `:Method` 节点，`projectId` 分别为 P1、P2 |
| 先写 P1 再写 P2 | P1 节点属性**不被** P2 覆盖 |
| 各自 CALL 图 | `CALLS` 边仅连接**本项目**节点 |
| SAST 规则 pattern 仍为逻辑签名 | `coalesce(logicalId, id)` 在迁移期仍命中 |

## 回归测试

- `MethodNeo4jIdsTest`：存储主键往返与旧数据串兼容。
