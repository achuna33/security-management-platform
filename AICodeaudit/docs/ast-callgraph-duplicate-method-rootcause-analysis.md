# AST 算法下 `Method` 重复节点原因分析（不含修复）

## 1. 问题现象

- 在 Neo4j Browser 中，使用相同 `Method.id` 查询（如 `23 com.example...execute(Ljava/lang/String;)`）时，出现两个节点。
- 两个节点的 `elementId` 不同，但业务属性 `id` 相同，说明是**物理上两个节点**，不是 UI 渲染重复。

> 结论：这不是“同一节点被显示两次”，而是“同一业务主键被写成了两条节点记录”。

## 2. AST 链路中的写入路径（主线）

AST 模式下的调用图主线如下：

1. `Neo4jController.saveMethodCallGraph(...)` 判定 `isJavaSource=true` 后进入 `processJavaSourceStrategy(...)`
2. 读取 `env_variables.JavaSource_graph`，值为 `AST` 时选择 `AstInstructionCallGraphAlgorithm`
3. `AstInstructionCallGraphAlgorithm#createGenerator(...)` 返回 `AstInstructionMethodCallGraphGenerator`
4. `MethodCallGraphService.saveMethodCallGraph(...)` 调用 `generator.analyzeFile(...)`
5. 最终写库走 `MethodRepository.batchMergeMethodNodes(...)`：

```cypher
MERGE (n:Method {id: m.id})
```

理论上，如果数据库端对 `:Method(id)` 有有效唯一约束，这条链路不会留下同 id 双节点。

## 3. 额外节点创建路径（非 AST 主线，但会污染同一标签）

除调用图主线外，项目中还有会创建 `:Method` 节点的路径：

- `TaintGraphService`
  - `methodRepository.save(startMethod/endMethod/sourceMethod/variableMethod)`
  - 该路径不是显式 Cypher `MERGE`，而是 SDN `save` 语义
- `CPGParserEngine` 中存在 `new Method(...)` 相关逻辑（需结合运行入口确认是否启用）

这些路径写入的是同一 `:Method` 标签，若主键/约束条件不稳，会与 AST 主线叠加产生重复。

## 4. 数据库约束层风险（关键）

当前代码里存在两套约束初始化器：

- `Neo4jConstraintInitializer`
- `Neo4jMethodConstraintInitializer`

两者都尝试创建 `method_id_unique`。但创建逻辑都包含“异常后仅日志提示、不中断启动”的策略。  
因此如果出现以下任一情况，应用仍会继续运行并写入：

1. Neo4j 连通性问题
2. 约束语法版本不兼容
3. 库中已有重复导致约束创建失败
4. 权限不足导致创建失败

此时 `MERGE (n:Method {id: ...})` 在并发下会退化为“可能重复创建”。

## 5. 为什么 AST 场景更容易暴露这个问题

AST 解析通常伴随：

- 线程池并发按文件处理（同一方法可能在多个文件调用关系里被重复触达）
- 较大的调用边数量，触发同一 `id` 的高频 `MERGE`

在“约束未生效”的前提下，多个事务可能同时判断不存在并各自创建，最终产生相同 `id` 的多个节点。

## 6. 对截图现象的技术解释

截图中：

- `id` 值一致
- `elementId` 不同

这与“并发下无唯一约束的重复写入”高度一致。  
若只是 AST 方法键不稳定，通常会表现为 `logicalId` 或 `id` 文本不完全一致，而不是完全相同。

## 7. 高概率根因排序（从高到低）

1. **数据库侧 `:Method(id)` 唯一约束未真正生效**（最可能）
2. 历史重复数据已存在，后续未清理，导致持续可见
3. 多写入路径混用（`MERGE` + `save`）增加重复风险
4. AST 键生成波动（通常导致“看起来像同方法但 id 不同”，不符合本次“同 id”现象）

## 8. 建议的只读核查清单（用于佐证，不改数据）

```cypher
// 1) 检查 Method 约束是否存在且生效
SHOW CONSTRAINTS
YIELD name, type, entityType, labelsOrTypes, properties
WHERE entityType = 'NODE' AND 'Method' IN labelsOrTypes
RETURN name, type, labelsOrTypes, properties;
```

```cypher
// 2) 检查同 id 的重复
MATCH (m:Method)
WITH m.id AS id, count(*) AS c, collect(elementId(m)) AS eids
WHERE c > 1
RETURN id, c, eids
ORDER BY c DESC, id;
```

```cypher
// 3) 针对单条 id 验证
MATCH (m:Method {id: $id})
RETURN m.id, m.logicalId, m.projectId, elementId(m);
```

## 9. 本文结论

在当前证据下，“AST 模式出现两个完全相同 `Method.id` 节点”最合理解释是：

- **约束层未有效兜底**（创建失败或历史重复已存在）+
- **并发写入窗口**（AST 主链路高并发触发）。

即，问题核心更偏向“数据库一致性保护失效”，而不是 AST 算法本身必然生成重复 id。
