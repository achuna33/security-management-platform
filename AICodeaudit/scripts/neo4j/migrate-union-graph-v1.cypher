// ============================================================================
// ∪ 图 v1 存量迁移（S3/TODO-071，docs/一个引擎分方案/03-SAST边落图与图枚举.md §4.2）
// ----------------------------------------------------------------------------
// 目的：把存量 Neo4j 调用图对齐到 ∪ 图契约（S1 canonical 键 + 边溯源），供
//       UnionGraphChainEnumerator / Neo4jAdjacencyProvider 消费。
// 前置：无（只加不删，全部幂等，可重复执行；回退=不执行，新属性对旧查询无害）。
// 执行：scripts/neo4j/run-union-graph-migration.sh（或 cypher-shell -f 本文件）。
// 顺序要求：先跑本脚本再启用 ai.audit.union-graph-materialize-enabled（默认 true，
//           未迁移时写入器按 logicalId 合并同样零重复，迁移只是补齐 key 与溯源）。
// ============================================================================

// 1) 节点键对齐：存量 :Method 回填 key（logicalId 直通——S1 canonical 的 logicalId 形态）
MATCH (m:Method)
WHERE m.key IS NULL AND m.logicalId IS NOT NULL
SET m.key = m.logicalId;

// 2) 边溯源回填（只补不覆盖）：origin 缺失的存量 CALLS 边标记为 SAST_SEEDED + LEGACY 引擎
MATCH ()-[r:CALLS]->()
WHERE r.origin IS NULL
SET r.origin = 'SAST_SEEDED',
    r.engine = coalesce(r.engine, 'LEGACY'),
    r.kind = coalesce(r.kind, 'UNKNOWN'),
    r.heuristic = coalesce(r.heuristic, false);

// 3) 索引（幂等）：key 供邻接/枚举查询，logicalId 供写入器合并与候选服务
CREATE INDEX method_key IF NOT EXISTS FOR (m:Method) ON (m.key);
CREATE INDEX method_logical_id IF NOT EXISTS FOR (m:Method) ON (m.logicalId);
CREATE INDEX entry_point_type IF NOT EXISTS FOR (e:EntryPoint) ON (e.type);
CREATE INDEX entry_point_ref IF NOT EXISTS FOR (e:EntryPoint) ON (e.ref);

// ============================================================================
// 校验（report-only，手工执行，随迁移验收留档）：
//
//   // key 覆盖率（应≈100%）
//   MATCH (m:Method) RETURN count(m) AS total,
//          count(CASE WHEN m.key IS NOT NULL THEN 1 END) AS withKey;
//
//   // 边溯源覆盖率（应=100%）
//   MATCH ()-[r:CALLS]->() RETURN count(r) AS total,
//          count(CASE WHEN r.origin IS NOT NULL THEN 1 END) AS withOrigin;
//
//   // 逻辑节点零重复（应=0——logicalId 合并策略的结构保证）。
//   // 口径须按项目维度限定：多项目共享图下，不同项目的同名方法节点各自独立属预期
//   // （2026-11-01 真机验收实证：全图口径 1796 组重复全为跨项目，(projectId,logicalId) 口径 0）。
//   MATCH (m:Method) WHERE m.logicalId IS NOT NULL
//   WITH m.projectId AS pid, m.logicalId AS lid, count(*) AS n WHERE n > 1 RETURN pid, lid, n;
//
//   // 迁移后候选零回归对拍（对照迁移前同查询的行数）：
//   //   按 php:csharp:node 各引擎候选服务的实际 Cypher 各跑一次
// ============================================================================
