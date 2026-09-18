# Neo4j 调用图断链治理计划

更新时间：2026-08-10

## 目标

确保代码审计平台的 Neo4j 调用图在扫描、重建、增量更新、清库和查询过程中不出现：

- 旧图被提前删除，导致全量重建失败后无图可用
- 并发任务互相覆盖或清理对方的图数据
- 重复节点删除时丢失调用边
- 查询结果因非确定性限制而出现假断链
- 增量路径、旧版 ID 或跨项目查询导致错链

## 当前已完成

- [x] 增量源码变更同时覆盖外层类、内部类和匿名类字节码
- [x] 增量影响面 seed 查询按项目匹配外层类及其内部类前缀
- [x] Neo4j 健康检查改为真实查询
- [x] 控制器接口复用 Spring 管理的 Neo4j Driver
- [x] Neo4j Driver 异常路径资源安全关闭
- [x] 全量调用图不再先删除旧图
- [x] 全量调用图引入 `graphBuildId`
- [x] 新图写入成功后再清理旧节点和旧边
- [x] 全量解析为空时拒绝覆盖现有调用图
- [x] 项目扫描、项目 Neo4j 清理、全库 Neo4j 清理接入同一 JVM 互斥保护
- [x] `/api/neo4j/save-method-call-graph` 停用为 `410 Gone`，禁止裸线程直接重建调用图
- [x] `/api/system-settings/clear-database?type=neo4j` 接入全库图变更互斥
- [x] `/api/cpg/parse/jar`、`/api/cpg/parse/project-file`、`/api/cpg/clear` 接入项目图变更互斥
- [x] `/api/sast-rules/delete-vulnerabilities` 接入项目图变更互斥
- [x] `/api/cpg/flow/*` 接入项目图变更互斥
- [x] `/api/taint/clear` 接入项目图变更互斥
- [x] 项目删除和 `/api/clear/all` 接入项目/全库图变更互斥
- [x] CPG 旧方法调用图保存改为同步执行，移除超时取消后可能继续写图的内部线程
- [x] 启动重复节点清理改为按 `projectId + id` 分组
- [x] 重复节点删除前迁移其 `CALLS` 入边和出边，避免 `DETACH DELETE` 造成断链
- [x] 调用链查询 sink 与 path 限制增加稳定排序
- [x] 调用链查询强制 path 内所有节点属于当前项目
- [x] `findMethodWithCalledMethods` 的存储 ID 查询分支强制带 `projectId`
- [x] 启动期只读盘点旧版 logical ID 节点，区分项目缺失、可改写和目标冲突
- [x] 带 `projectId` 的旧版 logical ID 节点启动期幂等迁移：创建/复用 canonical 节点，迁移出边、入边和自环后删除旧节点
- [x] `/api/neo4j/health` 支持按项目返回调用图完整性统计和风险级别
- [x] 全量调用图构建状态写入 `project_configs`，记录 `buildId`、状态、开始/结束时间和失败原因
- [x] 调用图缓存复用增加构建状态闸门，`running/partial/failed` 不允许复用旧指纹
- [x] 全量构建采用 pending staging：成功后 promote，失败后删除新建数据并清理 pending 标记
- [x] 调用链查询排除 pending 新建节点/边，避免读取到旧图与半成品图的混合结果
- [x] SAST 断链诊断、增量影响面和 Neo4j 统计接口排除 pending 新建节点/边
- [x] 增量变长路径校验整条路径的节点归属、节点发布状态和 CALLS 边发布状态
- [x] 健康检查正式图指标排除 pending 数据，pending 数量继续单独统计
- [x] 健康检查返回 pending 节点和边数量，暴露中断构建残留

## 待开发清单

### P0：图变更互斥

- [x] 废弃的 `/api/neo4j/save-method-call-graph` 已停用，统一任务流程成为唯一入口
- [x] 项目级调用图重建、增量更新、Neo4j 清库使用同一互斥机制
- [x] 同一项目已有 `pending/running` 扫描时，清库接口返回冲突
- [x] 项目删除、`/api/cpg/flow/*`、`/api/taint/clear` 等图变更入口接入同一互斥机制
- [x] 增加并发互斥测试，验证同一项目的竞争变更会被拒绝

验收：同一项目同时触发重建、增量扫描、清库时，只有一个图变更操作执行，另一操作明确失败或排队。

### P1：启动去重安全性

- [x] 重复节点检测按 `projectId + id` 隔离
- [x] 删除重复节点前迁移其 `CALLS` 边到保留节点
- [x] 对旧版 logical ID 数据提供一次性迁移/报告
- [ ] 增加重复节点与重复边的集成测试

验收：重复节点清理后，调用链可达性不下降，跨项目节点不互相影响。

### P1：调用链查询确定性

- [x] sink 截断增加稳定排序
- [x] 路径返回增加稳定排序
- [x] API 明确返回 `truncated`、`sinkScanLimit` 和 `maxDepth`
- [ ] 对截断结果增加可重试/分页策略

验收：同一图、同一查询连续执行多次，返回链路顺序和内容稳定。

### P2：增量与 ID 一致性

- [x] 统一文件路径到 className 的映射规则
- [x] 覆盖内部类、匿名类、源码/字节码混编、包移动场景中的外层类归并规则
- [x] 方法详情查询的存储 ID 分支强制带 `projectId`
- [x] 清理带 `projectId` 的旧版 logical ID 节点和关系
- [ ] 对缺失 `projectId` 的旧版 logical ID 节点提供人工归属报告或离线处置脚本

验收：增量更新后，变更类、未变更类、删除类的调用链均符合预期。

### P2：失败恢复与可观测性

- [x] 记录当前图构建状态、buildId、开始时间和失败原因
- [x] 失败构建的残留节点可被同步回滚；健康检查可发现异常 pending 残留
- [x] `/api/neo4j/health` 增加当前项目图完整性检查入口
- [x] 健康检查返回节点数、边数、孤立节点数、pending 残留和最近一次构建状态

验收：Neo4j 短暂不可用后，系统可识别失败构建，不把半成品图标记为可复用。

## 开发顺序

1. 项目级图变更互斥
2. 启动去重安全性
3. 查询确定性与截断
4. 增量路径和旧版 ID
5. 失败恢复、监控和集成验证

## 每阶段验证

- Java 8 Maven 编译：已通过（2026-08-10，使用 `/Library/Java/JavaVirtualMachines/jdk-1.8.jdk/Contents/Home` 执行 `mvn -q -DskipTests compile`）
- 相关单元测试：已通过（2026-08-09，构建状态/健康检查/旧 ID 回归：`mvn -q -DforkCount=0 -Dtest=CallGraphBuildStateServiceTest,CallGraphCacheServiceTest,Neo4jGraphHealthServiceTest,Neo4jConstraintInitializerTest test`；同日旧 ID 与增量断链回归：`mvn -q -DforkCount=0 -Dtest=Neo4jConstraintInitializerTest,MethodNeo4jIdsTest,ProjectGraphMutationGuardTest,IncrementalArtifactSubsetBuilderTest,IncrementalImpactServiceTest test`；staging/查询隔离回归：`mvn -q -DforkCount=0 -Dtest=MethodCallGraphServiceTest,CallGraphParseServiceTest,Neo4jGraphHealthServiceTest,SastCallChainQueryServiceTest,ArtifactFindingCallGraphResolverTest test`）
- 相关单元测试：已通过（2026-08-10，pending 隔离/增量影响/诊断/调用链/健康检查：`mvn -q -DforkCount=0 -Dtest=IncrementalImpactServiceTest,SastChainDiagnosticsServiceTest,SastCallChainQueryServiceTest,ArtifactFindingCallGraphResolverTest,Neo4jGraphHealthServiceTest,MethodCallGraphServiceTest test`）
- Neo4j 集成测试（可用时启用）：已配置本机 Neo4j 后执行并发写入恢复验证（2026-08-10）
- `git diff --check`：已通过（2026-08-07，已检查本轮相关文件）
- 更新本文件中的待办状态和验证结果：已更新

## 仍需重点关注的断链点

- `/api/taint/analyze` 当前只更新单例内存分析状态，不直接写 Neo4j；若后续改为持久化路径，必须复用项目图变更互斥。
- `/api/cpg/flow/*` 已接入项目锁，但其历史 API 仍是同步直写，后续可迁移到标准扫描任务以统一进度与失败恢复。
- 当前互斥对同 JVM 是强保证；跨实例仅检查活动任务，仍需数据库租约或分布式锁消除检查与清理之间的竞态窗口。
- 带 `projectId` 的旧版 logical ID 节点会在启动期迁移；缺失 `projectId` 的历史节点仍无法安全推导归属，需要人工确认或离线脚本处置。
- staging 节点/边仍会短暂存入同一 Neo4j；核心查询已排除 `pendingGraphBuildNew=true`，但跨实例部署仍应补充数据库租约或分布式锁，并定期处置长期处于 `running` 的 pending 构建。
