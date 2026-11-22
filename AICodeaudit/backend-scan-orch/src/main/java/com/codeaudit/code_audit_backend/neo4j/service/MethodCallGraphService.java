package com.codeaudit.code_audit_backend.neo4j.service;

import com.codeaudit.code_audit_backend.neo4j.MethodLogicalIdParser;
import com.codeaudit.code_audit_backend.neo4j.MethodNeo4jIds;
import com.codeaudit.code_audit_backend.neo4j.entity.Method;
import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
import com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator;
import com.codeaudit.code_audit_backend.utils.callgraph.ReflectionCallGraphEnhancer;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ThreadLocalRandom;

@Service
@RequiredArgsConstructor
@Slf4j
public class MethodCallGraphService {

    static final int NEO4J_WRITE_MAX_ATTEMPTS = 4;
    private static final long NEO4J_WRITE_RETRY_BASE_DELAY_MS = 150L;
    private static final long NEO4J_WRITE_RETRY_MAX_DELAY_MS = 2000L;
    private static final long NEO4J_WRITE_RETRY_JITTER_MS = 75L;
    /** 图治理分批：每批处理量与最大轮次（5000 × 1000 = 500 万上限，防御性兜底）。 */
    private static final int GRAPH_BATCH_LIMIT = 5000;
    private static final int GRAPH_BATCH_MAX_ROUNDS = 1000;
    static final String REL_SOURCE_SOURCE = "SOURCE";
    static final String REL_SOURCE_BYTECODE = "BYTECODE";
    static final String REL_SOURCE_SYNTHETIC = "SYNTHETIC";

    private final MethodRepository methodRepository;
    private final MethodCallGraphWriteService methodCallGraphWriteService;

    /**
     * 【Phase 1】预扫描 JAR 中所有 .java / .class 文件的方法声明，构建全局声明索引。
     */
    public Map<String, String> preScanAllDeclarations(Map<String, byte[]> fileBytesMap) {
        MethodCallGraphGenerator prescanGen = new MethodCallGraphGenerator();
        for (Map.Entry<String, byte[]> e : fileBytesMap.entrySet()) {
            String entryName = e.getKey();
            byte[] bytes = e.getValue();
            if (entryName.endsWith(".java")) {
                String cn = stripPackagingClassPrefix(entryName.replace(".java", "").replace('/', '.'));
                prescanGen.preScanDeclarations(bytes, cn);
            } else if (entryName.endsWith(".class")) {
                String cn = stripPackagingClassPrefix(entryName.replace(".class", "").replace('/', '.'));
                prescanGen.preScanClassDeclarations(bytes, cn);
            }
        }
        // 通配符 import 的父接口/父类在首轮扫描时可能尚未登记；全部类型可见后只补
        // 类型关系，避免重扫方法声明造成临时签名与真实签名冲突。
        for (Map.Entry<String, byte[]> e : fileBytesMap.entrySet()) {
            String entryName = e.getKey();
            if (!entryName.endsWith(".java")) {
                continue;
            }
            String cn = stripPackagingClassPrefix(entryName.replace(".java", "").replace('/', '.'));
            prescanGen.preScanSourceTypeRelations(e.getValue(), cn);
        }
        // 第三遍：类型全可见后登记源码方法声明——buildJavaMethodKey 经 JvmMethodIds 的
        // 索引解析回调（跨文件未导入简名/嵌套类 $ 归一）依赖完整类型索引，单遍登记会
        // 因文件遍历顺序产出不稳定描述符（单一 id 构造路径迁移第 3 步）。
        for (Map.Entry<String, byte[]> e : fileBytesMap.entrySet()) {
            String entryName = e.getKey();
            if (!entryName.endsWith(".java")) {
                continue;
            }
            String cn = stripPackagingClassPrefix(entryName.replace(".java", "").replace('/', '.'));
            prescanGen.preScanSourceMethodDeclarations(e.getValue(), cn);
        }
        log.info("[Phase 1] 预扫描完成，全局声明索引条目数: {}", prescanGen.getGlobalDeclarationIndex().size());
        return prescanGen.getGlobalDeclarationIndex();
    }

    /**
     * TODO-177：剥除 Spring Boot fat jar（BOOT-INF.classes.）与传统 WAR（WEB-INF.classes.）
     * 的点分类名前缀，两者口径对齐（此前 WAR 点分形态漏剥会导致类名解析不一致）。
     */
    static String stripPackagingClassPrefix(String dottedClassName) {
        String name = dottedClassName.replaceFirst("^BOOT-INF\\.classes\\.", "");
        return name.replaceFirst("^WEB-INF\\.classes\\.", "");
    }

    // ════════════════════════════════════════════════════════════════════
    // 方案 A：Phase2a 仅解析 / Phase2b 串行写库
    // ════════════════════════════════════════════════════════════════════

    /**
     * Phase2a：解析单文件，不写 Neo4j。
     *
     * @return 空图返回 {@code null}；解析失败抛 {@link CallGraphFileSaveException}
     */
    public CallGraphFilePayload parseCallGraphFile(String entryName,
                                                   MethodCallGraphGenerator generator,
                                                   byte[] classBytes,
                                                   String className,
                                                   Long projectId,
                                                   boolean printGraphLogEnabled) {
        if (projectId == null) {
            throw new CallGraphFileSaveException(className, null,
                    "projectId 不能为空，无法解析调用图");
        }

        Map<String, Set<String>> callGraph;
        ReflectionCallGraphEnhancer.clearSyntheticEdgeReasons();
        try {
            callGraph = generator.analyzeFile(classBytes, className);
        } catch (Exception e) {
            throw new CallGraphFileSaveException(className, projectId,
                    "解析调用图失败: " + e.getMessage(), e);
        }

        if (callGraph == null || callGraph.isEmpty()) {
            log.debug("[CallGraph] 空图跳过 entry={} class={} projectId={}",
                    entryName, className, projectId);
            return null;
        }

        Set<String> allMethodIds = new HashSet<String>();
        List<Map<String, Object>> relationships = new ArrayList<Map<String, Object>>();
        Map<String, String> syntheticReasons =
                ReflectionCallGraphEnhancer.snapshotSyntheticEdgeReasons();
        Map<String, Map<String, Object>> bindingHints = generator.snapshotEdgeBindingHints();
        Map<String, Integer> edgeCallSites = generator.snapshotEdgeCallSites();

        for (Map.Entry<String, Set<String>> entry : callGraph.entrySet()) {
            String callerId = entry.getKey();
            if (!StringUtils.hasText(callerId)) {
                log.debug("Skip empty callerId in call graph for class {}", className);
                continue;
            }
            allMethodIds.add(callerId);

            for (String calleeId : entry.getValue()) {
                if (!StringUtils.hasText(calleeId)) {
                    continue;
                }
                allMethodIds.add(calleeId);

                Map<String, Object> rel = new HashMap<String, Object>();
                rel.put("callerId", MethodNeo4jIds.storageId(projectId, callerId));
                rel.put("calleeId", MethodNeo4jIds.storageId(projectId, calleeId));
                String syntheticReason = syntheticReasons.get(
                        ReflectionCallGraphEnhancer.syntheticEdgeKey(callerId, calleeId));
                if (StringUtils.hasText(syntheticReason)) {
                    rel.put("sources", Collections.singletonList(REL_SOURCE_SYNTHETIC));
                    rel.put("syntheticReason", syntheticReason);
                } else {
                    rel.put("sources", Collections.singletonList(resolveRelationshipSource(entryName)));
                }
                Integer callSiteLine = edgeCallSites.get(callerId + '\u0000' + calleeId);
                if (callSiteLine != null && callSiteLine > 0) {
                    rel.put("line", callSiteLine);
                }
                Map<String, Object> hint = bindingHints.get(callerId + '\u0000' + calleeId);
                if (hint != null) {
                    rel.putAll(hint);
                }
                relationships.add(rel);
            }
        }

        if (printGraphLogEnabled) {
            logCallGraphDetail(className, projectId, callGraph);
        }

        List<Map<String, Object>> methodNodes = buildMethodNodeMaps(allMethodIds, projectId);
        CallGraphWriteOrdering.sortMethodNodes(methodNodes);
        CallGraphWriteOrdering.sortRelationships(relationships);
        return new CallGraphFilePayload(entryName, className, methodNodes, relationships);
    }

    static String resolveRelationshipSource(String entryName) {
        if (entryName != null && entryName.endsWith(".class")) {
            if (isSyntheticClassEntry(entryName)) {
                return REL_SOURCE_SYNTHETIC;
            }
            return REL_SOURCE_BYTECODE;
        }
        return REL_SOURCE_SOURCE;
    }

    static boolean isSyntheticClassEntry(String entryName) {
        if (entryName == null) {
            return false;
        }
        return entryName.contains("$$Lambda$")
                || entryName.matches(".*\\$\\d+(\\$.*)?\\.class$");
    }

    /**
     * Phase2b：将聚合结果串行分批写入 Neo4j（单写者，消除并发 MERGE 竞争）。
     */
    public void persistProjectCallGraph(Long projectId, CallGraphProjectAccumulator accumulator) {
        persistProjectCallGraph(projectId, accumulator, null);
    }

    /**
     * @param writeProgress 可选；{@code doneBatches/totalBatches} 用于上报写库进度
     */
    public void persistProjectCallGraph(Long projectId,
                                        CallGraphProjectAccumulator accumulator,
                                        WriteProgress writeProgress) {
        persistProjectCallGraph(projectId, accumulator, writeProgress, null);
    }

    public void persistProjectCallGraph(Long projectId,
                                        CallGraphProjectAccumulator accumulator,
                                        WriteProgress writeProgress,
                                        String graphBuildId) {
        if (projectId == null) {
            throw new CallGraphFileSaveException("project", null, "projectId 不能为空，无法写入调用图");
        }
        if (accumulator == null || accumulator.isEmpty()) {
            log.info("[Phase2b] projectId={} 无调用图数据，跳过写库", projectId);
            return;
        }

        List<Map<String, Object>> methodNodes = withPendingGraphBuildId(
                accumulator.getMethodNodesList(), graphBuildId);
        List<Map<String, Object>> relationships = withPendingGraphBuildId(
                accumulator.getRelationshipsList(), graphBuildId);
        log.info("[Phase2b] 开始串行写入 Neo4j: projectId={} 去重后 {} 节点, {} 边",
                projectId, methodNodes.size(), relationships.size());

        int batchSize = MethodCallGraphWriteService.BATCH_SIZE;
        int nodeBatches = methodNodes.isEmpty() ? 0 : (methodNodes.size() + batchSize - 1) / batchSize;
        int relBatches = relationships.isEmpty() ? 0 : (relationships.size() + batchSize - 1) / batchSize;
        int totalBatches = nodeBatches + relBatches;
        WriteProgressTracker tracker = new WriteProgressTracker(writeProgress, totalBatches);

        persistNodeBatchesWithRetry(projectId, methodNodes, tracker);
        persistRelationshipBatchesWithRetry(projectId, relationships, tracker);

        log.info("[Phase2b] 写库完成: projectId={} 节点={}, 边={}",
                projectId, methodNodes.size(), relationships.size());
    }

    /**
     * 增量 PHP 子图替换。
     *
     * <p>受影响文件的旧方法节点以 DETACH DELETE 原子移除，随后仅 MERGE
     * Worker 回传的受影响方法、边界端点和新 CALLS 边。该方法不调用全量
     * graphBuild cleanup，因此不会误删项目中未受影响的其余图。
     */
    @Transactional
    public void replaceProjectCallGraphFiles(Long projectId,
                                             List<String> affectedFiles,
                                             CallGraphProjectAccumulator accumulator,
                                             String graphBuildId) {
        if (projectId == null || affectedFiles == null || affectedFiles.isEmpty()) {
            return;
        }
        List<String> files = new ArrayList<String>();
        for (String file : affectedFiles) {
            if (StringUtils.hasText(file)) {
                files.add(file.replace('\\', '/'));
            }
        }
        if (files.isEmpty()) {
            return;
        }
        // 先删除受影响文件参与的全部 CALLS 边，再删节点。
        // 这样跨文件旧边不会因边界端点仍被保留而残留。
        methodRepository.deleteCallRelationshipsByFiles(projectId, files);
        methodRepository.deleteMethodsByFiles(projectId, files);
        if (accumulator == null || accumulator.isEmpty()) {
            log.info("[PHP_SAST] 增量调用图仅删除旧文件 projectId={} files={}", projectId, files.size());
            return;
        }
        List<Map<String, Object>> methodNodes = withGraphBuildId(
                accumulator.getMethodNodesList(), graphBuildId);
        List<Map<String, Object>> relationships = withGraphBuildId(
                accumulator.getRelationshipsList(), graphBuildId);
        persistNodeBatchesWithRetry(projectId, methodNodes, null);
        persistRelationshipBatchesWithRetry(projectId, relationships, null);
        log.info("[PHP_SAST] 增量调用图替换完成 projectId={} files={} nodes={} edges={} graphBuildId={}",
                projectId, files.size(), methodNodes.size(), relationships.size(), graphBuildId);
    }

    /**
     * 旧调用图清理：promote 本代 pending 数据（边→节点），再删除旧代 stale 数据（边→节点）。
     *
     * <p>四步均走分批循环、每批独立事务——单事务在数十万节点/边量级（如 GeoServer
     * 77k 方法/148k 边）会撞 dbms.memory.transaction.total.max（与回滚路径同根因，
     * 回滚已先行改造，此处对齐）。批间失败会留下部分提升/删除，但语义幂等：未提升
     * 完的 pending 数据在下轮构建按 stale 删除收敛，不影响下次构建正确性。</p>
     */
    public void cleanupProjectGraphBuild(Long projectId, String graphBuildId) {
        if (projectId == null || !StringUtils.hasText(graphBuildId)) {
            return;
        }
        try {
            long promotedRels = runInBatches("旧调用图提升边", () ->
                    methodRepository.promotePendingCallRelationshipsForGraphBuildBatch(
                            projectId, graphBuildId, GRAPH_BATCH_LIMIT));
            long promotedNodes = runInBatches("旧调用图提升节点", () ->
                    methodRepository.promotePendingMethodNodesForGraphBuildBatch(
                            projectId, graphBuildId, GRAPH_BATCH_LIMIT));
            long staleRels = runInBatches("旧调用图删除旧边", () ->
                    methodRepository.deleteStaleCallRelationshipsForGraphBuildBatch(
                            projectId, graphBuildId, GRAPH_BATCH_LIMIT));
            long staleNodes = runInBatches("旧调用图删除旧节点", () ->
                    methodRepository.deleteStaleMethodNodesForGraphBuildBatch(
                            projectId, graphBuildId, GRAPH_BATCH_LIMIT));
            log.info("[Phase2b] 旧调用图清理完成: projectId={} graphBuildId={} promotedRels={} "
                            + "promotedNodes={} staleRels={} staleNodes={}",
                    projectId, graphBuildId, promotedRels, promotedNodes, staleRels, staleNodes);
        } catch (Exception e) {
            throw new CallGraphFileSaveException(
                    "project-" + projectId,
                    projectId,
                    "Neo4j 旧调用图清理失败: " + failureMessage(e),
                    e);
        }
    }

    /**
     * 失败构建回滚：删除本代 pending 新建数据并清存量节点的 pending 标记。
     *
     * <p>边与节点的删除走分批循环、每批独立事务——单事务全量删除在数十万边量级
     * 会撞 dbms.memory.transaction.total.max（正是当初构建失败的同一根因，回滚
     * 不能重蹈）。批间失败会留下部分删除，但回滚幂等，下轮图治理清扫继续收敛。
     * 末尾的 pending 属性清理只动存量节点标记，量小，维持单事务。</p>
     */
    public void rollbackProjectGraphBuild(Long projectId, String graphBuildId) {
        if (projectId == null || !StringUtils.hasText(graphBuildId)) {
            return;
        }
        try {
            long deletedRels = runInBatches("失败构建回滚删边", () ->
                    methodRepository.deleteNewPendingCallRelationshipsForGraphBuildBatch(
                            projectId, graphBuildId, GRAPH_BATCH_LIMIT));
            long deletedNodes = runInBatches("失败构建回滚删节点", () ->
                    methodRepository.deleteNewPendingMethodNodesForGraphBuildBatch(
                            projectId, graphBuildId, GRAPH_BATCH_LIMIT));
            methodRepository.clearPendingCallBuildForProject(projectId, graphBuildId);
            methodRepository.clearPendingMethodBuildForProject(projectId, graphBuildId);
            log.info("[Phase2b] 失败调用图回滚完成: projectId={} graphBuildId={} rels={} nodes={}",
                    projectId, graphBuildId, deletedRels, deletedNodes);
        } catch (Exception e) {
            throw new CallGraphFileSaveException(
                    "project-" + projectId,
                    projectId,
                    "Neo4j 失败调用图回滚失败: " + failureMessage(e),
                    e);
        }
    }

    /** 单批 Neo4j 图治理操作（批上限由 GRAPH_BATCH_LIMIT 约定）：返回本批处理行数。 */
    private interface GraphBatchOperation {
        long run();
    }

    /**
     * 分批执行图治理操作，每批独立事务（repository 查询方法默认事务保证），
     * 循环直至本批返回值小于批上限。达到轮次上限未处理净时仅告警——操作幂等，
     * 下轮图治理清扫继续收敛。
     */
    private long runInBatches(String operation, GraphBatchOperation op) {
        long total = 0L;
        for (int round = 0; round < GRAPH_BATCH_MAX_ROUNDS; round++) {
            long changed = op.run();
            total += changed;
            if (changed < GRAPH_BATCH_LIMIT) {
                return total;
            }
        }
        log.warn("[Phase2b] {} 分批达到轮次上限，未处理净（下轮图治理继续收敛）", operation);
        return total;
    }

    private static List<Map<String, Object>> withPendingGraphBuildId(List<Map<String, Object>> rows,
                                                                      String graphBuildId) {
        if (!StringUtils.hasText(graphBuildId) || rows == null || rows.isEmpty()) {
            return rows != null ? rows : Collections.<Map<String, Object>>emptyList();
        }
        List<Map<String, Object>> enriched = new ArrayList<Map<String, Object>>(rows.size());
        for (Map<String, Object> row : rows) {
            if (row == null) {
                continue;
            }
            Map<String, Object> copy = new HashMap<String, Object>(row);
            copy.put("pendingGraphBuildId", graphBuildId);
            enriched.add(copy);
        }
        return enriched;
    }

    private static List<Map<String, Object>> withGraphBuildId(List<Map<String, Object>> rows,
                                                               String graphBuildId) {
        if (!StringUtils.hasText(graphBuildId) || rows == null || rows.isEmpty()) {
            return rows != null ? rows : Collections.<Map<String, Object>>emptyList();
        }
        List<Map<String, Object>> enriched = new ArrayList<Map<String, Object>>(rows.size());
        for (Map<String, Object> row : rows) {
            if (row == null) {
                continue;
            }
            Map<String, Object> copy = new HashMap<String, Object>(row);
            copy.put("graphBuildId", graphBuildId);
            enriched.add(copy);
        }
        return enriched;
    }

    /** Neo4j 写库批次进度（doneBatches 从 1 递增到 totalBatches） */
    public interface WriteProgress {
        void onBatch(int doneBatches, int totalBatches, String detail);
    }

    private static final class WriteProgressTracker {
        private final WriteProgress progress;
        private final int totalBatches;
        private int doneBatches;

        WriteProgressTracker(WriteProgress progress, int totalBatches) {
            this.progress = progress;
            this.totalBatches = Math.max(0, totalBatches);
        }

        void step(String detail) {
            if (progress == null || totalBatches <= 0) {
                return;
            }
            doneBatches++;
            progress.onBatch(doneBatches, totalBatches, detail);
        }
    }

    /**
     * 单文件路径（CPG 等）：解析 + 立即写库，保持向后兼容。
     */
    public void saveMethodCallGraph(MethodCallGraphGenerator generator, byte[] classBytes,
                                    String className, Long projectId) {
        saveMethodCallGraph(generator, classBytes, className, projectId, false);
    }

    public void saveMethodCallGraph(MethodCallGraphGenerator generator, byte[] classBytes,
                                    String className, Long projectId, boolean printGraphLogEnabled) {
        CallGraphFilePayload payload = parseCallGraphFile(
                className, generator, classBytes, className, projectId, printGraphLogEnabled);
        if (payload == null) {
            return;
        }
        persistCallGraphWithRetry(className, projectId,
                payload.getMethodNodes(), payload.getRelationships());
    }

    private void persistNodeBatchesWithRetry(Long projectId,
                                           List<Map<String, Object>> methodNodes,
                                           WriteProgressTracker tracker) {
        if (methodNodes.isEmpty()) {
            return;
        }
        List<Map<String, Object>> orderedNodes = CallGraphWriteOrdering.sortedMethodNodes(methodNodes);
        int batchSize = MethodCallGraphWriteService.BATCH_SIZE;
        int totalBatches = (orderedNodes.size() + batchSize - 1) / batchSize;
        for (int i = 0; i < orderedNodes.size(); i += batchSize) {
            int end = Math.min(i + batchSize, orderedNodes.size());
            List<Map<String, Object>> chunk = new ArrayList<Map<String, Object>>(
                    orderedNodes.subList(i, end));
            int batchNo = (i / batchSize) + 1;
            persistChunkWithRetry(projectId, "nodes", batchNo, totalBatches, chunk, true);
            if (tracker != null) {
                tracker.step("Neo4j 写库：节点批次 " + batchNo + "/" + totalBatches);
            }
        }
    }

    private void persistRelationshipBatchesWithRetry(Long projectId,
                                                     List<Map<String, Object>> relationships,
                                                     WriteProgressTracker tracker) {
        if (relationships.isEmpty()) {
            return;
        }
        List<Map<String, Object>> orderedRelationships =
                CallGraphWriteOrdering.sortedRelationships(relationships);
        int batchSize = MethodCallGraphWriteService.BATCH_SIZE;
        int totalBatches = (orderedRelationships.size() + batchSize - 1) / batchSize;
        for (int i = 0; i < orderedRelationships.size(); i += batchSize) {
            int end = Math.min(i + batchSize, orderedRelationships.size());
            List<Map<String, Object>> chunk = new ArrayList<Map<String, Object>>(
                    orderedRelationships.subList(i, end));
            int batchNo = (i / batchSize) + 1;
            persistChunkWithRetry(projectId, "relationships", batchNo, totalBatches, chunk, false);
            if (tracker != null) {
                tracker.step("Neo4j 写库：边批次 " + batchNo + "/" + totalBatches);
            }
        }
    }

    private void persistChunkWithRetry(Long projectId,
                                       String kind,
                                       int batchNo,
                                       int totalBatches,
                                       List<Map<String, Object>> chunk,
                                       boolean nodes) {
        Exception lastFailure = null;
        for (int attempt = 1; attempt <= NEO4J_WRITE_MAX_ATTEMPTS; attempt++) {
            try {
                if (nodes) {
                    methodCallGraphWriteService.mergeMethodNodes(chunk);
                } else {
                    methodCallGraphWriteService.mergeCallRelationships(chunk);
                }
                if (attempt > 1) {
                    log.info("[Phase2b] Neo4j {} 批次 {}/{} 重试成功 projectId={} size={}",
                            kind, batchNo, totalBatches, projectId, chunk.size());
                } else {
                    log.debug("[Phase2b] Neo4j {} 批次 {}/{} 写入成功 projectId={} size={}",
                            kind, batchNo, totalBatches, projectId, chunk.size());
                }
                return;
            } catch (Exception e) {
                lastFailure = e;
                if (Neo4jFailureClassifier.isAuthenticationFailure(e)) {
                    throw new CallGraphFileSaveException("project-" + projectId, projectId,
                            Neo4jFailureClassifier.buildAuthenticationFailureMessage(), e);
                }
                if (!Neo4jFailureClassifier.isTransientFailure(e)) {
                    throw new CallGraphFileSaveException("project-" + projectId, projectId,
                            "Neo4j " + kind + " 批次 " + batchNo + "/" + totalBatches
                                    + " 写入失败（非瞬态错误，不重试）: " + failureMessage(e),
                            e);
                }
                if (attempt < NEO4J_WRITE_MAX_ATTEMPTS) {
                    long delayMs = computeNeo4jRetryDelayMillis(attempt);
                    log.warn("Neo4j {} 批次 {}/{} 瞬态写入失败，{}ms 后重试 ({}/{}): {}",
                            kind, batchNo, totalBatches, delayMs,
                            attempt, NEO4J_WRITE_MAX_ATTEMPTS, failureMessage(e));
                    sleepBeforeRetry(projectId,
                            kind + " 批次 " + batchNo + "/" + totalBatches,
                            delayMs);
                }
            }
        }
        throw new CallGraphFileSaveException("project-" + projectId, projectId,
                "Neo4j " + kind + " 批次 " + batchNo + "/" + totalBatches
                        + " 写入失败（瞬态错误重试耗尽，已尝试 "
                        + NEO4J_WRITE_MAX_ATTEMPTS + " 次）: "
                        + (lastFailure != null ? failureMessage(lastFailure) : "unknown"),
                lastFailure);
    }

    private void persistCallGraphWithRetry(String className,
                                           Long projectId,
                                           List<Map<String, Object>> methodNodes,
                                           List<Map<String, Object>> relationships) {
        Exception lastFailure = null;
        List<Map<String, Object>> orderedNodes = CallGraphWriteOrdering.sortedMethodNodes(methodNodes);
        List<Map<String, Object>> orderedRelationships =
                CallGraphWriteOrdering.sortedRelationships(relationships);
        for (int attempt = 1; attempt <= NEO4J_WRITE_MAX_ATTEMPTS; attempt++) {
            try {
                methodCallGraphWriteService.mergeCallGraph(orderedNodes, orderedRelationships);
                return;
            } catch (Exception e) {
                lastFailure = e;
                if (Neo4jFailureClassifier.isAuthenticationFailure(e)) {
                    throw new CallGraphFileSaveException(className, projectId,
                            Neo4jFailureClassifier.buildAuthenticationFailureMessage(), e);
                }
                if (!Neo4jFailureClassifier.isTransientFailure(e)) {
                    throw new CallGraphFileSaveException(className, projectId,
                            "Neo4j 单文件写入失败（非瞬态错误，不重试）: "
                                    + failureMessage(e), e);
                }
                if (attempt < NEO4J_WRITE_MAX_ATTEMPTS) {
                    long delayMs = computeNeo4jRetryDelayMillis(attempt);
                    log.warn("Neo4j 单文件瞬态写入失败，{}ms 后重试 ({}/{}): projectId={} class={} cause={}",
                            delayMs, attempt, NEO4J_WRITE_MAX_ATTEMPTS,
                            projectId, className, failureMessage(e));
                    sleepBeforeRetry(projectId, "单文件 " + className, delayMs);
                }
            }
        }
        throw new CallGraphFileSaveException(className, projectId,
                "Neo4j 写入失败（瞬态错误重试耗尽，已尝试 "
                        + NEO4J_WRITE_MAX_ATTEMPTS + " 次）: "
                        + (lastFailure != null ? failureMessage(lastFailure) : "unknown"),
                lastFailure);
    }

    static long computeNeo4jRetryDelayMillis(int attempt) {
        int boundedAttempt = Math.max(1, attempt);
        long delay = NEO4J_WRITE_RETRY_BASE_DELAY_MS;
        for (int i = 1; i < boundedAttempt; i++) {
            if (delay >= NEO4J_WRITE_RETRY_MAX_DELAY_MS / 2L) {
                delay = NEO4J_WRITE_RETRY_MAX_DELAY_MS;
                break;
            }
            delay = Math.min(NEO4J_WRITE_RETRY_MAX_DELAY_MS, delay * 2L);
        }
        return delay + ThreadLocalRandom.current().nextLong(NEO4J_WRITE_RETRY_JITTER_MS + 1L);
    }

    void sleepBeforeRetry(Long projectId, String context, long delayMs) {
        try {
            Thread.sleep(delayMs);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            throw new CallGraphFileSaveException("project-" + projectId, projectId,
                    "Neo4j " + context + " 重试等待被中断", ie);
        }
    }

    private static String failureMessage(Exception failure) {
        if (failure == null) {
            return "unknown";
        }
        return failure.getMessage() != null ? failure.getMessage() : failure.getClass().getName();
    }

    private List<Map<String, Object>> buildMethodNodeMaps(Set<String> allMethodIds, Long projectId) {
        List<Map<String, Object>> methodNodes = new ArrayList<Map<String, Object>>(allMethodIds.size());
        for (String methodId : allMethodIds) {
            Method m = createMethodFromId(methodId, projectId);
            Map<String, Object> node = new HashMap<String, Object>();
            node.put("id", m.getId());
            node.put("logicalId", m.getLogicalId());
            node.put("name", m.getName());
            node.put("className", m.getClassName());
            node.put("signature", m.getSignature());
            node.put("projectId", m.getProjectId());
            methodNodes.add(node);
        }
        return methodNodes;
    }

    private static void logCallGraphDetail(String className, Long projectId,
                                         Map<String, Set<String>> callGraph) {
        int edgeCount = 0;
        for (Set<String> callees : callGraph.values()) {
            edgeCount += callees.size();
        }
        log.debug("[CALL_GRAPH] projectId={} class={} methods={} edges={}",
                projectId, className, callGraph.size(), edgeCount);
    }

    private Method createMethodFromId(String methodId, Long projectId) {
        String logicalId = MethodNeo4jIds.isStorageForm(methodId)
                ? MethodNeo4jIds.logicalIdFromStorageId(methodId)
                : methodId;
        MethodLogicalIdParser.ParsedMethodKey key = MethodLogicalIdParser.parse(logicalId);
        return new Method(logicalId, key.getMethodName(), key.getClassName(),
                key.getSignature(), projectId);
    }

    public Iterable<Method> getMethodCallGraphByProjectId(Long projectId) {
        return methodRepository.findByProjectId(projectId);
    }

    @Transactional
    public void deleteMethodCallGraphByProjectId(Long projectId) {
        methodRepository.deleteByProjectId(projectId);
    }

    @Transactional
    public void deleteAllMethodCallGraphs() {
        methodRepository.deleteAll();
    }

    public Method getMethodWithCalledMethods(String methodId, Long projectId) {
        return methodRepository.findMethodWithCalledMethods(methodId, projectId);
    }

    public void printCallGraphForClass(Long projectId, String className) {
        try {
            List<Map<String, Object>> rels =
                    methodRepository.findCallRelationsByClassName(projectId, className);
            log.info("=== [调用关系] projectId={} className={} 共 {} 条 ===",
                    projectId, className, rels.size());
            for (Map<String, Object> rel : rels) {
                log.info("  {} --> {}", rel.get("callerId"), rel.get("calleeId"));
            }
            log.info("=== [调用关系结束] ===");
        } catch (Exception e) {
            log.warn("打印调用关系失败 className={}: {}", className, e.getMessage());
        }
    }
}
