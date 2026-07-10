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

@Service
@RequiredArgsConstructor
@Slf4j
public class MethodCallGraphService {

    private static final int NEO4J_WRITE_MAX_ATTEMPTS = 2;
    private static final long NEO4J_WRITE_RETRY_DELAY_MS = 150L;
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
                String cn = entryName.replace(".java", "").replace('/', '.')
                        .replaceFirst("^BOOT-INF\\.classes\\.", "");
                prescanGen.preScanDeclarations(bytes, cn);
            } else if (entryName.endsWith(".class")) {
                String cn = entryName.replace(".class", "").replace('/', '.')
                        .replaceFirst("^BOOT-INF\\.classes\\.", "");
                prescanGen.preScanClassDeclarations(bytes, cn);
            }
        }
        log.info("[Phase 1] 预扫描完成，全局声明索引条目数: {}", prescanGen.getGlobalDeclarationIndex().size());
        return prescanGen.getGlobalDeclarationIndex();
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
                relationships.add(rel);
            }
        }

        if (printGraphLogEnabled) {
            logCallGraphDetail(className, projectId, callGraph);
        }

        List<Map<String, Object>> methodNodes = buildMethodNodeMaps(allMethodIds, projectId);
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
        if (projectId == null) {
            throw new CallGraphFileSaveException("project", null, "projectId 不能为空，无法写入调用图");
        }
        if (accumulator == null || accumulator.isEmpty()) {
            log.info("[Phase2b] projectId={} 无调用图数据，跳过写库", projectId);
            return;
        }

        List<Map<String, Object>> methodNodes = accumulator.getMethodNodesList();
        List<Map<String, Object>> relationships = accumulator.getRelationshipsList();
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
        int batchSize = MethodCallGraphWriteService.BATCH_SIZE;
        int totalBatches = (methodNodes.size() + batchSize - 1) / batchSize;
        for (int i = 0; i < methodNodes.size(); i += batchSize) {
            int end = Math.min(i + batchSize, methodNodes.size());
            List<Map<String, Object>> chunk = new ArrayList<Map<String, Object>>(
                    methodNodes.subList(i, end));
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
        int batchSize = MethodCallGraphWriteService.BATCH_SIZE;
        int totalBatches = (relationships.size() + batchSize - 1) / batchSize;
        for (int i = 0; i < relationships.size(); i += batchSize) {
            int end = Math.min(i + batchSize, relationships.size());
            List<Map<String, Object>> chunk = new ArrayList<Map<String, Object>>(
                    relationships.subList(i, end));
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
                if (attempt < NEO4J_WRITE_MAX_ATTEMPTS) {
                    log.warn("Neo4j {} 批次 {}/{} 写入失败，{}ms 后重试 ({}/{}): {}",
                            kind, batchNo, totalBatches, NEO4J_WRITE_RETRY_DELAY_MS,
                            attempt, NEO4J_WRITE_MAX_ATTEMPTS, e.getMessage());
                    sleepQuietly();
                }
            }
        }
        throw new CallGraphFileSaveException("project-" + projectId, projectId,
                "Neo4j " + kind + " 批次 " + batchNo + "/" + totalBatches
                        + " 写入失败（已重试 " + NEO4J_WRITE_MAX_ATTEMPTS + " 次）: "
                        + (lastFailure != null ? lastFailure.getMessage() : "unknown"),
                lastFailure);
    }

    private void persistCallGraphWithRetry(String className,
                                           Long projectId,
                                           List<Map<String, Object>> methodNodes,
                                           List<Map<String, Object>> relationships) {
        Exception lastFailure = null;
        for (int attempt = 1; attempt <= NEO4J_WRITE_MAX_ATTEMPTS; attempt++) {
            try {
                methodCallGraphWriteService.mergeCallGraph(methodNodes, relationships);
                return;
            } catch (Exception e) {
                lastFailure = e;
                if (attempt < NEO4J_WRITE_MAX_ATTEMPTS) {
                    log.warn("Neo4j 单文件写入失败，{}ms 后重试 ({}/{}): projectId={} class={} cause={}",
                            NEO4J_WRITE_RETRY_DELAY_MS, attempt, NEO4J_WRITE_MAX_ATTEMPTS,
                            projectId, className, e.getMessage());
                    sleepQuietly();
                }
            }
        }
        throw new CallGraphFileSaveException(className, projectId,
                "Neo4j 写入失败（已重试 " + NEO4J_WRITE_MAX_ATTEMPTS + " 次）: "
                        + (lastFailure != null ? lastFailure.getMessage() : "unknown"),
                lastFailure);
    }

    private static void sleepQuietly() {
        try {
            Thread.sleep(NEO4J_WRITE_RETRY_DELAY_MS);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            throw new CallGraphFileSaveException("interrupted", null, "写入被中断", ie);
        }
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
