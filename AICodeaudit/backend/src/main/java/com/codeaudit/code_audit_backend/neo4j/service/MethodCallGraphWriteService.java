package com.codeaudit.code_audit_backend.neo4j.service;

import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 调用图 Neo4j 写入（独立短事务）。
 * <p>
 * 方案 A：项目级串行分批 MERGE，避免多线程并发写同一 {@code Method.id}。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class MethodCallGraphWriteService {

    /** UNWIND 单批大小，避免超大事务 */
    public static final int BATCH_SIZE = 500;

    private final MethodRepository methodRepository;

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void mergeMethodNodes(List<Map<String, Object>> methodNodes) {
        if (methodNodes != null && !methodNodes.isEmpty()) {
            methodRepository.batchMergeMethodNodes(methodNodes);
        }
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void mergeCallRelationships(List<Map<String, Object>> relationships) {
        if (relationships != null && !relationships.isEmpty()) {
            methodRepository.batchMergeCallRelationships(relationships);
        }
    }

    /**
     * 兼容单文件直写（如 CPG 路径）。
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void mergeCallGraph(List<Map<String, Object>> methodNodes,
                               List<Map<String, Object>> relationships) {
        mergeMethodNodes(methodNodes);
        mergeCallRelationships(relationships);
    }

    /**
     * 方案 A Phase2b：先全量节点、再全量边，均按批串行写入。
     */
    public void mergeProjectCallGraphInBatches(List<Map<String, Object>> methodNodes,
                                               List<Map<String, Object>> relationships) {
        if (methodNodes != null && !methodNodes.isEmpty()) {
            int nodeBatches = batchCount(methodNodes.size());
            for (int i = 0; i < methodNodes.size(); i += BATCH_SIZE) {
                List<Map<String, Object>> chunk = slice(methodNodes, i, BATCH_SIZE);
                mergeMethodNodes(chunk);
                log.debug("[Phase2b] 节点批次 {}/{} 已写入 {} 条",
                        (i / BATCH_SIZE) + 1, nodeBatches, chunk.size());
            }
        }
        if (relationships != null && !relationships.isEmpty()) {
            int relBatches = batchCount(relationships.size());
            for (int i = 0; i < relationships.size(); i += BATCH_SIZE) {
                List<Map<String, Object>> chunk = slice(relationships, i, BATCH_SIZE);
                mergeCallRelationships(chunk);
                log.debug("[Phase2b] 边批次 {}/{} 已写入 {} 条",
                        (i / BATCH_SIZE) + 1, relBatches, chunk.size());
            }
        }
    }

    private static int batchCount(int size) {
        return (size + BATCH_SIZE - 1) / BATCH_SIZE;
    }

    private static List<Map<String, Object>> slice(List<Map<String, Object>> source,
                                                   int offset,
                                                   int batchSize) {
        int end = Math.min(offset + batchSize, source.size());
        return new ArrayList<Map<String, Object>>(source.subList(offset, end));
    }
}
