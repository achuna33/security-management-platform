package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphProjectAccumulator;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * 增量 MERGE 写库后，清理受影响类中不在新解析结果内的陈旧方法节点。
 */
public final class IncrementalCallGraphPruner {

    private IncrementalCallGraphPruner() {
    }

    public static int pruneStaleMethods(Long projectId,
                                        Set<String> classNames,
                                        CallGraphProjectAccumulator accumulator,
                                        MethodRepository methodRepository) {
        if (projectId == null || classNames == null || classNames.isEmpty() || accumulator == null) {
            return 0;
        }
        int pruned = 0;
        for (String className : classNames) {
            if (!StringUtils.hasText(className)) {
                continue;
            }
            Set<String> keepIds = accumulator.getMethodIdsForClassPrefix(className);
            List<String> existingIds = methodRepository.findMethodIdsByClassName(projectId, className);
            if (existingIds == null || existingIds.isEmpty()) {
                continue;
            }
            List<String> orphanIds = new ArrayList<String>();
            for (String existingId : existingIds) {
                if (!keepIds.contains(existingId)) {
                    orphanIds.add(existingId);
                }
            }
            if (!orphanIds.isEmpty()) {
                methodRepository.deleteMethodsByIds(projectId, orphanIds);
                pruned += orphanIds.size();
            }
        }
        return pruned;
    }
}
