package com.codeaudit.code_audit_backend.analysis.node;

import com.codeaudit.code_audit_backend.component.ResolvedDependency;
import org.springframework.stereotype.Service;

import java.util.Collections;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Hands NODE_SAST worker lockfile deps to COMPONENT_SCAN without mixing engine codes.
 */
@Service
public class NodeLockfileHandoffService {

    private final ConcurrentHashMap<Long, List<ResolvedDependency>> byTaskId =
            new ConcurrentHashMap<Long, List<ResolvedDependency>>();

    public void remember(Long taskId, List<ResolvedDependency> dependencies) {
        if (taskId == null) {
            return;
        }
        if (dependencies == null || dependencies.isEmpty()) {
            byTaskId.remove(taskId);
            return;
        }
        byTaskId.put(taskId, dependencies);
    }

    public List<ResolvedDependency> take(Long taskId) {
        if (taskId == null) {
            return Collections.emptyList();
        }
        List<ResolvedDependency> deps = byTaskId.remove(taskId);
        return deps == null ? Collections.emptyList() : deps;
    }
}
