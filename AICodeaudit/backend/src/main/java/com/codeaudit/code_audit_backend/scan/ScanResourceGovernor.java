package com.codeaudit.code_audit_backend.scan;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/**
 * 全局扫描阶段资源治理，避免多个项目同时扫描时把内部并行阶段叠加放大。
 */
@Component
@Slf4j
public class ScanResourceGovernor {

    public enum Stage {
        CALL_GRAPH,
        SAST,
        COMPONENT,
        ARTIFACT_DETECTOR
    }

    private final boolean enabled;
    private final long acquireTimeoutMs;
    private final Map<Stage, Semaphore> semaphores = new EnumMap<Stage, Semaphore>(Stage.class);
    private final Map<Stage, Integer> maxPermits = new EnumMap<Stage, Integer>(Stage.class);

    public ScanResourceGovernor(
            @Value("${scan.resource-governor.enabled:true}") boolean enabled,
            @Value("${scan.resource-governor.acquire-timeout-ms:5000}") long acquireTimeoutMs,
            @Value("${scan.resource-governor.callgraph-permits:2}") int callGraphPermits,
            @Value("${scan.resource-governor.sast-permits:4}") int sastPermits,
            @Value("${scan.resource-governor.component-permits:2}") int componentPermits,
            @Value("${scan.resource-governor.artifact-detector-permits:2}") int artifactDetectorPermits) {
        this.enabled = enabled;
        this.acquireTimeoutMs = Math.max(1L, acquireTimeoutMs);
        put(Stage.CALL_GRAPH, callGraphPermits);
        put(Stage.SAST, sastPermits);
        put(Stage.COMPONENT, componentPermits);
        put(Stage.ARTIFACT_DETECTOR, artifactDetectorPermits);
    }

    public ResourcePermit acquire(Stage stage, Long projectId, Long taskId) {
        if (!enabled) {
            return ResourcePermit.disabled();
        }
        Semaphore semaphore = semaphores.get(stage);
        if (semaphore == null) {
            return ResourcePermit.disabled();
        }
        try {
            boolean acquired = semaphore.tryAcquire(acquireTimeoutMs, TimeUnit.MILLISECONDS);
            if (!acquired) {
                throw new ScanResourceBusyException(
                        "扫描资源繁忙: stage=" + stage + ", taskId=" + taskId + ", projectId=" + projectId);
            }
            log.debug("[ScanResourceGovernor] acquired stage={} projectId={} taskId={} available={}/{}",
                    stage, projectId, taskId, semaphore.availablePermits(), maxPermits.get(stage));
            return new ResourcePermit(stage, semaphore, projectId, taskId);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new ScanResourceBusyException("等待扫描资源被中断: stage=" + stage, interrupted);
        }
    }

    public Map<String, Object> snapshot() {
        Map<String, Object> snapshot = new java.util.LinkedHashMap<String, Object>();
        snapshot.put("enabled", enabled);
        snapshot.put("acquireTimeoutMs", acquireTimeoutMs);
        for (Stage stage : Stage.values()) {
            Semaphore semaphore = semaphores.get(stage);
            Integer max = maxPermits.get(stage);
            if (semaphore != null && max != null) {
                snapshot.put(stage.name().toLowerCase() + "AvailablePermits", semaphore.availablePermits());
                snapshot.put(stage.name().toLowerCase() + "MaxPermits", max);
            }
        }
        return snapshot;
    }

    private void put(Stage stage, int permits) {
        int normalized = Math.max(1, permits);
        semaphores.put(stage, new Semaphore(normalized, true));
        maxPermits.put(stage, normalized);
    }

    public static final class ResourcePermit implements AutoCloseable {
        private final Stage stage;
        private final Semaphore semaphore;
        private final Long projectId;
        private final Long taskId;
        private boolean closed;

        private ResourcePermit(Stage stage, Semaphore semaphore, Long projectId, Long taskId) {
            this.stage = stage;
            this.semaphore = semaphore;
            this.projectId = projectId;
            this.taskId = taskId;
        }

        private static ResourcePermit disabled() {
            return new ResourcePermit(null, null, null, null);
        }

        @Override
        public void close() {
            if (closed) {
                return;
            }
            closed = true;
            if (semaphore != null) {
                semaphore.release();
                log.debug("[ScanResourceGovernor] released stage={} projectId={} taskId={}",
                        stage, projectId, taskId);
            }
        }
    }
}
