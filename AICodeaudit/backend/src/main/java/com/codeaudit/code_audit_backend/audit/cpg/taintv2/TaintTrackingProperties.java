package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * 污点追踪引擎配置（方案 1 / 方案 2 切换）。
 */
@Data
@Component
@ConfigurationProperties(prefix = "audit.taint-tracking")
public class TaintTrackingProperties {

    /**
     * v1：原 StainTrackingEngine；v2：StainTrackingEngineV2（默认）。
     */
    private String version = "v2";

    /** 并行追踪的调用链数上限（0/1=串行） */
    private int parallelism = 4;

    public TaintTrackingVersion resolvedVersion() {
        String env = System.getenv("AUDIT_TAINT_TRACKING_VERSION");
        if (env != null && !env.trim().isEmpty()) {
            return TaintTrackingVersion.fromConfig(env);
        }
        return TaintTrackingVersion.fromConfig(version);
    }

    public int resolvedParallelism() {
        int configured = parallelism > 0 ? parallelism : 1;
        int cores = Runtime.getRuntime().availableProcessors();
        return Math.max(1, Math.min(configured, Math.max(cores / 2, 1)));
    }
}
