package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import lombok.Data;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * 污点追踪引擎配置。
 *
 * <p>历史配置项 {@code audit.taint-tracking.version}（v1/v2 切换）已在引擎整合后移除：
 * V2 为唯一引擎。仅保留并行度配置。</p>
 */
@Slf4j
@Data
@Component
@ConfigurationProperties(prefix = "audit.taint-tracking")
public class TaintTrackingProperties {

    /** 并行追踪的调用链数上限（0/1=串行） */
    private int parallelism = 4;

    /** L4：压低日志只打一次，避免每条链重复输出。 */
    private volatile boolean clampLogged;

    public int resolvedParallelism() {
        int configured = parallelism > 0 ? parallelism : 1;
        int cores = Runtime.getRuntime().availableProcessors();
        int cap = Math.max(cores / 2, 1);
        int resolved = Math.max(1, Math.min(configured, cap));
        // L4 修复：配置被 cores/2 静默压低时打 info 日志，配置与行为可对照
        if (resolved != configured && !clampLogged) {
            clampLogged = true;
            log.info("污点追踪并行度被 CPU 上限压低：configured={} cores={} cap={} resolved={}",
                    configured, cores, cap, resolved);
        }
        return resolved;
    }
}
