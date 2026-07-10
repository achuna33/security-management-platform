package com.codeaudit.code_audit_backend.scan;

import lombok.Builder;
import lombok.Value;

/**
 * 单次扫描任务执行上下文。
 */
@Value
@Builder
public class ScanExecutionContext {

    Long taskId;
    Long projectId;
    String revision;
    String engine;
    String fileUuid;
    String artifactFilename;
    boolean overwrite;
    boolean skipCallGraph;
    String triggerSource;
    ScanProgressReporter progressReporter;
    com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanPlan incrementalScanPlan;
    com.codeaudit.code_audit_backend.scan.incremental.ScanOptions scanOptions;

    public int projectIdAsInt() {
        return projectId.intValue();
    }

    public boolean isCodeQlEngine() {
        return engine != null && "CODEQL".equalsIgnoreCase(engine.trim());
    }

    public boolean isBuiltinEngine() {
        return !isCodeQlEngine();
    }
}
