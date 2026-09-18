package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanPlan;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.codeaudit.code_audit_backend.scan.incremental.ScanScopeSnapshot;
import lombok.Builder;
import lombok.Value;

/**
 * 单次扫描任务执行上下文。
 */
@Value
@Builder(toBuilder = true)
public class ScanExecutionContext {

    Long taskId;
    Long projectId;
    String revision;
    String engine;
    String fileUuid;
    String artifactFilename;
    String artifactPath;
    String artifactSha256;
    Long artifactSize;
    String language;
    Integer timeoutSeconds;
    boolean overwrite;
    boolean skipCallGraph;
    String triggerSource;
    ScanProgressReporter progressReporter;
    IncrementalScanPlan incrementalScanPlan;
    ScanOptions scanOptions;
    ScanScopeSnapshot scanScopeSnapshot;

    public int projectIdAsInt() {
        return projectId.intValue();
    }

    public boolean isCodeQlEngine() {
        return AnalysisEngineCodes.isCodeQl(engine);
    }

    public boolean isBuiltinEngine() {
        return AnalysisEngineCodes.isInternalFast(engine);
    }

    public boolean isJavaDeepEngine() {
        return AnalysisEngineCodes.isJavaDeep(engine);
    }

    public boolean isGoDeepEngine() {
        return AnalysisEngineCodes.isGoDeep(engine);
    }

    public boolean isPhpSastEngine() {
        return AnalysisEngineCodes.isPhpSast(engine);
    }

    public boolean isAiMemEngine() {
        return AnalysisEngineCodes.isAiMem(engine);
    }
}
