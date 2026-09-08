package com.codeaudit.code_audit_backend.analysis;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.Map;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class AnalysisMetrics {
    private long elapsedMs;
    private int ruleGroupCount;
    private int candidateFindingCount;
    private int persistedFindingCount;
    private int failedFileCount;
    private int failedRuleCount;
    private int timedOutStageCount;
    private int truncatedResultCount;
    private int persistenceFailureCount;
    private Map<String, Object> stageMetrics;
}
