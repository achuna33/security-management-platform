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
    /** M6.3 三值对账：证据去重后实际行数 / verdict 闸门后的漏洞行数（persistedFindingCount=尝试数，三值口径见 TODO-101）。 */
    private int evidenceRowPersistedCount;
    private int vulnerabilityRowPersistedCount;
    private int failedFileCount;
    private int failedRuleCount;
    private int timedOutStageCount;
    private int truncatedResultCount;
    private int persistenceFailureCount;
    private Map<String, Object> stageMetrics;
}
