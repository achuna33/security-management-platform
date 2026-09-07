package com.codeaudit.code_audit_backend.analysis;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;
import java.util.Map;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class AnalysisResult {
    private String analysisRunId;
    private AnalysisState state;
    private AnalysisCompleteness completeness;
    private String engine;
    private String analyzerVersion;
    /** 能力分级（GO-003）：随 Worker 结果透传，未声明时由引擎默认。 */
    private String analysisLevel;
    private String modelPackVersion;
    private String profile;
    private String requestedEngine;
    private String effectiveEngine;
    private String degradedReason;
    private List<UnifiedFinding> findings;
    private AnalysisMetrics metrics;
    private AnalysisArtifactRefs artifacts;
    private Map<String, Object> callGraph;
    private List<AnalysisWarning> warnings;
    private Map<Long, List<Map<String, Object>>> legacyRuleResults;

    public static AnalysisResult completed(String analysisRunId,
                                           String engine,
                                           String profile,
                                           Map<Long, List<Map<String, Object>>> legacyRuleResults,
                                           long elapsedMs) {
        return AnalysisResult.builder()
                .analysisRunId(analysisRunId)
                .state(AnalysisState.COMPLETED)
                .completeness(AnalysisCompleteness.COMPLETE)
                .engine(engine)
                .requestedEngine(engine)
                .effectiveEngine(engine)
                .profile(profile)
                .legacyRuleResults(legacyRuleResults)
                .metrics(AnalysisMetrics.builder()
                        .elapsedMs(elapsedMs)
                        .ruleGroupCount(legacyRuleResults != null ? legacyRuleResults.size() : 0)
                        .candidateFindingCount(countLegacyFindings(legacyRuleResults))
                        .persistedFindingCount(countLegacyFindings(legacyRuleResults))
                        .build())
                .build();
    }

    private static int countLegacyFindings(Map<Long, List<Map<String, Object>>> result) {
        if (result == null || result.isEmpty()) {
            return 0;
        }
        int total = 0;
        for (List<Map<String, Object>> group : result.values()) {
            if (group != null) {
                total += group.size();
            }
        }
        return total;
    }
}
