package com.codeaudit.code_audit_backend.analysis;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonIgnore;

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
    /** AI 技能审计的机器可读覆盖摘要；用于 Web 展示未读/部分覆盖债务。 */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    private Map<String, Object> auditSummary;
    private List<UnifiedFinding> findings;
    private AnalysisMetrics metrics;
    private AnalysisArtifactRefs artifacts;
    private Map<String, Object> callGraph;
    @JsonInclude(JsonInclude.Include.NON_NULL)
    private Map<String, Object> businessRelationFacts;
    private List<AnalysisWarning> warnings;
    private Map<Long, List<Map<String, Object>>> legacyRuleResults;

    /**
     * TODO-249：CPG 污点通道的保留行索引（同任务 sink → 已落漏洞行的链）。主引擎把它显式带给
     * 后续的附加检测器阶段做跨通道折叠；只在进程内传递，不序列化、不参与 equals。
     */
    @JsonIgnore
    @lombok.EqualsAndHashCode.Exclude
    private transient SastSinkDedupGate.RetainedIndex sinkRetainedIndex;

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
