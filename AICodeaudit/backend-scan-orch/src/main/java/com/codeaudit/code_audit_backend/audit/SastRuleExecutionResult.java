package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.analysis.AnalysisCompleteness;
import com.codeaudit.code_audit_backend.analysis.AnalysisWarning;
import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.SastSinkDedupGate;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.entity.SastRule;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Default-engine result plus the exact rule selection used by the run.
 */
public final class SastRuleExecutionResult {

    private final Map<Long, List<Map<String, Object>>> ruleResults;
    private final Map<String, Object> stageMetrics;
    private final AnalysisCompleteness completeness;
    private final List<AnalysisWarning> warnings;
    private final List<UnifiedFinding> findings;
    private final int candidateFindingCount;
    private final int persistedFindingCount;
    private final int failedRuleCount;
    private final int timedOutStageCount;
    private final int persistenceFailureCount;
    private final int truncatedResultCount;
    /** TODO-249：CPG 通道保留行索引，供后续附加检测器阶段做跨通道折叠；未启用时为空索引。 */
    private final SastSinkDedupGate.RetainedIndex sinkRetainedIndex;

    private SastRuleExecutionResult(Map<Long, List<Map<String, Object>>> ruleResults,
                                    Map<String, Object> stageMetrics,
                                    AnalysisCompleteness completeness,
                                    List<AnalysisWarning> warnings,
                                    List<UnifiedFinding> findings,
                                    int candidateFindingCount,
                                    int persistedFindingCount,
                                    int failedRuleCount,
                                    int timedOutStageCount,
                                    int persistenceFailureCount,
                                    int truncatedResultCount) {
        this(ruleResults, stageMetrics, completeness, warnings, findings, candidateFindingCount,
                persistedFindingCount, failedRuleCount, timedOutStageCount, persistenceFailureCount,
                truncatedResultCount,
                SastSinkDedupGate.RetainedIndex.empty());
    }

    private SastRuleExecutionResult(Map<Long, List<Map<String, Object>>> ruleResults,
                                    Map<String, Object> stageMetrics,
                                    AnalysisCompleteness completeness,
                                    List<AnalysisWarning> warnings,
                                    List<UnifiedFinding> findings,
                                    int candidateFindingCount,
                                    int persistedFindingCount,
                                    int failedRuleCount,
                                    int timedOutStageCount,
                                    int persistenceFailureCount,
                                    int truncatedResultCount,
                                    SastSinkDedupGate.RetainedIndex
                                            sinkRetainedIndex) {
        this.ruleResults = ruleResults;
        this.stageMetrics = stageMetrics;
        this.completeness = completeness;
        this.warnings = warnings;
        this.findings = findings;
        this.candidateFindingCount = candidateFindingCount;
        this.persistedFindingCount = persistedFindingCount;
        this.failedRuleCount = failedRuleCount;
        this.timedOutStageCount = timedOutStageCount;
        this.persistenceFailureCount = persistenceFailureCount;
        this.truncatedResultCount = truncatedResultCount;
        this.sinkRetainedIndex = sinkRetainedIndex != null
                ? sinkRetainedIndex : SastSinkDedupGate.RetainedIndex.empty();
    }

    public static SastRuleExecutionResult of(String projectLanguage,
                                             List<SastRule> selectedRules,
                                             int executedRuleCount,
                                             Map<Long, List<Map<String, Object>>> ruleResults) {
        int candidateCount = countFindings(ruleResults);
        return detailed(projectLanguage, selectedRules, executedRuleCount, ruleResults,
                candidateCount, 0, 0, 0, 0, 0, Collections.<AnalysisWarning>emptyList());
    }

    public static SastRuleExecutionResult detailed(String projectLanguage,
                                                   List<SastRule> selectedRules,
                                                   int executedRuleCount,
                                                   Map<Long, List<Map<String, Object>>> ruleResults,
                                                   int persistedFindingCount,
                                                   int failedRuleCount,
                                                   int timedOutStageCount,
                                                   int taintTrackingFailureCount,
                                                   int persistenceFailureCount,
                                                   int truncatedResultCount,
                                                   List<AnalysisWarning> warnings) {
        return detailed(projectLanguage, selectedRules, executedRuleCount, ruleResults,
                persistedFindingCount, failedRuleCount, timedOutStageCount,
                taintTrackingFailureCount, persistenceFailureCount, truncatedResultCount,
                warnings, Collections.<UnifiedFinding>emptyList(), 0, 0, null);
    }

    public static SastRuleExecutionResult detailed(String projectLanguage,
                                                   List<SastRule> selectedRules,
                                                   int executedRuleCount,
                                                   Map<Long, List<Map<String, Object>>> ruleResults,
                                                   int persistedFindingCount,
                                                   int failedRuleCount,
                                                   int timedOutStageCount,
                                                   int taintTrackingFailureCount,
                                                   int persistenceFailureCount,
                                                   int truncatedResultCount,
                                                   List<AnalysisWarning> warnings,
                                                   Map<String, Object> extraStageMetrics) {
        return detailed(projectLanguage, selectedRules, executedRuleCount, ruleResults,
                persistedFindingCount, failedRuleCount, timedOutStageCount,
                taintTrackingFailureCount, persistenceFailureCount, truncatedResultCount,
                warnings, Collections.<UnifiedFinding>emptyList(), 0, 0, extraStageMetrics);
    }

    public static SastRuleExecutionResult detailed(String projectLanguage,
                                                   List<SastRule> selectedRules,
                                                   int executedRuleCount,
                                                   Map<Long, List<Map<String, Object>>> ruleResults,
                                                   int persistedFindingCount,
                                                   int failedRuleCount,
                                                   int timedOutStageCount,
                                                   int taintTrackingFailureCount,
                                                   int persistenceFailureCount,
                                                   int truncatedResultCount,
                                                   List<AnalysisWarning> warnings,
                                                   List<UnifiedFinding> findings,
                                                   int persistedEvidenceCount,
                                                   int deduplicatedFindingCount) {
        return detailed(projectLanguage, selectedRules, executedRuleCount, ruleResults,
                persistedFindingCount, failedRuleCount, timedOutStageCount,
                taintTrackingFailureCount, persistenceFailureCount, truncatedResultCount,
                warnings, findings, persistedEvidenceCount, deduplicatedFindingCount, null);
    }

    public static SastRuleExecutionResult detailed(String projectLanguage,
                                                   List<SastRule> selectedRules,
                                                   int executedRuleCount,
                                                   Map<Long, List<Map<String, Object>>> ruleResults,
                                                   int persistedFindingCount,
                                                   int failedRuleCount,
                                                   int timedOutStageCount,
                                                   int taintTrackingFailureCount,
                                                   int persistenceFailureCount,
                                                   int truncatedResultCount,
                                                   List<AnalysisWarning> warnings,
                                                   List<UnifiedFinding> findings,
                                                   int persistedEvidenceCount,
                                                   int deduplicatedFindingCount,
                                                   Map<String, Object> extraStageMetrics) {
        return detailed(projectLanguage, selectedRules, executedRuleCount, ruleResults,
                persistedFindingCount, failedRuleCount, timedOutStageCount,
                taintTrackingFailureCount, persistenceFailureCount, truncatedResultCount,
                warnings, findings, persistedEvidenceCount, deduplicatedFindingCount, extraStageMetrics,
                SastSinkDedupGate.RetainedIndex.empty());
    }

    public static SastRuleExecutionResult detailed(String projectLanguage,
                                                   List<SastRule> selectedRules,
                                                   int executedRuleCount,
                                                   Map<Long, List<Map<String, Object>>> ruleResults,
                                                   int persistedFindingCount,
                                                   int failedRuleCount,
                                                   int timedOutStageCount,
                                                   int taintTrackingFailureCount,
                                                   int persistenceFailureCount,
                                                   int truncatedResultCount,
                                                   List<AnalysisWarning> warnings,
                                                   List<UnifiedFinding> findings,
                                                   int persistedEvidenceCount,
                                                   int deduplicatedFindingCount,
                                                   Map<String, Object> extraStageMetrics,
                                                   SastSinkDedupGate.RetainedIndex sinkRetainedIndex) {
        List<SastRule> stableRules = selectedRules == null
                ? new ArrayList<SastRule>()
                : new ArrayList<SastRule>(selectedRules);
        Collections.sort(stableRules, Comparator.comparing(SastRuleExecutionResult::ruleKey));

        Map<String, Integer> ruleLanguages = new LinkedHashMap<String, Integer>();
        Map<String, String> ruleVersions = new LinkedHashMap<String, String>();
        for (SastRule rule : stableRules) {
            if (rule == null) {
                continue;
            }
            String language = LanguageCodes.normalize(rule.getLanguage());
            Integer count = ruleLanguages.get(language);
            ruleLanguages.put(language, count == null ? 1 : count + 1);

            String key = ruleKey(rule);
            String version = semanticVersion(rule);
            ruleVersions.put(key, version);
        }

        int candidateFindingCount = countFindings(ruleResults);
        Map<String, Object> metrics = new LinkedHashMap<String, Object>();
        metrics.put("projectLanguage", LanguageCodes.normalize(projectLanguage));
        metrics.put("selectedRuleCount", stableRules.size());
        metrics.put("executedRuleCount", executedRuleCount);
        metrics.put("candidateFindingCount", candidateFindingCount);
        metrics.put("persistedFindingCount", Math.max(0, persistedFindingCount));
        metrics.put("failedRuleCount", Math.max(0, failedRuleCount));
        metrics.put("timedOutStageCount", Math.max(0, timedOutStageCount));
        metrics.put("taintTrackingFailureCount", Math.max(0, taintTrackingFailureCount));
        metrics.put("persistenceFailureCount", Math.max(0, persistenceFailureCount));
        metrics.put("truncatedResultCount", Math.max(0, truncatedResultCount));
        metrics.put("persistedEvidenceCount", Math.max(0, persistedEvidenceCount));
        metrics.put("deduplicatedFindingCount", Math.max(0, deduplicatedFindingCount));
        metrics.put("verdictCounts", verdictCounts(findings));
        metrics.put("ruleLanguages", ruleLanguages);
        metrics.put("ruleVersions", ruleVersions);
        metrics.put("ruleSetVersion", SastRuleVersioning.ruleSetVersion(stableRules));
        if (extraStageMetrics != null) {
            for (Map.Entry<String, Object> entry : extraStageMetrics.entrySet()) {
                if (entry.getKey() != null) {
                    metrics.put(entry.getKey(), entry.getValue());
                }
            }
        }
        boolean partial = failedRuleCount > 0
                || timedOutStageCount > 0
                || taintTrackingFailureCount > 0
                || persistenceFailureCount > 0
                || truncatedResultCount > 0;
        return new SastRuleExecutionResult(
                ruleResults == null
                        ? Collections.<Long, List<Map<String, Object>>>emptyMap()
                        : ruleResults,
                metrics,
                partial ? AnalysisCompleteness.PARTIAL : AnalysisCompleteness.COMPLETE,
                warnings == null
                        ? Collections.<AnalysisWarning>emptyList()
                        : Collections.unmodifiableList(new ArrayList<AnalysisWarning>(warnings)),
                findings == null
                        ? Collections.<UnifiedFinding>emptyList()
                        : Collections.unmodifiableList(new ArrayList<UnifiedFinding>(findings)),
                candidateFindingCount,
                Math.max(0, persistedFindingCount),
                Math.max(0, failedRuleCount),
                Math.max(0, timedOutStageCount),
                Math.max(0, persistenceFailureCount),
                Math.max(0, truncatedResultCount),
                sinkRetainedIndex);
    }

    public SastSinkDedupGate.RetainedIndex getSinkRetainedIndex() {
        return sinkRetainedIndex;
    }

    public Map<Long, List<Map<String, Object>>> getRuleResults() {
        return ruleResults;
    }

    public Map<String, Object> getStageMetrics() {
        return stageMetrics;
    }

    public AnalysisCompleteness getCompleteness() {
        return completeness;
    }

    public List<AnalysisWarning> getWarnings() {
        return warnings;
    }

    public List<UnifiedFinding> getFindings() {
        return findings;
    }

    public int getCandidateFindingCount() {
        return candidateFindingCount;
    }

    public int getPersistedFindingCount() {
        return persistedFindingCount;
    }

    public int getFailedRuleCount() {
        return failedRuleCount;
    }

    public int getTimedOutStageCount() {
        return timedOutStageCount;
    }

    public int getPersistenceFailureCount() {
        return persistenceFailureCount;
    }

    public int getTruncatedResultCount() {
        return truncatedResultCount;
    }

    private static int countFindings(Map<Long, List<Map<String, Object>>> ruleResults) {
        if (ruleResults == null || ruleResults.isEmpty()) {
            return 0;
        }
        int total = 0;
        for (List<Map<String, Object>> findings : ruleResults.values()) {
            if (findings != null) {
                total += findings.size();
            }
        }
        return total;
    }

    static String semanticVersion(SastRule rule) {
        return SastRuleVersioning.semanticVersion(rule);
    }

    private static String ruleKey(SastRule rule) {
        if (rule == null) {
            return "null";
        }
        if (rule.getId() != null) {
            return String.valueOf(rule.getId());
        }
        return rule.getRuleName() == null ? "unnamed" : rule.getRuleName();
    }

    private static Map<String, Integer> verdictCounts(List<UnifiedFinding> findings) {
        Map<String, Integer> counts = new LinkedHashMap<String, Integer>();
        for (FindingVerdict verdict : FindingVerdict.values()) {
            counts.put(verdict.name(), 0);
        }
        if (findings == null) {
            return counts;
        }
        for (UnifiedFinding finding : findings) {
            FindingVerdict verdict = finding != null && finding.getProofStatus() != null
                    ? finding.getProofStatus() : FindingVerdict.CANDIDATE;
            counts.put(verdict.name(), counts.get(verdict.name()) + 1);
        }
        return counts;
    }
}
