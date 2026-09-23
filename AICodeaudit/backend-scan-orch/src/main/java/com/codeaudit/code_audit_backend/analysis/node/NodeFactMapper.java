package com.codeaudit.code_audit_backend.analysis.node;

import com.codeaudit.code_audit_backend.analysis.AnalysisCompleteness;
import com.codeaudit.code_audit_backend.analysis.ConfidenceScoreDefaults;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.AnalysisState;
import com.codeaudit.code_audit_backend.analysis.AnalysisWarning;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public final class NodeFactMapper {

    private NodeFactMapper() {
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> extractFacts(Map<String, Object> envelopeOrFacts) throws java.io.IOException {
        if (envelopeOrFacts == null) {
            return Collections.emptyMap();
        }
        Object factsObj = envelopeOrFacts.get("facts");
        Map<String, Object> facts = factsObj instanceof Map ? (Map<String, Object>) factsObj : null;
        if (facts == null && "node-facts-v1".equals(String.valueOf(envelopeOrFacts.get("schemaVersion")))) {
            facts = envelopeOrFacts;
        }
        List<Map<String, Object>> topFindings = listOfMaps(envelopeOrFacts.get("findings"));
        List<Map<String, Object>> factFindings = facts == null ? null : listOfMaps(facts.get("findings"));
        if (facts != null && factFindings != null && !factFindings.isEmpty()
                && topFindings != null && !topFindings.isEmpty()) {
            if (!sameFindingSet(topFindings, factFindings)) {
                throw new java.io.IOException("NODE worker top-level findings disagree with facts.findings");
            }
        }
        return facts != null ? facts : envelopeOrFacts;
    }

    public static AnalysisResult toResult(String analysisRunId, Map<String, Object> facts) {
        List<UnifiedFinding> findings = new ArrayList<UnifiedFinding>();
        for (Map<String, Object> row : listOfMaps(facts.get("findings"))) {
            UnifiedFinding f = new UnifiedFinding();
            f.setRuleCode(text(row.get("ruleCode")));
            f.setType(text(row.get("type")));
            f.setSeverity(text(row.get("severity")));
            f.setFile(text(row.get("file")));
            f.setLine(asInt(row.get("line")));
            f.setMethodName(text(row.get("methodName")));
            f.setProofStatus(FindingVerdict.resolve(text(row.get("verdict")), null));
            Object conf = row.get("confidence");
            if (conf instanceof Number) {
                f.setConfidenceScore(((Number) conf).doubleValue());
            }
            Map<String, Object> breakdown = ConfidenceScoreDefaults.copyBreakdown(row.get("scoreBreakdown"));
            Object sourceKind = row.get("sourceKind");
            if (sourceKind != null) {
                if (breakdown == null) {
                    breakdown = new LinkedHashMap<String, Object>();
                }
                breakdown.put("sourceKind", sourceKind);
                breakdown.remove("basePercent");
            }
            f.setScoreBreakdown(breakdown);
            f.setEngine("NODE_SAST");
            findings.add(f);
        }
        Map<String, Object> callGraph = new LinkedHashMap<String, Object>();
        callGraph.put("nodes", facts.get("symbols") == null ? Collections.emptyList() : facts.get("symbols"));
        callGraph.put("edges", facts.get("calls") == null ? Collections.emptyList() : facts.get("calls"));
        List<AnalysisWarning> warnings = new ArrayList<AnalysisWarning>();
        List<Map<String, Object>> parseErrors = listOfMaps(facts.get("parseErrors"));
        for (Map<String, Object> err : parseErrors) {
            warnings.add(AnalysisWarning.builder()
                    .code("PARSE_ERROR")
                    .message(text(err.get("message")))
                    .build());
        }
        return AnalysisResult.builder()
                .analysisRunId(analysisRunId)
                .state(AnalysisState.COMPLETED)
                .completeness(parseErrors.isEmpty() ? AnalysisCompleteness.COMPLETE : AnalysisCompleteness.PARTIAL)
                .engine("NODE_SAST")
                .requestedEngine("NODE_SAST")
                .effectiveEngine("NODE_SAST")
                .analyzerVersion("node-analysis-worker/1")
                .findings(findings)
                .callGraph(callGraph)
                .warnings(warnings)
                .build();
    }

    private static boolean sameFindingSet(List<Map<String, Object>> a, List<Map<String, Object>> b) {
        Set<String> sa = keys(a);
        Set<String> sb = keys(b);
        return sa.equals(sb);
    }

    private static Set<String> keys(List<Map<String, Object>> rows) {
        Set<String> set = new HashSet<String>();
        for (Map<String, Object> row : rows) {
            set.add(text(row.get("ruleCode")) + "|" + text(row.get("file")) + "|" + text(row.get("line")));
        }
        return set;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> listOfMaps(Object value) {
        if (!(value instanceof List)) {
            return Collections.emptyList();
        }
        List<Map<String, Object>> out = new ArrayList<Map<String, Object>>();
        for (Object item : (List<?>) value) {
            if (item instanceof Map) {
                out.add((Map<String, Object>) item);
            }
        }
        return out;
    }

    private static String text(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private static Integer asInt(Object value) {
        if (value instanceof Number) {
            return ((Number) value).intValue();
        }
        if (!StringUtils.hasText(text(value))) {
            return null;
        }
        try {
            return Integer.valueOf(text(value));
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
