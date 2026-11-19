package com.codeaudit.code_audit_backend.analysis.python;

import com.codeaudit.code_audit_backend.analysis.AnalysisCompleteness;
import com.codeaudit.code_audit_backend.analysis.ConfidenceScoreDefaults;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.AnalysisState;
import com.codeaudit.code_audit_backend.analysis.AnalysisWarning;
import com.codeaudit.code_audit_backend.analysis.EvidenceStep;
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

/** python-facts-v1 → AnalysisResult/UnifiedFinding（结构对齐 NodeFactMapper）。 */
public final class PythonFactMapper {

    private PythonFactMapper() {
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> extractFacts(Map<String, Object> envelopeOrFacts) throws java.io.IOException {
        if (envelopeOrFacts == null) {
            return Collections.emptyMap();
        }
        Object factsObj = envelopeOrFacts.get("facts");
        Map<String, Object> facts = factsObj instanceof Map ? (Map<String, Object>) factsObj : null;
        if (facts == null && "python-facts-v1".equals(String.valueOf(envelopeOrFacts.get("schemaVersion")))) {
            facts = envelopeOrFacts;
        }
        List<Map<String, Object>> topFindings = listOfMaps(envelopeOrFacts.get("findings"));
        List<Map<String, Object>> factFindings = facts == null ? null : listOfMaps(facts.get("findings"));
        if (facts != null && factFindings != null && !factFindings.isEmpty()
                && topFindings != null && !topFindings.isEmpty()) {
            if (!sameFindingSet(topFindings, factFindings)) {
                throw new java.io.IOException("PYTHON worker top-level findings disagree with facts.findings");
            }
        }
        if (facts != null && envelopeOrFacts.get("businessRelationFacts") != null
                && !envelopeOrFacts.get("businessRelationFacts").equals(facts.get("businessRelationFacts"))) {
            throw new java.io.IOException("PYTHON worker top-level business facts disagree with facts.businessRelationFacts");
        }
        if (facts != null && envelopeOrFacts.get("businessRelationFacts") != null
                && !envelopeOrFacts.get("businessRelationFacts").equals(facts.get("businessRelationFacts"))) {
            throw new java.io.IOException("PYTHON worker top-level business facts disagree with facts.businessRelationFacts");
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
            f.setMethodName(shortMethodName(text(row.get("methodName"))));
            // worker message/fix 直达报告（title/description/recommendation）
            String message = text(row.get("message"));
            f.setTitle(StringUtils.hasText(message) ? message
                    : text(row.get("type")) + "@" + text(row.get("file")));
            f.setDescription(message);
            f.setRecommendation(text(row.get("fix")));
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
            f.setEngine("PYTHON_SAST");
            f.setEvidence(traceToEvidence(row.get("trace"), text(row.get("sourceKind")),
                    text(row.get("sourceCategory"))));
            f.setChains(mapList(row.get("chains")));
            List<String> sanitizers = stringList(row.get("sanitizers"));
            if (sanitizers != null) {
                f.setSanitizers(sanitizers);
            }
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
                .engine("PYTHON_SAST")
                .requestedEngine("PYTHON_SAST")
                .effectiveEngine("PYTHON_SAST")
                .analyzerVersion("python-analysis-worker/1")
                .findings(findings)
                .callGraph(callGraph)
                .businessRelationFacts(facts.get("businessRelationFacts") instanceof Map ? (Map<String, Object>) facts.get("businessRelationFacts") : null)
                .businessRelationFacts(facts.get("businessRelationFacts") instanceof Map ? (Map<String, Object>) facts.get("businessRelationFacts") : null)
                .warnings(warnings)
                .build();
    }

    /** python:<file>#<func>（# 后可带 .Class 链）→ 展示用短方法名。 */
    private static String shortMethodName(String logicalId) {
        if (!StringUtils.hasText(logicalId)) {
            return logicalId;
        }
        String tail = logicalId.substring(logicalId.lastIndexOf('#') + 1);
        int dot = tail.lastIndexOf('.');
        return dot >= 0 ? tail.substring(dot + 1) : tail;
    }

    private static boolean sameFindingSet(List<Map<String, Object>> a, List<Map<String, Object>> b) {
        Set<String> sa = keys(a);
        Set<String> sb = keys(b);
        return sa.equals(sb);
    }

    /** worker trace 步（kind/file/line/logicalId）→ EvidenceStep；首步附 sourceKind/sourceCategory。 */
    private static List<EvidenceStep> traceToEvidence(Object traceObj, String sourceKind, String sourceCategory) {
        if (!(traceObj instanceof List)) {
            return null;
        }
        List<?> steps = (List<?>) traceObj;
        if (steps.isEmpty()) {
            return null;
        }
        List<EvidenceStep> evidence = new ArrayList<EvidenceStep>(steps.size());
        int sequence = 0;
        for (Object item : steps) {
            if (!(item instanceof Map)) {
                continue;
            }
            Map<?, ?> step = (Map<?, ?>) item;
            String kind = text(step.get("kind"));
            if (kind == null) {
                kind = "sink";
            }
            Map<String, Object> attributes = new LinkedHashMap<String, Object>();
            if (sequence == 0) {
                if (sourceKind != null) {
                    attributes.put("sourceKind", sourceKind);
                }
                if (sourceCategory != null) {
                    attributes.put("sourceCategory", sourceCategory);
                }
            }
            evidence.add(EvidenceStep.builder()
                    .sequence(Integer.valueOf(sequence++))
                    .kind(kind)
                    .role("source".equals(kind) ? "SOURCE"
                            : "sink".equals(kind) ? "SINK" : "PROPAGATION")
                    .file(text(step.get("file")))
                    .line(asInt(step.get("line")))
                    .methodName(shortMethodName(text(step.get("logicalId"))))
                    .logicalId(text(step.get("logicalId")))
                    .variable(text(step.get("expr")))
                    .taintState("sink".equals(kind) ? "TAINTED" : null)
                    .description(kind)
                    .attributes(attributes.isEmpty() ? null : attributes)
                    .build());
        }
        return evidence.isEmpty() ? null : evidence;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> mapList(Object raw) {
        if (!(raw instanceof List)) {
            return null;
        }
        List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
        for (Object item : (List<?>) raw) {
            if (item instanceof Map) {
                rows.add((Map<String, Object>) item);
            }
        }
        return rows.isEmpty() ? null : rows;
    }

    private static List<String> stringList(Object raw) {
        if (!(raw instanceof List)) {
            return null;
        }
        List<String> values = new ArrayList<String>();
        for (Object item : (List<?>) raw) {
            if (item != null && String.valueOf(item).trim().length() > 0) {
                values.add(String.valueOf(item));
            }
        }
        return values.isEmpty() ? null : values;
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
