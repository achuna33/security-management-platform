package com.codeaudit.code_audit_backend.analysis.csharp;

import com.codeaudit.code_audit_backend.analysis.AnalysisCompleteness;
import com.codeaudit.code_audit_backend.analysis.ConfidenceScoreDefaults;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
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
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class CsharpFactMapper {

    private CsharpFactMapper() {
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> extractFacts(Map<String, Object> envelopeOrFacts) {
        if (envelopeOrFacts == null) {
            return Collections.emptyMap();
        }
        Object factsObj = envelopeOrFacts.get("facts");
        if (factsObj instanceof Map) {
            return (Map<String, Object>) factsObj;
        }
        if ("csharp-facts-v1".equals(String.valueOf(envelopeOrFacts.get("schemaVersion")))) {
            return envelopeOrFacts;
        }
        return envelopeOrFacts;
    }

    public static AnalysisResult toResult(String analysisRunId, Map<String, Object> facts) {
        Map<String, Object> business = null;
        if (facts.containsKey("businessRelationFacts")) {
            business = new com.fasterxml.jackson.databind.ObjectMapper().convertValue(
                    com.codeaudit.code_audit_backend.audit.ai.evidence.CsharpAuthorizationFacts.decode(facts.get("businessRelationFacts")), Map.class);
        }
        List<UnifiedFinding> findings = new ArrayList<UnifiedFinding>();
        Set<String> seen = new HashSet<String>();
        for (Map<String, Object> row : listOfMaps(facts.get("findings"))) {
            findings.add(toFinding(row));
            seen.add(findingIdentity(row));
        }
        // Worker ClassicAspAnalyzer copies aspFindings into findings; skip those copies.
        // Still import aspFindings that were not already present (older envelopes).
        for (Map<String, Object> row : listOfMaps(facts.get("aspFindings"))) {
            if (seen.add(findingIdentity(row))) {
                findings.add(toFinding(row));
            }
        }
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
                .engine(AnalysisEngineCodes.CSHARP_SAST)
                .requestedEngine(AnalysisEngineCodes.CSHARP_SAST)
                .effectiveEngine(AnalysisEngineCodes.CSHARP_SAST)
                .analyzerVersion("csharp-analysis-worker/0.1.0")
                .findings(findings)
                .callGraph(Collections.<String, Object>emptyMap())
                .businessRelationFacts(business)
                .warnings(warnings)
                .build();
    }

    static String findingIdentity(Map<String, Object> row) {
        return text(row.get("ruleCode")) + "|" + text(row.get("file")) + "|" + text(row.get("line"));
    }

    private static UnifiedFinding toFinding(Map<String, Object> row) {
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
        java.util.Map<String, Object> breakdown = ConfidenceScoreDefaults.copyBreakdown(row.get("scoreBreakdown"));
        Object sourceKind = row.get("sourceKind");
        if (sourceKind != null) {
            if (breakdown == null) {
                breakdown = new java.util.LinkedHashMap<String, Object>();
            }
            breakdown.put("sourceKind", sourceKind);
            breakdown.remove("basePercent");
        }
        f.setScoreBreakdown(breakdown);
        f.setEngine(AnalysisEngineCodes.CSHARP_SAST);
        f.setTitle(text(row.get("message")));
        f.setDescription(text(row.get("message")));
        f.setRecommendation(text(row.get("fix")));
        // 多语言链证据 PR-3（C2/Q2）：trace 全序列 → EvidenceStep（source/propagation/sink，
        // 含 logicalId/file/line/paramTypes/className/signature）；sanitizers 随 finding 落证据。
        f.setEvidence(traceToEvidence(row.get("trace"), text(row.get("sourceKind"))));
        Object sanitizers = row.get("sanitizers");
        if (sanitizers instanceof List && !((List<?>) sanitizers).isEmpty()) {
            List<String> names = new ArrayList<String>();
            for (Object item : (List<?>) sanitizers) {
                if (item != null && String.valueOf(item).trim().length() > 0) {
                    names.add(String.valueOf(item));
                }
            }
            if (!names.isEmpty()) {
                f.setSanitizers(names);
            }
        }
        return f;
    }

    /** worker trace 步（kind/file/line/expr/logicalId/methodName/paramTypes/role/className/signature）→ EvidenceStep。 */
    private static List<EvidenceStep> traceToEvidence(Object traceObj, String sourceKind) {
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
                continue;
            }
            java.util.Map<String, Object> attributes = new java.util.LinkedHashMap<String, Object>();
            copyTextIfPresent(attributes, step, "paramTypes");
            copyTextIfPresent(attributes, step, "className");
            if (sequence == 0 && sourceKind != null) {
                // 首步携带 sourceKind：链证据入口解析的兜底（routes 未命中时 WEB_REQUEST→HTTP_ROUTE）
                attributes.put("sourceKind", sourceKind);
            }
            EvidenceStep.EvidenceStepBuilder builder = EvidenceStep.builder()
                    .sequence(Integer.valueOf(sequence++))
                    .kind(kind)
                    .role(text(step.get("role")))
                    .file(text(step.get("file")))
                    .line(asInt(step.get("line")))
                    .methodName(text(step.get("methodName")))
                    .methodSignature(text(step.get("signature")))
                    .logicalId(text(step.get("logicalId")))
                    .variable(text(step.get("expr")))
                    .taintState("sink".equalsIgnoreCase(kind) ? "TAINTED" : null)
                    .description(kind)
                    .attributes(attributes.isEmpty() ? null : attributes);
            evidence.add(builder.build());
        }
        return evidence.isEmpty() ? null : evidence;
    }

    private static void copyTextIfPresent(java.util.Map<String, Object> target, Map<?, ?> source, String key) {
        Object value = source.get(key);
        if (value != null) {
            target.put(key, value);
        }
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
