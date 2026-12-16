package com.codeaudit.code_audit_backend.analysis;

import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
@RequiredArgsConstructor
@Slf4j
public class JavaDeepFindingPersistenceService {

    private final SastRuleService sastRuleService;
    private final FindingEvidencePersistenceService findingEvidencePersistenceService;

    /** TODO-249：同任务重复链路的无损折叠闸门；未装配时等价于 off。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private SastSinkDedupGate sinkDedupGate;

    public int persist(AnalysisRequest request, AnalysisResult result) {
        if (request == null || result == null || result.getLegacyRuleResults() == null
                || result.getLegacyRuleResults().isEmpty()) {
            return 0;
        }
        // TODO-249：预评估 → 折叠选择 → 落库。finding 的构建仍在 try 之外：构建/规则查询失败时，
        // 失败点之前的行照常按折叠选择落库，随后异常照旧整体抛出、其后的行不再处理——与接入前逐行落库一致
        List<RowCandidate> candidates = new ArrayList<RowCandidate>();
        RuntimeException evaluationFailure = null;
        try {
            for (Map.Entry<Long, List<Map<String, Object>>> entry : result.getLegacyRuleResults().entrySet()) {
                Long ruleId = entry.getKey();
                SastRule rule = ruleId != null ? sastRuleService.getRuleById(ruleId) : null;
                List<Map<String, Object>> rows = entry.getValue();
                if (rows == null || rows.isEmpty()) {
                    continue;
                }
                for (Map<String, Object> row : rows) {
                    if (row == null) {
                        continue;
                    }
                    candidates.add(new RowCandidate(ruleId, row,
                            toUnifiedFinding(request, result, ruleId, rule, row)));
                }
            }
        } catch (RuntimeException evaluationError) {
            evaluationFailure = evaluationError;
        }
        SastSinkDedupGate.ChannelPlan<RowCandidate> dedupPlan = sinkDedupGate != null
                ? sinkDedupGate.plan(SastSinkDedupGate.CHANNEL_JAVA_DEEP, candidates,
                        this::dedupCandidateOf, null)
                : SastSinkDedupGate.ChannelPlan.<RowCandidate>inert();
        // 被折叠的行只有在其保留行确实落库成功后才丢弃；保留行落库失败时它们回退为各自落库
        final int[] saved = new int[1];
        SastSinkDedupGate.persistAll(dedupPlan, candidates, candidate -> {
            String severityFloor = dedupPlan.severityFloor(candidate);
            if (severityFloor != null) {
                candidate.finding.setSeverity(severityFloor);
            }
            try {
                // 全引擎统一闸门：负判定只落证据 + SQL 注入精度闸门（原硬编码 true 会把
                // 远端 worker 的 SANITIZED/NOT_REACHABLE/INCONCLUSIVE 候选也落成漏洞行）
                boolean vulnerabilityRow = FindingVerdictGate.shouldPersistVulnerability(
                        candidate.finding.getProofStatus(), isSqlInjectionFinding(candidate.finding));
                Long vulnerabilityId = findingEvidencePersistenceService.persist(
                        request.getAnalysisRunId(), candidate.finding, JSONObject.toJSONString(candidate.row),
                        vulnerabilityRow);
                saved[0]++;
                return vulnerabilityRow && vulnerabilityId != null;
            } catch (Exception e) {
                log.warn("JAVA_DEEP 漏洞候选入库失败 analysisRunId={} ruleId={} file={} line={} reason={}",
                        request.getAnalysisRunId(), candidate.ruleId, candidate.finding.getFile(),
                        candidate.finding.getLine(), e.getMessage());
                return false;
            }
        });
        if (evaluationFailure != null) {
            throw evaluationFailure;
        }
        SastSinkDedupGate.recordStageMetrics(result, dedupPlan);
        log.info("JAVA_DEEP 远端候选入库完成 analysisRunId={} saved={}", request.getAnalysisRunId(), saved[0]);
        return saved[0];
    }

    /** 折叠候选抽取：只落证据的候选（负判定、非 PROVEN 的 SQL 注入）不参与折叠，也不占位。 */
    private SastSinkDedupGate.Candidate dedupCandidateOf(RowCandidate candidate) {
        UnifiedFinding finding = candidate.finding;
        if (finding == null || !FindingVerdictGate.shouldPersistVulnerability(
                finding.getProofStatus(), isSqlInjectionFinding(finding))) {
            return null;
        }
        return SastSinkDedupGate.candidateOf(finding);
    }

    /** 一行 worker 结果及其预构建的 finding：落库阶段只读这里，不重建。 */
    private static final class RowCandidate {
        private final Long ruleId;
        private final Map<String, Object> row;
        private final UnifiedFinding finding;

        RowCandidate(Long ruleId, Map<String, Object> row, UnifiedFinding finding) {
            this.ruleId = ruleId;
            this.row = row;
            this.finding = finding;
        }
    }

    private UnifiedFinding toUnifiedFinding(AnalysisRequest request,
                                            AnalysisResult result,
                                            Long ruleId,
                                            SastRule rule,
                                            Map<String, Object> row) {
        String ruleCode = defaultText(firstText(row, "ruleCode"),
                ruleId != null ? "sast:" + ruleId : "java-deep:unknown");
        String file = firstText(row, "file", "className", "path");
        Integer line = integer(firstText(row, "line", "lineNumber"));
        String methodName = firstText(row, "methodName", "method", "name");
        String findingKey = defaultText(firstText(row, "findingKey", "findingFingerprint"),
                ruleCode + ":" + defaultText(file, "unknown") + ":"
                        + (line != null ? line : 0) + ":" + defaultText(methodName, "unknown"));
        FindingVerdict verdict = FindingVerdict.resolve(firstText(row, "proofStatus"), null);
        String rulePattern = rule != null && StringUtils.hasText(rule.getMethodSinkPattern())
                ? rule.getMethodSinkPattern()
                : rule != null && StringUtils.hasText(rule.getPattern())
                ? rule.getPattern() : firstText(row, "sinkPattern", "ruleCode");
        String description = rule != null && StringUtils.hasText(rule.getRuleDescription())
                ? rule.getRuleDescription()
                : defaultText(firstText(row, "message"), "JAVA_DEEP sink 候选命中");
        String title = rule != null && StringUtils.hasText(rule.getRuleName())
                ? rule.getRuleName() : defaultText(firstText(row, "ruleName"), "Java 高精度引擎候选");
        String degradationReason = defaultText(firstText(row, "degradationReason"),
                result != null ? result.getDegradedReason() : null);

        return UnifiedFinding.builder()
                .findingKey(findingKey)
                .projectId(request.getProjectId())
                .auditTaskId(request.getTaskId())
                .engine(defaultText(result != null ? result.getEffectiveEngine() : null,
                        AnalysisEngineCodes.JAVA_DEEP))
                .engineVersion(defaultText(result != null ? result.getAnalyzerVersion() : null,
                        "java-analysis-worker/unknown"))
                .algorithmVersion(defaultText(firstText(row, "algorithmVersion"),
                        "java-deep-semantic/14"))
                .ruleCode(ruleCode)
                .ruleVersion(defaultText(firstText(row, "ruleVersion"),
                        result != null ? result.getModelPackVersion() : null))
                .title(title)
                .description(description)
                .recommendation(defaultText(firstText(row, "recommendation"),
                        "根据值流证据修复 Source 到 Sink 的传播路径"))
                .rulePattern(rulePattern)
                .type(rule != null ? rule.getRuleType()
                        : defaultText(firstText(row, "type", "ruleType"), "java_deep"))
                .severity(rule != null ? rule.getSeverity()
                        : defaultText(firstText(row, "severity"), "MEDIUM"))
                .file(file)
                .line(line)
                .methodName(methodName)
                .proofStatus(verdict)
                .confidenceScore(decimal(row.get("confidenceScore")))
                .degradationReason(degradationReason)
                .evidence(toEvidenceSteps(row))
                .scoreBreakdown(withSourceKindExtra(
                        ConfidenceScoreDefaults.copyBreakdown(row.get("scoreBreakdown")),
                        extractSourceKind(row)))
                .build();
    }

    private static boolean isSqlInjectionFinding(UnifiedFinding finding) {
        String type = finding.getType() == null ? ""
                : finding.getType().trim().replace('-', '_').toUpperCase(java.util.Locale.ROOT);
        if ("SQL_INJECTION".equals(type) || "SQLI".equals(type)) {
            return true;
        }
        String ruleCode = finding.getRuleCode() == null ? ""
                : finding.getRuleCode().toLowerCase(java.util.Locale.ROOT);
        return ruleCode.contains("sql") && ruleCode.contains("injection");
    }

    private static Map<String, Object> withSourceKindExtra(Map<String, Object> breakdown, String sourceKind) {
        if (!StringUtils.hasText(sourceKind)) {
            return breakdown;
        }
        Map<String, Object> out = breakdown != null
                ? new LinkedHashMap<String, Object>(breakdown)
                : new LinkedHashMap<String, Object>();
        out.put("sourceKind", sourceKind);
        out.remove("basePercent");
        return out;
    }

    private static String extractSourceKind(Map<String, Object> row) {
        if (row == null) {
            return null;
        }
        Object raw = row.get("dataFlowEvidence");
        if (!(raw instanceof Iterable)) {
            raw = row.get("evidence");
        }
        if (!(raw instanceof Iterable)) {
            return null;
        }
        for (Object step : (Iterable<?>) raw) {
            if (!(step instanceof Map)) {
                continue;
            }
            Map<?, ?> map = (Map<?, ?>) step;
            if ("dataflow_source".equals(String.valueOf(map.get("kind")))) {
                Object kind = map.get("sourceKind");
                return kind != null ? String.valueOf(kind) : null;
            }
        }
        return null;
    }

    private List<EvidenceStep> toEvidenceSteps(Map<String, Object> row) {
        List<EvidenceStep> steps = new ArrayList<EvidenceStep>();
        Object rawEvidence = row != null ? row.get("dataFlowEvidence") : null;
        if (!(rawEvidence instanceof Iterable)) {
            rawEvidence = row != null ? row.get("evidence") : null;
        }
        if (!(rawEvidence instanceof Iterable)) {
            return steps;
        }
        int sequence = 0;
        for (Object rawStep : (Iterable<?>) rawEvidence) {
            if (rawStep == null) {
                continue;
            }
            if (!(rawStep instanceof Map)) {
                steps.add(EvidenceStep.builder()
                        .sequence(sequence++)
                        .kind("TEXT")
                        .role("PROPAGATION")
                        .description(String.valueOf(rawStep))
                        .build());
                continue;
            }
            Map<String, Object> source = stringKeyMap((Map<?, ?>) rawStep);
            String kind = defaultText(firstText(source, "kind", "operation"), "dataflow_propagation");
            steps.add(EvidenceStep.builder()
                    .sequence(sequence++)
                    .kind(kind)
                    .role(evidenceRole(kind, firstText(source, "role")))
                    .file(firstText(source, "file", "path", "className"))
                    .line(integer(firstText(source, "line", "lineNumber")))
                    .methodName(firstText(source, "methodName", "method", "name"))
                    .methodSignature(firstText(source, "methodSignature", "logicalSignature", "targetSignature"))
                    .logicalId(firstText(source, "logicalId", "logicalSignature", "methodSignature", "targetSignature"))
                    .variable(firstText(source, "variable", "value"))
                    .taintState(firstText(source, "taintState", "state"))
                    .description(firstText(source, "description", "snippet"))
                    .attributes(source)
                    .build());
        }
        return steps;
    }

    private Map<String, Object> stringKeyMap(Map<?, ?> source) {
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        for (Map.Entry<?, ?> entry : source.entrySet()) {
            if (entry.getKey() != null) {
                result.put(String.valueOf(entry.getKey()), entry.getValue());
            }
        }
        return result;
    }

    private String evidenceRole(String kind, String explicitRole) {
        if (StringUtils.hasText(explicitRole)) {
            return explicitRole;
        }
        String normalized = kind != null ? kind.toLowerCase() : "";
        if (normalized.contains("source")) {
            return "SOURCE";
        }
        if (normalized.contains("sink")) {
            return "SINK";
        }
        return "PROPAGATION";
    }

    private Integer integer(String value) {
        if (!StringUtils.hasText(value)) {
            return null;
        }
        try {
            return Integer.valueOf(value.trim());
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    private Double decimal(Object value) {
        if (value instanceof Number) {
            return Double.valueOf(((Number) value).doubleValue());
        }
        if (value != null) {
            try {
                return Double.valueOf(String.valueOf(value));
            } catch (NumberFormatException ignored) {
                return null;
            }
        }
        return null;
    }

    private String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }

    private String firstText(Map<String, Object> row, String... keys) {
        if (row == null || keys == null) {
            return null;
        }
        for (String key : keys) {
            Object value = row.get(key);
            if (value != null && StringUtils.hasText(String.valueOf(value))) {
                return String.valueOf(value);
            }
        }
        return firstNestedProperty(row, keys);
    }

    private String firstNestedProperty(Map<String, Object> row, String... keys) {
        Object x = row.get("x");
        if (!(x instanceof Map)) {
            return null;
        }
        Object props = ((Map<?, ?>) x).get("properties");
        if (!(props instanceof Map)) {
            return null;
        }
        for (String key : keys) {
            Object value = ((Map<?, ?>) props).get(key);
            if (value != null && StringUtils.hasText(String.valueOf(value))) {
                return String.valueOf(value);
            }
        }
        return null;
    }
}
