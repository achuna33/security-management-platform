package com.codeaudit.code_audit_backend.analysis.php;

import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.EvidenceStep;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.analysis.UnifiedFindingFingerprint;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * PHP UnifiedFinding 落库（verdict 闸门 + php-call-graph/v1 证据 envelope，镜像 GoDeep）。
 *
 * <p>闸门口径与 docs/php-commercial-grade-sast-execution-guide.md §8.1/§10.1 一致：
 * 否定/INCONCLUSIVE 只落证据；非 PROVEN 的 SQL 注入只落证据（精度闸门）。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class PhpFindingPersistenceService {

    private static final String PHP_CALL_GRAPH_SCHEMA = "php-call-graph/v1";

    private final FindingEvidencePersistenceService findingEvidencePersistenceService;
    private final ObjectMapper objectMapper;

    /** 否定判定（SANITIZED/NOT_REACHABLE）只落证据不落漏洞行（对齐 go-deep evidence-only-verdicts）。 */
    @Value("${analysis.php.evidence-only-verdicts:true}")
    private boolean evidenceOnlyVerdicts = true;

    public int persist(AnalysisRequest request, AnalysisResult result) {
        if (request == null || result == null || result.getFindings() == null) {
            return 0;
        }
        int saved = 0;
        for (UnifiedFinding finding : result.getFindings()) {
            if (finding == null) {
                continue;
            }
            applyDefaults(request, result, finding);
            if (isNegativeVerdict(finding.getProofStatus()) && !evidenceOnlyVerdicts) {
                continue;
            }
            try {
                String callGraphJson = toFindingCallGraphJson(result.getCallGraph(), finding);
                findingEvidencePersistenceService.persist(
                        request.getAnalysisRunId(), finding, callGraphJson, persistVulnerability(finding));
                saved++;
            } catch (Exception e) {
                log.warn("[PHP_SAST] 漏洞候选入库失败 analysisRunId={} ruleCode={} file={} line={} reason={}",
                        request.getAnalysisRunId(), finding.getRuleCode(),
                        finding.getFile(), finding.getLine(), e.getMessage());
            }
        }
        return saved;
    }

    private boolean persistVulnerability(UnifiedFinding finding) {
        FindingVerdict verdict = finding.getProofStatus();
        if (isNegativeVerdict(verdict)) {
            return false;
        }
        return !isSqlInjectionFinding(finding) || verdict == FindingVerdict.PROVEN;
    }

    private static boolean isNegativeVerdict(FindingVerdict verdict) {
        return verdict == FindingVerdict.SANITIZED
                || verdict == FindingVerdict.NOT_REACHABLE
                || verdict == FindingVerdict.INCONCLUSIVE;
    }

    private static boolean isSqlInjectionFinding(UnifiedFinding finding) {
        String type = finding.getType() == null ? ""
                : finding.getType().trim().replace('-', '_').toUpperCase(Locale.ROOT);
        if ("SQL_INJECTION".equals(type) || "SQLI".equals(type)) {
            return true;
        }
        String ruleCode = finding.getRuleCode() == null ? "" : finding.getRuleCode().toLowerCase(Locale.ROOT);
        return ruleCode.contains("sql") && ruleCode.contains("injection");
    }

    private void applyDefaults(AnalysisRequest request, AnalysisResult result, UnifiedFinding finding) {
        finding.setProjectId(request.getProjectId());
        finding.setAuditTaskId(request.getTaskId());
        if (!StringUtils.hasText(finding.getEngine())) {
            finding.setEngine(AnalysisEngineCodes.PHP_SAST);
        }
        if (!StringUtils.hasText(finding.getEngineVersion())) {
            finding.setEngineVersion(defaultText(result.getAnalyzerVersion(), "php-analysis-worker/unknown"));
        }
        if (!StringUtils.hasText(finding.getAlgorithmVersion())) {
            finding.setAlgorithmVersion("php-taint-lite/1");
        }
        if (!StringUtils.hasText(finding.getRuleVersion())) {
            finding.setRuleVersion(result.getModelPackVersion());
        }
        if (finding.getProofStatus() == null) {
            finding.setProofStatus(FindingVerdict.CANDIDATE);
        }
        if (finding.getConfidenceScore() == null) {
            finding.setConfidenceScore(0.65D);
        }
        if (!StringUtils.hasText(finding.getDegradationReason())) {
            finding.setDegradationReason(result.getDegradedReason());
        }
        if (!StringUtils.hasText(finding.getFindingKey())) {
            finding.setFindingKey(UnifiedFindingFingerprint.compute(finding));
        }
    }

    /**
     * Worker 原始 nodes/edges + 按 trace logicalId 投影 relationship 路径
     * （前端/AI 提取器消费的既有 envelope 结构，PHP 帧签名 php: 前缀驱动语言判定）。
     */
    private String toFindingCallGraphJson(Map<String, Object> callGraph, UnifiedFinding finding) {
        if (callGraph == null || callGraph.isEmpty()) {
            return null;
        }
        Map<String, Object> envelope = new LinkedHashMap<String, Object>();
        envelope.put("schemaVersion", PHP_CALL_GRAPH_SCHEMA);
        envelope.put("language", "php");
        envelope.put("workerGraph", callGraph);
        // §15.2 Sanitizer 判断：名单 + 生效状态（SANITIZED=该名单截断了污点；其余 verdict=链上遇到但未覆盖该 Sink 档）
        if (finding != null && finding.getSanitizers() != null && !finding.getSanitizers().isEmpty()) {
            envelope.put("sanitizers", finding.getSanitizers());
            envelope.put("sanitizerStatus",
                    finding.getProofStatus() == FindingVerdict.SANITIZED ? "EFFECTIVE" : "INSUFFICIENT");
        }

        List<EvidenceStep> evidence = finding != null && finding.getEvidence() != null
                ? finding.getEvidence() : Collections.<EvidenceStep>emptyList();
        List<String> logicalIds = new ArrayList<String>();
        for (EvidenceStep step : evidence) {
            if (step == null || !StringUtils.hasText(step.getLogicalId())) {
                continue;
            }
            if (!logicalIds.contains(step.getLogicalId())) {
                logicalIds.add(step.getLogicalId());
            }
        }
        List<Map<String, Object>> nodes = graphNodes(callGraph.get("nodes"));
        Map<String, Map<String, Object>> nodeByLogicalId = new HashMap<String, Map<String, Object>>();
        for (Map<String, Object> node : nodes) {
            String logicalId = text(node.get("logicalId"));
            if (StringUtils.hasText(logicalId)) {
                nodeByLogicalId.put(logicalId, node);
            }
        }
        StringBuilder relationship = new StringBuilder();
        int index = 0;
        for (String logicalId : logicalIds) {
            Map<String, Object> source = nodeByLogicalId.get(logicalId);
            if (source == null) {
                continue;
            }
            String key = "php" + index++;
            if (relationship.length() > 0) {
                relationship.append("->");
            }
            relationship.append(key);
            Map<String, Object> properties = new LinkedHashMap<String, Object>(source);
            properties.put("logicalId", logicalId);
            properties.put("id", logicalId);
            EvidenceStep matched = matchingEvidence(evidence, logicalId);
            if (matched != null) {
                if (!properties.containsKey("line") && matched.getLine() != null) {
                    properties.put("line", String.valueOf(matched.getLine()));
                }
                if (!properties.containsKey("name") && StringUtils.hasText(matched.getMethodName())) {
                    properties.put("name", matched.getMethodName());
                }
                if (!properties.containsKey("file") && StringUtils.hasText(matched.getFile())) {
                    properties.put("file", matched.getFile());
                }
            }
            Map<String, Object> nodeEnvelope = new LinkedHashMap<String, Object>();
            nodeEnvelope.put("properties", properties);
            envelope.put(key, nodeEnvelope);
        }
        if (relationship.length() > 0) {
            envelope.put("relationship", relationship.toString());
        }
        try {
            return objectMapper.writeValueAsString(envelope);
        } catch (JsonProcessingException e) {
            log.warn("[PHP_SAST] 调用图证据序列化失败: {}", e.getMessage());
            return null;
        }
    }

    private List<Map<String, Object>> graphNodes(Object rawNodes) {
        List<Map<String, Object>> result = new ArrayList<Map<String, Object>>();
        if (!(rawNodes instanceof Iterable)) {
            return result;
        }
        for (Object item : (Iterable<?>) rawNodes) {
            if (item instanceof Map) {
                Map<String, Object> copy = new LinkedHashMap<String, Object>();
                for (Map.Entry<?, ?> entry : ((Map<?, ?>) item).entrySet()) {
                    copy.put(String.valueOf(entry.getKey()), entry.getValue());
                }
                result.add(copy);
            }
        }
        return result;
    }

    private EvidenceStep matchingEvidence(List<EvidenceStep> evidence, String logicalId) {
        for (EvidenceStep step : evidence) {
            if (step != null && logicalId.equals(step.getLogicalId())) {
                return step;
            }
        }
        return null;
    }

    private static String text(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private static String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }
}
