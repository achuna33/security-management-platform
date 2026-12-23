package com.codeaudit.code_audit_backend.analysis;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.Collections;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

@Service
@RequiredArgsConstructor
@Slf4j
public class GoDeepFindingPersistenceService {

    private final FindingEvidencePersistenceService findingEvidencePersistenceService;
    private final ObjectMapper objectMapper;

    /**
     * 否定判定（SANITIZED/NOT_REACHABLE）落库闸门（go-deep taint v2 §6.2）：
     * true（默认）= 否定 finding 只落证据不落漏洞行；
     * false = 回退为不持久化否定 finding（v1 现状行为）。
     * SQL 注入精度闸门（非 PROVEN 只落证据）与该开关无关，始终生效（对齐 Java taint-v2.1）。
     */
    @Value("${analysis.go-deep.evidence-only-verdicts:true}")
    private boolean evidenceOnlyVerdicts = true;

    /**
     * 多语言链证据方案 PR-5：Go 链证据 v2 信封开关（总闸 + 分语言闸，均默认 false）。
     * 开启后 callGraphJson 由 go-call-graph/v1（单链 relationship + 全图 workerGraph）
     * 切换为 worker-call-graph/v2（chains 权威 + per-finding 子图），经挂载点 v2 分支
     * 进 audit_chain（单节点同帧链不再丢弃、entry 由 evidence sourceKind 映射）。
     * 关闭 = 现状行为等价（finding.chains 快照通路不受影响）。
     */
    @Value("${analysis.worker-chain-evidence.enabled:true}")
    private boolean workerChainEvidenceEnabled = false;

    @Value("${analysis.go-chain-evidence.enabled:true}")
    private boolean goChainEvidenceEnabled = false;

    /** TODO-249：同任务重复链路的无损折叠闸门；未装配时等价于 off。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private SastSinkDedupGate sinkDedupGate;

    public int persist(AnalysisRequest request, AnalysisResult result) {
        if (request == null || result == null || result.getFindings() == null) {
            return 0;
        }
        List<UnifiedFinding> findings = result.getFindings();
        // TODO-249：通道内同 type 同链的无损折叠——先对全部 finding 定保留行，再逐行落库。
        // 折叠判定只读类型/位置/证据/判定，不依赖 applyDefaults 补的默认值：默认值仍在原位（逐行、try 之外）
        // 填充，某条填默认值抛异常时「前面的行已落、其后不再处理」与接入前一致
        SastSinkDedupGate.ChannelPlan<UnifiedFinding> dedupPlan = SastSinkDedupGate.planFindingsIfPresent(
                sinkDedupGate, SastSinkDedupGate.CHANNEL_GO_DEEP, findings, this::persistVulnerability);
        // 被折叠的行只有在其保留行确实落库成功后才丢弃；保留行落库失败时它们回退为各自落库
        final int[] saved = new int[1];
        SastSinkDedupGate.persistAll(dedupPlan, findings, finding -> {
            applyDefaults(request, result, finding);
            if (FindingVerdictGate.isEvidenceOnly(finding.getProofStatus()) && !evidenceOnlyVerdicts) {
                return false;
            }
            SastSinkDedupGate.applySeverityFloor(dedupPlan, finding);
            try {
                String callGraphJson = toFindingCallGraphJson(result.getCallGraph(), finding);
                boolean vulnerabilityRow = persistVulnerability(finding);
                Long vulnerabilityId = findingEvidencePersistenceService.persist(
                        request.getAnalysisRunId(), finding, callGraphJson, vulnerabilityRow);
                saved[0]++;
                return vulnerabilityRow && vulnerabilityId != null;
            } catch (Exception e) {
                log.warn("GO_DEEP 漏洞候选入库失败 analysisRunId={} ruleCode={} file={} line={} reason={}",
                        request.getAnalysisRunId(), finding.getRuleCode(),
                        finding.getFile(), finding.getLine(), e.getMessage());
                return false;
            }
        });
        SastSinkDedupGate.recordStageMetrics(result, dedupPlan);
        return saved[0];
    }

    /**
     * 漏洞行落库闸门（口径实现收敛到 {@link FindingVerdictGate}，行为不变）：
     * 1. 否定判定（SANITIZED/NOT_REACHABLE）只落证据——否则"已净化"会以漏洞形式制造噪音；
     * 2. INCONCLUSIVE 只落证据——INCONCLUSIVE 是引擎局限（UNRESOLVED_CALL 等）导致的
     *    无法判定，不是漏洞结论；
     * 3. SQL 注入精度闸门：非 PROVEN 的 SQL 注入只落证据。
     */
    private boolean persistVulnerability(UnifiedFinding finding) {
        return FindingVerdictGate.shouldPersistVulnerability(
                finding.getProofStatus(), isSqlInjectionFinding(finding));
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
            finding.setEngine(AnalysisEngineCodes.GO_DEEP);
        }
        if (!StringUtils.hasText(finding.getEngineVersion())) {
            finding.setEngineVersion(defaultText(result.getAnalyzerVersion(), "go-analysis-worker/unknown"));
        }
        if (!StringUtils.hasText(finding.getAlgorithmVersion())) {
            finding.setAlgorithmVersion("go-deep-semantic/1");
        }
        if (!StringUtils.hasText(finding.getRuleVersion())) {
            finding.setRuleVersion(result.getModelPackVersion());
        }
        if (finding.getProofStatus() == null) {
            finding.setProofStatus(FindingVerdict.CANDIDATE);
        }
        // confidence fill/caps happen in FindingEvidencePersistenceService.persist
        if (!StringUtils.hasText(finding.getDegradationReason())) {
            finding.setDegradationReason(result.getDegradedReason());
        }
        if (!StringUtils.hasText(finding.getFindingKey())) {
            finding.setFindingKey(UnifiedFindingFingerprint.compute(finding));
        }
    }

    /** callGraph.routes → 行列表（非列表或为空返回 null，信封按无路由表处理）。 */
    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> routesOf(Map<String, Object> callGraph) {
        if (callGraph == null) {
            return null;
        }
        Object routes = callGraph.get("routes");
        if (!(routes instanceof List)) {
            return null;
        }
        List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
        for (Object item : (List<?>) routes) {
            if (item instanceof Map) {
                rows.add((Map<String, Object>) item);
            }
        }
        return rows.isEmpty() ? null : rows;
    }

    /**
     * 保留 Worker 原始 nodes/edges，同时投影一条 finding 对应的 relationship 路径。
     * 现有 AI 提取器可以继续消费 relationship 结构，Go 结果因此无需改写成 Java/JNI 签名。
     * <p>
     * 多语言链证据 PR-5：开关开启时改产 worker-call-graph/v2（WorkerChainEnvelopeBuilder
     * 从 finding.chains 快照 + evidence + workerGraph 组装，per-finding 子图瘦身），
     * 兼容投影（relationship/paths[]）保持 AI 提取器零改动消费。
     */
    private String toFindingCallGraphJson(Map<String, Object> callGraph, UnifiedFinding finding) {
        if (workerChainEvidenceEnabled && goChainEvidenceEnabled) {
            // v2 不依赖全图在场：chains/evidence 也能产链（workerGraph 仅作补全与子图）
            // routes facts（worker 路由注册表）：链首节点是注册的 handler 时，入口取具体路由而非
            // evidence sourceKind 的粗粒度入口（与 Python / C# / Node 同口径）
            Map<String, Object> envelope = com.codeaudit.code_audit_backend.analysis.chain.adapter
                    .WorkerChainEnvelopeBuilder.buildEnvelope(callGraph, finding, "go",
                            AnalysisEngineCodes.GO_DEEP, routesOf(callGraph));
            try {
                return objectMapper.writeValueAsString(envelope);
            } catch (JsonProcessingException e) {
                log.warn("GO_DEEP worker-call-graph/v2 信封序列化失败，回落 v1: {}", e.getMessage());
                // 序列化失败回落 v1 信封（链路不因信封故障断供）
            }
        }
        if (callGraph == null || callGraph.isEmpty()) {
            return null;
        }
        Map<String, Object> envelope = new LinkedHashMap<String, Object>();
        envelope.put("schemaVersion", "go-call-graph/v1");
        envelope.put("language", "go");
        envelope.put("workerGraph", callGraph);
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
            String key = "go" + index++;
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
            log.warn("GO_DEEP 调用图证据序列化失败: {}", e.getMessage());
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

    private String text(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }
    /** PR-6 观测面：透传运行级链证据摘要日志（引擎收尾调用）。 */
    public void logChainEvidenceRunSummary(String analysisRunId) {
        findingEvidencePersistenceService.logChainEvidenceRunSummary(analysisRunId);
    }
}
