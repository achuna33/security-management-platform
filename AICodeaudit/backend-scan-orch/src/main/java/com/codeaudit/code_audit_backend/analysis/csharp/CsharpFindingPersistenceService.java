package com.codeaudit.code_audit_backend.analysis.csharp;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.FindingVerdictGate;
import com.codeaudit.code_audit_backend.analysis.SastSinkDedupGate;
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
import java.util.List;
import java.util.Locale;
import java.util.Map;

@Service
@RequiredArgsConstructor
@Slf4j
public class CsharpFindingPersistenceService {

    private final FindingEvidencePersistenceService findingEvidencePersistenceService;
    private final ObjectMapper objectMapper;

    /**
     * 多语言链证据方案 PR-3（C4）：总闸 + 分语言闸（默认 false）。
     * 开启后逐 finding 组装 worker-call-graph/v2 信封传 callGraphJson（trace 全序列 +
     * routes 入口匹配 → chains），经挂载点 v2 分支进 audit_chain；关闭时传 null
     * （现状：call_graph 为空、无链——行为等价）。
     */
    @Value("${analysis.worker-chain-evidence.enabled:true}")
    private boolean workerChainEvidenceEnabled = false;

    @Value("${analysis.csharp-chain-evidence.enabled:true}")
    private boolean csharpChainEvidenceEnabled = false;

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
                sinkDedupGate, SastSinkDedupGate.CHANNEL_CSHARP, findings,
                finding -> allowedByRuleCodes(request, finding) && persistVulnerabilityRow(finding));
        // 被折叠的行只有在其保留行确实落库成功后才丢弃；保留行落库失败时它们回退为各自落库
        final int[] saved = new int[1];
        SastSinkDedupGate.persistAll(dedupPlan, findings, finding -> {
            applyDefaults(request, finding);
            if (!allowedByRuleCodes(request, finding)) {
                return false;
            }
            SastSinkDedupGate.applySeverityFloor(dedupPlan, finding);
            try {
                boolean vulnerabilityRow = persistVulnerabilityRow(finding);
                Long vulnerabilityId = findingEvidencePersistenceService.persist(
                        request.getAnalysisRunId(), finding,
                        toFindingCallGraphJson(result.getCallGraph(), finding),
                        vulnerabilityRow);
                saved[0]++;
                return vulnerabilityRow && vulnerabilityId != null;
            } catch (Exception e) {
                log.warn("[CSHARP_SAST] persist failed ruleCode={} reason={}",
                        finding.getRuleCode(), e.getMessage());
                return false;
            }
        });
        SastSinkDedupGate.recordStageMetrics(result, dedupPlan);
        return saved[0];
    }

    /**
     * worker-call-graph/v2 信封组装（开关开启时；失败回落 null——链路不因信封故障断供，
     * finding 主流程照常）。项目图（nodes/edges/routes）作 workerGraph 与入口索引输入。
     */
    private String toFindingCallGraphJson(Map<String, Object> callGraph, UnifiedFinding finding) {
        if (!workerChainEvidenceEnabled || !csharpChainEvidenceEnabled) {
            return null;
        }
        try {
            Map<String, Object> envelope = com.codeaudit.code_audit_backend.analysis.chain.adapter
                    .WorkerChainEnvelopeBuilder.buildEnvelope(callGraph, finding, "csharp",
                            AnalysisEngineCodes.CSHARP_SAST, routesOf(callGraph));
            return objectMapper.writeValueAsString(envelope);
        } catch (JsonProcessingException e) {
            log.warn("[CSHARP_SAST] worker-call-graph/v2 信封序列化失败（回落 null）: {}", e.getMessage());
            return null;
        }
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> routesOf(Map<String, Object> callGraph) {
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

    static boolean allowedByRuleCodes(AnalysisRequest request, UnifiedFinding finding) {
        if (request == null || request.getRuleCodes() == null || request.getRuleCodes().isEmpty()) {
            return true;
        }
        String code = finding == null ? null : finding.getRuleCode();
        if (!StringUtils.hasText(code)) {
            return false;
        }
        for (String allowed : request.getRuleCodes()) {
            if (code.equalsIgnoreCase(allowed)) {
                return true;
            }
        }
        return false;
    }

    public static boolean persistVulnerabilityRow(UnifiedFinding finding) {
        // 全引擎统一闸门：负判定只落证据 + SQL 注入精度闸门
        return FindingVerdictGate.shouldPersistVulnerability(
                finding.getProofStatus(), isSqlInjectionFinding(finding));
    }

    static boolean isSqlInjectionFinding(UnifiedFinding finding) {
        String type = finding.getType() == null ? ""
                : finding.getType().trim().replace('-', '_').toUpperCase(Locale.ROOT);
        if ("SQL_INJECTION".equals(type) || "SQLI".equals(type)) {
            return true;
        }
        String ruleCode = finding.getRuleCode() == null ? "" : finding.getRuleCode().toLowerCase(Locale.ROOT);
        return ruleCode.contains("sql") && ruleCode.contains("injection");
    }

    private void applyDefaults(AnalysisRequest request, UnifiedFinding finding) {
        finding.setProjectId(request.getProjectId());
        finding.setAuditTaskId(request.getTaskId());
        if (!StringUtils.hasText(finding.getEngine())) {
            finding.setEngine(AnalysisEngineCodes.CSHARP_SAST);
        }
        if (finding.getProofStatus() == null) {
            finding.setProofStatus(FindingVerdict.CANDIDATE);
        }
        if (!StringUtils.hasText(finding.getFindingKey())) {
            finding.setFindingKey(UnifiedFindingFingerprint.compute(finding));
        }
    }
    /** PR-6 观测面：透传运行级链证据摘要日志（引擎收尾调用）。 */
    public void logChainEvidenceRunSummary(String analysisRunId) {
        findingEvidencePersistenceService.logChainEvidenceRunSummary(analysisRunId);
    }
}
