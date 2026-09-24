package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.analysis.UnifiedFindingFingerprint;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

@Service
@RequiredArgsConstructor
@Slf4j
public class AiMemFindingPersistenceService {

    private final FindingEvidencePersistenceService findingEvidencePersistenceService;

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
            try {
                findingEvidencePersistenceService.persist(
                        request.getAnalysisRunId(), finding, null, true);
                saved++;
            } catch (Exception e) {
                log.warn("AI_MEM 漏洞候选入库失败 analysisRunId={} ruleCode={} file={} reason={}",
                        request.getAnalysisRunId(), finding.getRuleCode(), finding.getFile(), e.getMessage());
                throw new IllegalStateException("AI_MEM finding persistence incomplete: ruleCode="
                        + finding.getRuleCode() + " file=" + finding.getFile(), e);
            }
        }
        return saved;
    }

    private void applyDefaults(AnalysisRequest request, AnalysisResult result, UnifiedFinding finding) {
        finding.setProjectId(request.getProjectId());
        finding.setAuditTaskId(request.getTaskId());
        if (!StringUtils.hasText(finding.getEngine())) {
            finding.setEngine(AnalysisEngineCodes.AI_MEM);
        }
        if (!StringUtils.hasText(finding.getEngineVersion())) {
            finding.setEngineVersion(defaultText(result.getAnalyzerVersion(), "ai-mem-playbook/1"));
        }
        if (!StringUtils.hasText(finding.getAlgorithmVersion())) {
            finding.setAlgorithmVersion("ai-mem-semantic/1");
        }
        if (finding.getProofStatus() == null) {
            finding.setProofStatus(FindingVerdict.CANDIDATE);
        }
        if (finding.getConfidenceScore() == null) {
            finding.setConfidenceScore(0.55D);
        }
        if (!StringUtils.hasText(finding.getFindingKey())) {
            finding.setFindingKey(UnifiedFindingFingerprint.compute(finding));
        }
        if (!StringUtils.hasText(finding.getRecommendation())) {
            finding.setRecommendation("按 playbook 核对入口、鉴权、对象范围与副作用后修复。");
        }
    }

    private static String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }
}
