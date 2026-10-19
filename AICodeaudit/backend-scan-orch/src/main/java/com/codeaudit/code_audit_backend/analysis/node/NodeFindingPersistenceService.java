package com.codeaudit.code_audit_backend.analysis.node;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.FindingVerdictGate;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.analysis.UnifiedFindingFingerprint;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.Locale;

@Service
@RequiredArgsConstructor
@Slf4j
public class NodeFindingPersistenceService {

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
                        request.getAnalysisRunId(), finding, null, persistVulnerabilityRow(finding));
                saved++;
            } catch (Exception e) {
                log.warn("[NODE_SAST] persist failed ruleCode={} reason={}",
                        finding.getRuleCode(), e.getMessage());
            }
        }
        return saved;
    }

    public static boolean persistVulnerabilityRow(UnifiedFinding finding) {
        // TODO-T1 兜底：minified 产物路径一律不落库（防 worker 未升级/旧产物扫描的静态库误报）
        String file = finding.getFile() == null ? "" : finding.getFile();
        if (file.toLowerCase(Locale.ROOT).matches(".*\\.min\\.(js|mjs|cjs|ts)$")) {
            return false;
        }
        FindingVerdict verdict = finding.getProofStatus();
        // 负判定闸门与全引擎统一（FindingVerdictGate）；NoSQL/DOM_XSS 特例为本引擎产品口径
        if (FindingVerdictGate.isEvidenceOnly(verdict)) {
            return false;
        }
        if (isNosqlInjectionFinding(finding)) {
            return verdict == FindingVerdict.PROVEN || verdict == FindingVerdict.CANDIDATE;
        }
        if (isSqlInjectionFinding(finding)) {
            return verdict == FindingVerdict.PROVEN;
        }
        // TODO-T2：客户端脚本注入（DOM_XSS）降为候选级证据，仅 PROVEN 才值得进台账
        if (isDomXssFinding(finding)) {
            return verdict == FindingVerdict.PROVEN;
        }
        return true;
    }

    static boolean isDomXssFinding(UnifiedFinding finding) {
        String type = finding.getType() == null ? ""
                : finding.getType().trim().replace('-', '_').toUpperCase(Locale.ROOT);
        return "DOM_XSS".equals(type);
    }

    static boolean isSqlInjectionFinding(UnifiedFinding finding) {
        if (isNosqlInjectionFinding(finding)) {
            return false;
        }
        String type = finding.getType() == null ? ""
                : finding.getType().trim().replace('-', '_').toUpperCase(Locale.ROOT);
        if ("SQL_INJECTION".equals(type) || "SQLI".equals(type)) {
            return true;
        }
        String ruleCode = finding.getRuleCode() == null ? "" : finding.getRuleCode().toLowerCase(Locale.ROOT);
        return ruleCode.contains("sql") && ruleCode.contains("injection");
    }

    static boolean isNosqlInjectionFinding(UnifiedFinding finding) {
        String type = finding.getType() == null ? ""
                : finding.getType().trim().replace('-', '_').toUpperCase(Locale.ROOT);
        if (type.contains("NOSQL")) {
            return true;
        }
        String ruleCode = finding.getRuleCode() == null ? "" : finding.getRuleCode().toLowerCase(Locale.ROOT);
        return ruleCode.contains("nosql");
    }

    private void applyDefaults(AnalysisRequest request, AnalysisResult result, UnifiedFinding finding) {
        finding.setProjectId(request.getProjectId());
        finding.setAuditTaskId(request.getTaskId());
        if (!StringUtils.hasText(finding.getEngine())) {
            finding.setEngine(AnalysisEngineCodes.NODE_SAST);
        }
        if (finding.getProofStatus() == null) {
            finding.setProofStatus(FindingVerdict.CANDIDATE);
        }
        if (!StringUtils.hasText(finding.getFindingKey())) {
            finding.setFindingKey(UnifiedFindingFingerprint.compute(finding));
        }
    }
}
