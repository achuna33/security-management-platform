package com.codeaudit.code_audit_backend.analysis.rule;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.AnalysisMetrics;
import com.codeaudit.code_audit_backend.analysis.AnalysisProfile;
import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.analysis.worker.GoDeepWorkerClient;
import com.codeaudit.code_audit_backend.dto.GoDeepRulePreviewRequest;
import com.codeaudit.code_audit_backend.dto.GoDeepRulePreviewResponse;
import com.codeaudit.code_audit_backend.entity.SastRule;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Go 高精度引擎规则试跑：单条规则 + 内联样例代码，经 GO_DEEP Worker
 * 的 inlineTextArtifacts 通道执行并返回命中结果。
 */
@Service
@RequiredArgsConstructor
public class GoDeepRulePreviewService {

    private static final int MAX_SAMPLE_CODE_CHARS = 200000;
    private static final int PREVIEW_TIMEOUT_SECONDS = 60;

    private final GoDeepRulePackService rulePackService;
    private final GoDeepRuleFieldValidator fieldValidator;
    private final GoDeepWorkerClient workerClient;

    public GoDeepRulePreviewResponse preview(GoDeepRulePreviewRequest request) {
        validateRequest(request);
        if (!workerClient.remoteAvailable()) {
            throw new IllegalStateException("GO_DEEP Worker 未启用，无法执行规则试跑");
        }
        SastRule rule = toRule(request);
        fieldValidator.validate(rule);
        GoDeepRulePack rulePack = rulePackService.buildPreviewRulePack(rule);
        AnalysisResult result = workerClient.preview(buildAnalysisRequest(request, rulePack));
        return toResponse(result, rulePack);
    }

    private void validateRequest(GoDeepRulePreviewRequest request) {
        if (request == null) {
            throw new IllegalArgumentException("试跑请求不能为空");
        }
        if (!StringUtils.hasText(request.getPattern()) && !StringUtils.hasText(request.getMethodSinkPattern())) {
            throw new IllegalArgumentException("规则代码或 Method Sink 正则至少填写一个");
        }
        if (!StringUtils.hasText(request.getSampleCode())) {
            throw new IllegalArgumentException("请填写 Go 规则试跑样例代码（须为带 package 子句的完整 .go 文件）");
        }
        if (request.getSampleCode().length() > MAX_SAMPLE_CODE_CHARS) {
            throw new IllegalArgumentException("样例代码过大，最多允许 " + MAX_SAMPLE_CODE_CHARS + " 字符");
        }
    }

    private SastRule toRule(GoDeepRulePreviewRequest request) {
        SastRule rule = new SastRule();
        rule.setId(0L);
        rule.setRuleName(StringUtils.hasText(request.getRuleName()) ? request.getRuleName().trim() : "GoDeep 试跑规则");
        rule.setRuleDescription(request.getRuleDescription());
        rule.setSeverity(StringUtils.hasText(request.getSeverity()) ? request.getSeverity().trim() : "HIGH");
        rule.setRuleType(StringUtils.hasText(request.getRuleType()) ? request.getRuleType().trim() : "go_deep_preview");
        rule.setLanguage("go");
        rule.setPattern(StringUtils.hasText(request.getPattern())
                ? request.getPattern().trim() : request.getMethodSinkPattern().trim());
        rule.setMethodSinkPattern(request.getMethodSinkPattern());
        rule.setSourcePattern(request.getSourcePattern());
        rule.setSanitizerPattern(request.getSanitizerPattern());
        rule.setJavaDeepOptionsJson(request.getJavaDeepOptionsJson());
        rule.setEnabled(true);
        return rule;
    }

    private AnalysisRequest buildAnalysisRequest(GoDeepRulePreviewRequest request, GoDeepRulePack rulePack) {
        Map<String, Object> analyzerOptions = new HashMap<String, Object>();
        analyzerOptions.put(GoDeepRulePackService.OPTION_RULE_PACK, rulePack);
        Map<String, Object> inline = new LinkedHashMap<String, Object>();
        inline.put("path", StringUtils.hasText(request.getSamplePath()) ? request.getSamplePath().trim() : "Preview.go");
        inline.put("content", request.getSampleCode());
        analyzerOptions.put("inlineTextArtifacts", Collections.singletonList(inline));
        Map<String, Object> options = new LinkedHashMap<String, Object>();
        options.put("timeoutSeconds", PREVIEW_TIMEOUT_SECONDS);
        analyzerOptions.put("options", options);

        List<String> ruleCodes = new ArrayList<String>();
        if (rulePack != null && rulePack.getRules() != null) {
            for (GoDeepRuleSpec spec : rulePack.getRules()) {
                if (spec != null && StringUtils.hasText(spec.getRuleCode())) {
                    ruleCodes.add(spec.getRuleCode());
                }
            }
        }

        return AnalysisRequest.builder()
                .analysisRunId("preview:GO_DEEP:" + System.currentTimeMillis())
                .engine(AnalysisEngineCodes.GO_DEEP)
                .language("go")
                .profile(AnalysisProfile.DEEP.name())
                .modelPackVersion(rulePack != null ? rulePack.getVersion() : null)
                .ruleCodes(ruleCodes)
                .analyzerOptions(analyzerOptions)
                .build();
    }

    @SuppressWarnings("unchecked")
    private GoDeepRulePreviewResponse toResponse(AnalysisResult result, GoDeepRulePack rulePack) {
        Map<String, Object> metrics = new LinkedHashMap<String, Object>();
        if (result != null && result.getMetrics() != null) {
            AnalysisMetrics rawMetrics = result.getMetrics();
            if (rawMetrics.getStageMetrics() != null) {
                metrics.putAll(rawMetrics.getStageMetrics());
            }
            metrics.put("elapsedMs", rawMetrics.getElapsedMs());
            metrics.put("candidateFindingCount", rawMetrics.getCandidateFindingCount());
            metrics.put("ruleGroupCount", rawMetrics.getRuleGroupCount());
        }

        List<Map<String, Object>> findings = new ArrayList<Map<String, Object>>();
        int proven = 0;
        int candidate = 0;
        if (result != null && result.getFindings() != null) {
            for (UnifiedFinding finding : result.getFindings()) {
                if (finding == null) {
                    continue;
                }
                Map<String, Object> row = new LinkedHashMap<String, Object>();
                row.put("ruleCode", finding.getRuleCode());
                row.put("title", finding.getTitle());
                row.put("description", finding.getDescription());
                row.put("severity", finding.getSeverity());
                row.put("file", finding.getFile());
                row.put("line", finding.getLine());
                row.put("methodName", finding.getMethodName());
                row.put("proofStatus", finding.getProofStatus() != null
                        ? finding.getProofStatus().name() : null);
                row.put("confidenceScore", finding.getConfidenceScore());
                row.put("evidence", finding.getEvidence());
                findings.add(row);
                if (finding.getProofStatus() == FindingVerdict.PROVEN) {
                    proven++;
                } else {
                    candidate++;
                }
            }
        }
        return GoDeepRulePreviewResponse.builder()
                .success(true)
                .message(findings.isEmpty() ? "试跑完成，未命中样例代码" : "试跑完成，已命中样例代码")
                .rulePackVersion(rulePack != null ? rulePack.getVersion() : null)
                .findingCount(findings.size())
                .provenFindingCount(proven)
                .candidateFindingCount(candidate)
                .findings(findings)
                .metrics(metrics)
                .warnings(result != null && result.getWarnings() != null
                        ? (List<Object>) (List<?>) result.getWarnings()
                        : Collections.emptyList())
                .build();
    }
}
