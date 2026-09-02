package com.codeaudit.code_audit_backend.analysis.rule;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.AnalysisMetrics;
import com.codeaudit.code_audit_backend.analysis.AnalysisProfile;
import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.worker.JavaDeepWorkerClient;
import com.codeaudit.code_audit_backend.dto.JavaDeepRulePreviewRequest;
import com.codeaudit.code_audit_backend.dto.JavaDeepRulePreviewResponse;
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

@Service
@RequiredArgsConstructor
public class JavaDeepRulePreviewService {

    private static final int MAX_SAMPLE_CODE_CHARS = 200000;

    private final JavaDeepRulePackService rulePackService;
    private final JavaDeepRuleFieldValidator fieldValidator;
    private final JavaDeepWorkerClient workerClient;

    public JavaDeepRulePreviewResponse preview(JavaDeepRulePreviewRequest request) {
        validateRequest(request);
        if (!workerClient.remoteAvailable()) {
            throw new IllegalStateException("JAVA_DEEP Worker 未启用，无法执行规则试跑");
        }
        SastRule rule = toRule(request);
        fieldValidator.validate(rule);
        JavaDeepRulePack rulePack = rulePackService.buildPreviewRulePack(rule);
        AnalysisRequest analysisRequest = buildAnalysisRequest(request, rulePack);
        AnalysisResult result = workerClient.preview(analysisRequest);
        return toResponse(result, rulePack);
    }

    private void validateRequest(JavaDeepRulePreviewRequest request) {
        if (request == null) {
            throw new IllegalArgumentException("试跑请求不能为空");
        }
        if (!StringUtils.hasText(request.getPattern()) && !StringUtils.hasText(request.getJavaDeepSinkPatterns())) {
            throw new IllegalArgumentException("规则模式或 JavaDeep Sink patterns 至少填写一个");
        }
        if (!StringUtils.hasText(request.getSampleCode())) {
            throw new IllegalArgumentException("请填写 JavaDeep 试跑样例代码");
        }
        if (request.getSampleCode().length() > MAX_SAMPLE_CODE_CHARS) {
            throw new IllegalArgumentException("样例代码过大，最多允许 " + MAX_SAMPLE_CODE_CHARS + " 字符");
        }
    }

    private SastRule toRule(JavaDeepRulePreviewRequest request) {
        SastRule rule = new SastRule();
        rule.setId(0L);
        rule.setRuleName(StringUtils.hasText(request.getRuleName()) ? request.getRuleName().trim() : "JavaDeep 试跑规则");
        rule.setRuleDescription(request.getRuleDescription());
        rule.setSeverity(StringUtils.hasText(request.getSeverity()) ? request.getSeverity().trim() : "MEDIUM");
        rule.setRuleType(StringUtils.hasText(request.getRuleType()) ? request.getRuleType().trim() : "java_deep_preview");
        rule.setPattern(StringUtils.hasText(request.getPattern()) ? request.getPattern().trim() : request.getJavaDeepSinkPatterns().trim());
        rule.setCallChainLimit(request.getCallChainLimit());
        rule.setJavaDeepSourcePatterns(request.getJavaDeepSourcePatterns());
        rule.setJavaDeepSinkPatterns(request.getJavaDeepSinkPatterns());
        rule.setJavaDeepSanitizerPatterns(request.getJavaDeepSanitizerPatterns());
        rule.setJavaDeepOptionsJson(request.getJavaDeepOptionsJson());
        rule.setEnabled(true);
        return rule;
    }

    private AnalysisRequest buildAnalysisRequest(JavaDeepRulePreviewRequest request, JavaDeepRulePack rulePack) {
        Map<String, Object> analyzerOptions = new HashMap<String, Object>();
        analyzerOptions.put(JavaDeepRulePackService.OPTION_RULE_PACK, rulePack);
        Map<String, Object> inline = new LinkedHashMap<String, Object>();
        inline.put("path", StringUtils.hasText(request.getSamplePath()) ? request.getSamplePath().trim() : "Preview.java");
        inline.put("content", request.getSampleCode());
        analyzerOptions.put("inlineTextArtifacts", Collections.singletonList(inline));

        return AnalysisRequest.builder()
                .analysisRunId("preview:JAVA_DEEP:" + System.currentTimeMillis())
                .engine(AnalysisEngineCodes.JAVA_DEEP)
                .language("java")
                .profile(AnalysisProfile.DEEP.name())
                .modelPackVersion(rulePack.getVersion())
                .ruleCodes(extractRuleCodes(rulePack))
                .analyzerOptions(analyzerOptions)
                .build();
    }

    private List<String> extractRuleCodes(JavaDeepRulePack rulePack) {
        if (rulePack == null || rulePack.getRules() == null) {
            return Collections.emptyList();
        }
        List<String> codes = new ArrayList<String>();
        for (JavaDeepRuleSpec spec : rulePack.getRules()) {
            if (spec != null && StringUtils.hasText(spec.getRuleCode())) {
                codes.add(spec.getRuleCode());
            }
        }
        return codes;
    }

    @SuppressWarnings("unchecked")
    private JavaDeepRulePreviewResponse toResponse(AnalysisResult result, JavaDeepRulePack rulePack) {
        Map<String, Object> metrics = new LinkedHashMap<String, Object>();
        int findingCount = 0;
        if (result != null && result.getMetrics() != null) {
            AnalysisMetrics rawMetrics = result.getMetrics();
            findingCount = rawMetrics.getCandidateFindingCount();
            if (rawMetrics.getStageMetrics() != null) {
                metrics.putAll(rawMetrics.getStageMetrics());
            }
            metrics.put("elapsedMs", rawMetrics.getElapsedMs());
            metrics.put("candidateFindingCount", rawMetrics.getCandidateFindingCount());
            metrics.put("ruleGroupCount", rawMetrics.getRuleGroupCount());
        }

        List<Map<String, Object>> findings = new ArrayList<Map<String, Object>>();
        if (result != null && result.getLegacyRuleResults() != null) {
            for (List<Map<String, Object>> rows : result.getLegacyRuleResults().values()) {
                if (rows != null) {
                    findings.addAll(rows);
                }
            }
        }
        int proven = number(metrics.get("provenFindingCount"));
        int candidateOnly = number(metrics.get("candidateOnlyFindingCount"));
        if (findingCount == 0) {
            findingCount = findings.size();
        }
        return JavaDeepRulePreviewResponse.builder()
                .success(true)
                .message(findings.isEmpty() ? "试跑完成，未命中样例代码" : "试跑完成，已命中样例代码")
                .rulePackVersion(rulePack != null ? rulePack.getVersion() : null)
                .findingCount(findingCount)
                .provenFindingCount(proven)
                .candidateFindingCount(candidateOnly)
                .findings(findings)
                .metrics(metrics)
                .warnings(result != null && result.getWarnings() != null
                        ? (List<Object>) (List<?>) result.getWarnings()
                        : Collections.emptyList())
                .build();
    }

    private int number(Object value) {
        if (value instanceof Number) {
            return ((Number) value).intValue();
        }
        return 0;
    }
}
