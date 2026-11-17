package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.audit.SastRuleNeo4jEngine;
import com.codeaudit.code_audit_backend.audit.SastRuleVersioning;
import com.codeaudit.code_audit_backend.scan.CallGraphSemanticProfileProvider;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

@Service
@RequiredArgsConstructor
@Slf4j
public class ScanScopeVersionService {

    private final SastRuleService sastRuleService;
    private final CallGraphSemanticProfileProvider callGraphSemanticProfileProvider;

    @Value("${scan.analysis.default-engine-model-version:default-engine-analysis-2}")
    private String defaultEngineModelVersion;

    @Value("${scan.analysis.java-deep-model-version:java-deep-contract-2}")
    private String javaDeepModelVersion;

    @Value("${scan.analysis.go-deep-model-version:go-deep-contract-2}")
    private String goDeepModelVersion;

    @Value("${scan.analysis.php-sast-model-version:php-sast-contract-2}")
    private String phpSastModelVersion;

    @Value("${scan.analysis.node-sast-model-version:node-sast-contract-1}")
    private String nodeSastModelVersion;

    @Value("${scan.analysis.csharp-sast-model-version:csharp-sast-contract-3}")
    private String csharpSastModelVersion;

    @Value("${scan.analysis.cpp-sast-model-version:cpp-sast-contract-1}")
    private String cppSastModelVersion;

    @Value("${scan.analysis.external-engine-model-version:external-engine-contract-1}")
    private String externalEngineModelVersion;

    /** 在任务入队前冻结版本；失败时保留 null，使该任务无法复用历史结果。 */
    public void capture(String engine, String language, ScanOptions options) {
        if (options == null) {
            return;
        }
        String normalizedEngine = AnalysisEngineCodes.normalize(engine);
        options.setAnalysisModelVersion(resolveModelVersion(normalizedEngine));
        try {
            options.setCallGraphSemanticVersion(
                    callGraphSemanticProfileProvider.resolve(options, null).getFingerprint());
        } catch (Exception e) {
            options.setCallGraphSemanticVersion(null);
            log.warn("无法冻结调用图语义版本，当前任务将禁用结果复用 engine={}: {}",
                    normalizedEngine, e.getMessage());
        }
        if (!AnalysisEngineCodes.isInternalFast(normalizedEngine)) {
            options.setRuleSetVersion("not-applicable:" + normalizedEngine);
            return;
        }
        try {
            options.setRuleSetVersion(SastRuleVersioning.ruleSetVersion(
                    sastRuleService.getEnabledRulesForLanguage(language)));
        } catch (Exception e) {
            options.setRuleSetVersion(null);
            log.warn("无法冻结默认引擎规则集版本，当前任务将禁用结果复用 engine={} language={}: {}",
                    normalizedEngine, language, e.getMessage());
        }
    }

    private String resolveModelVersion(String normalizedEngine) {
        if (AnalysisEngineCodes.isInternalFast(normalizedEngine)) {
            // 污点算法版本必须并入：identical-replay/增量基线会原样克隆 proofStatus 与
            // confidenceScore，污点判定/可信度语义一变，历史基线必须整体失效重扫覆盖。
            return normalized(defaultEngineModelVersion, "default-engine-analysis-2")
                    + "+taint:" + SastRuleNeo4jEngine.taintAlgorithmVersion();
        }
        if (AnalysisEngineCodes.isJavaDeep(normalizedEngine)) {
            return normalized(javaDeepModelVersion, "java-deep-contract-2");
        }
        if (AnalysisEngineCodes.isGoDeep(normalizedEngine)) {
            return normalized(goDeepModelVersion, "go-deep-contract-2");
        }
        if (AnalysisEngineCodes.isPhpSast(normalizedEngine)) {
            return normalized(phpSastModelVersion, "php-sast-contract-2");
        }
        if (AnalysisEngineCodes.isNodeSast(normalizedEngine)) {
            return normalized(nodeSastModelVersion, "node-sast-contract-1");
        }
        if (AnalysisEngineCodes.isCsharpSast(normalizedEngine)) {
            return normalized(csharpSastModelVersion, "csharp-sast-contract-3");
        }
        if (AnalysisEngineCodes.isCppSast(normalizedEngine)) {
            // 独立 contract 键（C# 方案教训：勿抄 PHP 走 external 回退拼串）
            return normalized(cppSastModelVersion, "cpp-sast-contract-1");
        }
        return normalized(externalEngineModelVersion, "external-engine-contract-1")
                + ":" + normalizedEngine;
    }

    private static String normalized(String value, String fallback) {
        return StringUtils.hasText(value) ? value.trim() : fallback;
    }
}
