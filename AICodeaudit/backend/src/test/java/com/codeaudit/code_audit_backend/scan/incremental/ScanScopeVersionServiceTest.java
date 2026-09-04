package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.audit.SastRuleNeo4jEngine;
import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.scan.CallGraphSemanticProfile;
import com.codeaudit.code_audit_backend.scan.CallGraphSemanticProfileProvider;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ScanScopeVersionServiceTest {

    @Mock
    private SastRuleService sastRuleService;

    @Mock
    private CallGraphSemanticProfileProvider callGraphSemanticProfileProvider;

    @InjectMocks
    private ScanScopeVersionService service;

    @Test
    void captureFreezesEnabledRuleSetAndAnalysisModel() {
        ReflectionTestUtils.setField(service, "defaultEngineModelVersion", "model-v2");
        SastRule rule = new SastRule();
        rule.setId(1L);
        rule.setRuleName("command injection");
        rule.setLanguage("java");
        rule.setEnabled(true);
        when(sastRuleService.getEnabledRulesForLanguage("java"))
                .thenReturn(Collections.singletonList(rule));
        when(callGraphSemanticProfileProvider.resolve(any(ScanOptions.class), isNull()))
                .thenReturn(profile());
        ScanOptions options = new ScanOptions();

        service.capture("INTERNAL", "java", options);

        // 污点算法版本必须并入模型版本：语义变化后 identical-replay/增量基线自动失效，
        // 重扫才能用新的 proofStatus/confidenceScore 覆盖旧值。
        assertEquals("model-v2+taint:" + SastRuleNeo4jEngine.taintAlgorithmVersion(),
                options.getAnalysisModelVersion());
        assertNotNull(options.getRuleSetVersion());
        assertEquals(64, options.getRuleSetVersion().length());
        assertEquals(profile().getFingerprint(), options.getCallGraphSemanticVersion());
    }

    @Test
    void captureRuleFailureDisablesResultReuse() {
        ReflectionTestUtils.setField(service, "defaultEngineModelVersion", "model-v2");
        when(sastRuleService.getEnabledRulesForLanguage("java"))
                .thenThrow(new IllegalStateException("db unavailable"));
        when(callGraphSemanticProfileProvider.resolve(any(ScanOptions.class), isNull()))
                .thenReturn(profile());
        ScanOptions options = new ScanOptions();

        service.capture("INTERNAL", "java", options);

        assertEquals("model-v2+taint:" + SastRuleNeo4jEngine.taintAlgorithmVersion(),
                options.getAnalysisModelVersion());
        assertNull(options.getRuleSetVersion());
    }

    private static CallGraphSemanticProfile profile() {
        return new CallGraphSemanticProfile(
                "AST", "parser-2", "schema-2", "reflection-1", "framework-1",
                "classpath-1", false, 1, true, 12, true, 5, false,
                Collections.<String>emptyList(), Collections.<String>emptyList());
    }
}
