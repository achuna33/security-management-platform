package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.audit.detector.GoSsrfDetector;
import com.codeaudit.code_audit_backend.audit.detector.SecurityIssueDetector;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class SimpleAuditEngineGoRuleStatusTest {

    @Test
    void auditArtifactSecurityRules_keepsGoFindingWhenRuleCatalogMissing() {
        SastRuleService ruleService = mock(SastRuleService.class);
        when(ruleService.getRulesByLanguage("go")).thenReturn(Collections.<SastRule>emptyList());
        SimpleAuditEngine engine = engine(ruleService);

        List<VulnerabilityDTO> findings = engine.auditArtifactSecurityRules(ssrfCode(), "go", "handler.go");

        assertFalse(findings.isEmpty());
        assertEquals("go-ssrf", findings.get(0).getSlink());
    }

    @Test
    void auditArtifactSecurityRules_filtersDisabledGoRuleBySlinkPattern() {
        SastRuleService ruleService = mock(SastRuleService.class);
        when(ruleService.getRulesByLanguage("go")).thenReturn(Collections.singletonList(goRule("go-ssrf", false)));
        SimpleAuditEngine engine = engine(ruleService);

        List<VulnerabilityDTO> findings = engine.auditArtifactSecurityRules(ssrfCode(), "go", "handler.go");

        assertTrue(findings.isEmpty());
    }

    @Test
    void auditArtifactSecurityRules_keepsEnabledGoRuleBySlinkPattern() {
        SastRuleService ruleService = mock(SastRuleService.class);
        when(ruleService.getRulesByLanguage("go")).thenReturn(Collections.singletonList(goRule("go-ssrf", true)));
        SimpleAuditEngine engine = engine(ruleService);

        List<VulnerabilityDTO> findings = engine.auditArtifactSecurityRules(ssrfCode(), "go", "handler.go");

        assertFalse(findings.isEmpty());
        assertEquals("go-ssrf", findings.get(0).getSlink());
    }

    private SimpleAuditEngine engine(SastRuleService ruleService) {
        return new SimpleAuditEngine(
                Collections.<SecurityIssueDetector>singletonList(new GoSsrfDetector()),
                ruleService);
    }

    private SastRule goRule(String pattern, boolean enabled) {
        SastRule rule = new SastRule();
        rule.setLanguage("go");
        rule.setRuleName(pattern);
        rule.setRuleType("SSRF");
        rule.setSeverity("HIGH");
        rule.setPattern(pattern);
        rule.setEnabled(enabled);
        return rule;
    }

    private String ssrfCode() {
        return "package demo\n"
                + "import \"net/http\"\n"
                + "func proxy(r *http.Request) {\n"
                + "  target := r.URL.Query().Get(\"url\")\n"
                + "  http.Get(target)\n"
                + "}\n";
    }
}
