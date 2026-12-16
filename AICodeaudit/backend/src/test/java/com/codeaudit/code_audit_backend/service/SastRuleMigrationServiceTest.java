package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.analysis.rule.SastRuleSchemaValidator;
import com.codeaudit.code_audit_backend.dto.SastRuleMigrationReport;
import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.repository.SastRuleRepository;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class SastRuleMigrationServiceTest {

    @Test
    void dryRunReportsExactChangesWithoutMutatingRules() {
        SastRule known = rule(1L, "命令注入检测", "java", "Runtime\\.getRuntime\\(\\)\\.exec", true);
        SastRule manual = rule(2L, "历史 SQL 源码规则", "java", "SELECT.*FROM.*WHERE", true);
        SastRule invalid = rule(3L, "坏规则", "all", "[", true);
        SastRule go = rule(4L, "Go 规则", "go", "go-ssrf", true);
        SastRuleRepository repository = mock(SastRuleRepository.class);
        when(repository.findAll()).thenReturn(Arrays.asList(known, manual, invalid, go));

        SastRuleMigrationReport report = new SastRuleMigrationService(
                repository, new SastRuleSchemaValidator()).migrate(true);

        assertEquals(3, report.getTotal());
        assertEquals(1, report.getMigrated());
        assertEquals(1, report.getManualAction());
        assertEquals(1, report.getDisabled());
        assertEquals("Runtime\\.getRuntime\\(\\)\\.exec", report.getItems().get(0).getLegacyPattern());
        assertEquals("METHOD_SINK_MATCH_SET_CHANGES", report.getItems().get(0).getExpectedMatchChange());
        assertTrue(report.getItems().get(0).isEnabledAfter());
        assertEquals("NO_EXECUTION_AFTER_MIGRATION", report.getItems().get(1).getExpectedMatchChange());
        assertFalse(report.getItems().get(1).isEnabledAfter());
        assertEquals("SELECT.*FROM.*WHERE", report.getItems().get(1).getSourceCodePattern());
        verify(repository, never()).save(any(SastRule.class));
        assertTrue(known.getMethodSinkPattern() == null);
        assertTrue(manual.isEnabled());
    }

    @Test
    void applyMigratesKnownRuleAndDisablesUnclearOrInvalidRules() {
        SastRule known = rule(1L, "命令注入检测", "java", "Runtime\\.getRuntime\\(\\)\\.exec", true);
        SastRule manual = rule(2L, "历史 SQL 源码规则", "java", "SELECT.*FROM.*WHERE", true);
        SastRule invalid = rule(3L, "坏规则", "java", "[", true);
        invalid.setMethodSinkPattern("[");
        invalid.setSourcePattern("broken[");
        SastRuleRepository repository = mock(SastRuleRepository.class);
        when(repository.findAll()).thenReturn(Arrays.asList(known, manual, invalid));
        when(repository.save(any(SastRule.class))).thenAnswer(invocation -> invocation.getArgument(0));

        SastRuleMigrationReport report = new SastRuleMigrationService(
                repository, new SastRuleSchemaValidator()).migrate(false);

        assertFalse(report.isDryRun());
        assertEquals(Integer.valueOf(3), known.getRuleSchemaVersion());
        assertEquals(known.getMethodSinkPattern(), known.getPattern());
        assertTrue(known.isEnabled());
        assertFalse(manual.isEnabled());
        assertEquals("SELECT.*FROM.*WHERE", manual.getSourceCodePattern());
        assertFalse(invalid.isEnabled());
        assertEquals("[", invalid.getMethodSinkPattern());
        assertEquals("broken[", invalid.getSourcePattern());
        verify(repository, times(3)).save(any(SastRule.class));
    }

    private SastRule rule(Long id, String name, String language, String pattern, boolean enabled) {
        SastRule rule = new SastRule();
        rule.setId(id);
        rule.setRuleName(name);
        rule.setRuleDescription(name);
        rule.setLanguage(language);
        rule.setSeverity("HIGH");
        rule.setRuleType("TEST");
        rule.setPattern(pattern);
        rule.setEnabled(enabled);
        return rule;
    }
}
