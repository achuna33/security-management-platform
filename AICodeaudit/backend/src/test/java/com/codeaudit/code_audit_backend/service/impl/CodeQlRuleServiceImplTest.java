package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.CodeQlRule;
import com.codeaudit.code_audit_backend.entity.VulnerabilityType;
import com.codeaudit.code_audit_backend.repository.CodeQlRuleRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityTypeRepository;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class CodeQlRuleServiceImplTest {

    @Test
    void createRuleCanonicalizesKnownType() {
        CodeQlRuleRepository rules = mock(CodeQlRuleRepository.class);
        when(rules.findByRuleName("xss-q")).thenReturn(null);
        when(rules.save(any(CodeQlRule.class))).thenAnswer(invocation -> invocation.getArgument(0));
        CodeQlRuleServiceImpl service = new CodeQlRuleServiceImpl(rules, mock(VulnerabilityTypeRepository.class));

        CodeQlRule rule = new CodeQlRule();
        rule.setRuleName("xss-q");
        rule.setSeverity("HIGH");
        rule.setRuleType("xss");
        rule.setCodeqlQuery("import java");

        CodeQlRule saved = service.createRule(rule);
        assertEquals("XSS", saved.getRuleType());
    }

    @Test
    void createRuleRejectsUnknownTypeWhenDictionaryExists() {
        CodeQlRuleRepository rules = mock(CodeQlRuleRepository.class);
        when(rules.findByRuleName("bad")).thenReturn(null);
        VulnerabilityTypeRepository types = mock(VulnerabilityTypeRepository.class);
        when(types.count()).thenReturn(3L);
        when(types.findByTypeNameIgnoreCase("not-a-type")).thenReturn(null);
        CodeQlRuleServiceImpl service = new CodeQlRuleServiceImpl(rules, types);

        CodeQlRule rule = new CodeQlRule();
        rule.setRuleName("bad");
        rule.setSeverity("HIGH");
        rule.setRuleType("not-a-type");
        rule.setCodeqlQuery("import java");

        assertThrows(IllegalArgumentException.class, () -> service.createRule(rule));
    }

    @Test
    void updateRuleAllowsExistingDisabledCustomType() {
        CodeQlRule existing = new CodeQlRule();
        existing.setId(8L);
        existing.setRuleName("legacy");
        existing.setRuleType("custom-old");
        existing.setSeverity("LOW");
        CodeQlRuleRepository rules = mock(CodeQlRuleRepository.class);
        when(rules.findById(8L)).thenReturn(java.util.Optional.of(existing));
        when(rules.findByRuleName("legacy")).thenReturn(existing);
        when(rules.save(any(CodeQlRule.class))).thenAnswer(invocation -> invocation.getArgument(0));
        VulnerabilityTypeRepository types = mock(VulnerabilityTypeRepository.class);
        when(types.count()).thenReturn(1L);
        VulnerabilityType disabled = new VulnerabilityType();
        disabled.setTypeName("custom-old");
        disabled.setEnabled(false);
        when(types.findByTypeNameIgnoreCase("custom-old")).thenReturn(disabled);
        CodeQlRuleServiceImpl service = new CodeQlRuleServiceImpl(rules, types);

        CodeQlRule update = new CodeQlRule();
        update.setRuleName("legacy");
        update.setSeverity("LOW");
        update.setRuleType("custom-old");
        update.setEnabled(true);

        assertEquals("custom-old", service.updateRule(8L, update).getRuleType());
    }
}
