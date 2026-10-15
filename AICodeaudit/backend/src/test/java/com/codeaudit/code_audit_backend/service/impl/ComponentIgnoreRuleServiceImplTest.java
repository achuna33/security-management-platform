package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.ComponentIgnoreRule;
import com.codeaudit.code_audit_backend.repository.ComponentIgnoreRuleRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ComponentIgnoreRuleServiceImplTest {

    @Mock
    private ComponentIgnoreRuleRepository repository;

    @InjectMocks
    private ComponentIgnoreRuleServiceImpl service;

    @BeforeEach
    void setUp() {
        lenient().when(repository.save(any(ComponentIgnoreRule.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));
    }

    @Test
    void createNormalizesEcosystemAndComponentName() {
        when(repository.existsByEcosystemAndComponentName(anyString(), anyString())).thenReturn(false);
        ComponentIgnoreRule rule = new ComponentIgnoreRule();
        rule.setEcosystem(" maven ");
        rule.setComponentName(" spring-core ");
        ComponentIgnoreRule created = service.create(rule);
        assertEquals("MAVEN", created.getEcosystem());
        assertEquals("spring-core", created.getComponentName());
        assertTrue(created.isEnabled());
    }

    @Test
    void createRejectsDuplicateAndInvalidInput() {
        when(repository.existsByEcosystemAndComponentName("MAVEN", "spring-core")).thenReturn(true);
        ComponentIgnoreRule duplicate = new ComponentIgnoreRule();
        duplicate.setEcosystem("MAVEN");
        duplicate.setComponentName("spring-core");
        assertThrows(IllegalArgumentException.class, () -> service.create(duplicate));

        lenient().when(repository.existsByEcosystemAndComponentName(anyString(), anyString())).thenReturn(false);
        ComponentIgnoreRule badEcosystem = new ComponentIgnoreRule();
        badEcosystem.setEcosystem("PYTHON");
        badEcosystem.setComponentName("flask");
        assertThrows(IllegalArgumentException.class, () -> service.create(badEcosystem));

        ComponentIgnoreRule pathTraversal = new ComponentIgnoreRule();
        pathTraversal.setEcosystem("NPM");
        pathTraversal.setComponentName("../etc");
        assertThrows(IllegalArgumentException.class, () -> service.create(pathTraversal));

        ComponentIgnoreRule blank = new ComponentIgnoreRule();
        blank.setEcosystem("NPM");
        blank.setComponentName("  ");
        assertThrows(IllegalArgumentException.class, () -> service.create(blank));
    }

    @Test
    void updateRejectsConflictWithOtherRule() {
        ComponentIgnoreRule existing = new ComponentIgnoreRule();
        existing.setId(1L);
        when(repository.findById(1L)).thenReturn(Optional.of(existing));
        when(repository.existsByEcosystemAndComponentNameAndIdNot("NPM", "lodash", 1L)).thenReturn(true);
        ComponentIgnoreRule update = new ComponentIgnoreRule();
        update.setEcosystem("NPM");
        update.setComponentName("lodash");
        assertThrows(IllegalArgumentException.class, () -> service.update(1L, update));
    }

    @Test
    void deleteMissingThrowsNotFound() {
        when(repository.existsById(anyLong())).thenReturn(false);
        assertThrows(RuntimeException.class, () -> service.delete(99L));
    }
}
