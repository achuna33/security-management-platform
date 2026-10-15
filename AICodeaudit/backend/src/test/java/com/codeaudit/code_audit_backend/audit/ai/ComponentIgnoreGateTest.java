package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.service.ComponentIgnoreRuleService;
import com.codeaudit.code_audit_backend.utils.archive.ComponentIgnoreMatcher;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

/**
 * 组件忽略名单 AI 豁免闸门：依赖路径命中不派发 LLM；SCA 组件漏洞（file=组件名）不受影响。
 */
@ExtendWith(MockitoExtension.class)
class ComponentIgnoreGateTest {

    @Mock
    private ComponentIgnoreRuleService service;

    private static ComponentIgnoreMatcher.RuleEntry rule(String ecosystem, String name) {
        return ComponentIgnoreMatcher.entry(ecosystem, name);
    }

    @Test
    void exemptsDependencyCodePathsOnList() {
        when(service.findEnabledEntries()).thenReturn(Arrays.asList(
                rule("MAVEN", "spring-core"),
                rule("NPM", "lodash")));
        ComponentIgnoreGate gate = ComponentIgnoreGate.load(service);
        assertTrue(gate.isExempt("libs/spring-core-5.3.20.jar!com/foo/Bar.class"));
        assertTrue(gate.isExempt("BOOT-INF/lib/spring-core-5.3.20.jar!/com/foo/Bar.class"));
        assertTrue(gate.isExempt("node_modules/lodash/lodash.js"));
    }

    @Test
    void keepsSourceCodeAndScaComponentFindings() {
        when(service.findEnabledEntries()).thenReturn(Collections.singletonList(
                rule("MAVEN", "spring-core")));
        ComponentIgnoreGate gate = ComponentIgnoreGate.load(service);
        // 业务源码不豁免
        assertFalse(gate.isExempt("src/main/java/com/biz/OrderController.java"));
        // SCA 组件漏洞 file=组件名（非路径），不受名单影响
        assertFalse(gate.isExempt("org.springframework:spring-core"));
        assertFalse(gate.isExempt("lodash"));
    }

    @Test
    void nullServiceOrFailureDegradesToEmptyGate() {
        assertTrue(ComponentIgnoreGate.load(null).isEmpty());
        when(service.findEnabledEntries()).thenThrow(new RuntimeException("db down"));
        ComponentIgnoreGate gate = ComponentIgnoreGate.load(service);
        assertTrue(gate.isEmpty());
        assertFalse(gate.isExempt("node_modules/lodash/lodash.js"));
        assertEquals("COMPONENT_IGNORE_EXEMPT", ComponentIgnoreGate.EXEMPT_CODE);
    }
}
