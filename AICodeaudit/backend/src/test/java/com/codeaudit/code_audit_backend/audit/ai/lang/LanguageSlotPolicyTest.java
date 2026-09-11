package com.codeaudit.code_audit_backend.audit.ai.lang;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 灰度开关退役后的语言槽准入策略测试：
 * 槽位填充无条件允许（原 language-spec-in-inputs / language-slot-project-ids 已删除），
 * 仅保留 override 业务配置与配置语言归一准入。
 */
class LanguageSlotPolicyTest {

    private LanguageSlotPolicy policy;

    @BeforeEach
    void setUp() {
        policy = new LanguageSlotPolicy();
        ReflectionTestUtils.setField(policy, "languageOverrides", "34:go,99:php");
    }

    @Test
    void admit_allowsAllProjectsWithoutSwitch() {
        LanguageSlotPolicy.Admission a = policy.admit(1L, "java源码");
        assertTrue(a.shouldFill());
        assertEquals("java", a.getLanguage());
        assertEquals(LanguageSlotPolicy.Admission.Kind.ALLOW, a.getKind());
    }

    @Test
    void admit_allowsEmptyProjectLanguageForCtxFallback() {
        LanguageSlotPolicy.Admission a = policy.admit(12L, null);
        assertTrue(a.shouldFill());
        assertEquals("", a.getLanguage());
    }

    @Test
    void admit_allowsViaOverrideEvenIfProjectLanguageEmpty() {
        LanguageSlotPolicy.Admission a = policy.admit(34L, "  ");
        assertTrue(a.shouldFill());
        assertEquals("go", a.getLanguage());
    }

    @Test
    void admit_allowsUnknownLanguageCodeForDefaultSectionFallback() {
        // 未知语言归一为其小写短码原样透传,下游 LanguageSpecComposer 给 default 中立段
        LanguageSlotPolicy.Admission a = policy.admit(12L, "CSharp");
        assertTrue(a.shouldFill());
        assertEquals("csharp", a.getLanguage());
    }

    @Test
    void resolveConfiguredLanguage_overrideWins() {
        assertEquals("go", policy.resolveConfiguredLanguage(34L, "java"));
        assertEquals("php", policy.resolveConfiguredLanguage(99L, null));
        assertNull(policy.resolveConfiguredLanguage(12L, null));
        assertEquals("java", policy.resolveConfiguredLanguage(12L, "java"));
    }

    @Test
    void languageOverride_parsesMap() {
        assertEquals("go", policy.languageOverride(34L));
        assertNull(policy.languageOverride(12L));
    }
}
