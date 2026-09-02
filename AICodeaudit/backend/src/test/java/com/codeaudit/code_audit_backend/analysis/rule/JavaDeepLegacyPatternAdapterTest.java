package com.codeaudit.code_audit_backend.analysis.rule;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JavaDeepLegacyPatternAdapterTest {

    @Test
    void adaptsRuntimeExecDescriptor() {
        JavaDeepLegacyPatternAdapter.AdaptedPattern adapted = JavaDeepLegacyPatternAdapter.adapt(
                "java.lang.Runtime.exec(Ljava/lang/String;)Ljava/lang/Process;");

        assertNotNull(adapted);
        assertEquals("java.lang.Runtime", adapted.getOwner());
        assertEquals("exec", adapted.getMethod());
        assertEquals("(Ljava/lang/String;)Ljava/lang/Process;", adapted.getDescriptor());
        assertFalse(adapted.isConstructor());
        assertTrue(adapted.getSourcePattern().contains("getRuntime"));
    }

    @Test
    void adaptsAsmConstructorDescriptor() {
        JavaDeepLegacyPatternAdapter.AdaptedPattern adapted = JavaDeepLegacyPatternAdapter.adapt(
                "MethodInsn: 183 java.io.FileReader.<init> (Ljava/lang/String;)V");

        assertNotNull(adapted);
        assertEquals("java.io.FileReader", adapted.getOwner());
        assertEquals("<init>", adapted.getMethod());
        assertEquals("(Ljava/lang/String;)V", adapted.getDescriptor());
        assertTrue(adapted.isConstructor());
        assertTrue(adapted.getSourcePattern().contains("new"));
        assertTrue(adapted.getSourcePattern().contains("FileReader"));
    }

    @Test
    void leavesSourceRegexUnchanged() {
        assertNull(JavaDeepLegacyPatternAdapter.adapt("Runtime\\.getRuntime\\(\\)\\.exec"));
        assertNull(JavaDeepLegacyPatternAdapter.adapt("com.example.Service.run(value)"));
    }
}
