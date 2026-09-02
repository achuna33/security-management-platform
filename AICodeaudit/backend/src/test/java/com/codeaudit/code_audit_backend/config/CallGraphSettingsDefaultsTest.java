package com.codeaudit.code_audit_backend.config;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class CallGraphSettingsDefaultsTest {

    @Test
    void defaultJavaSourceGraphIsAst() {
        assertEquals("AST", CallGraphSettingsDefaults.DEFAULT_JAVA_SOURCE_GRAPH);
        assertEquals("AST", CallGraphSettingsDefaults.normalizeJavaSourceGraphAlgorithm(null));
        assertEquals("AST", CallGraphSettingsDefaults.normalizeJavaSourceGraphAlgorithm("ast"));
        assertEquals("JavaParser", CallGraphSettingsDefaults.normalizeJavaSourceGraphAlgorithm("JavaParser"));
        assertEquals("AST", CallGraphSettingsDefaults.normalizeJavaSourceGraphAlgorithm("invalid"));
    }
}
