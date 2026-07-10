package com.codeaudit.code_audit_backend.scan;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CallGraphParseServiceTest {

    @Test
    void javaSourceGraphSwitchDefaultsToAst() {
        assertEquals("AST", CallGraphParseService.resolveJavaSourceGraphSwitch(null));
        assertEquals("AST", CallGraphParseService.resolveJavaSourceGraphSwitch(""));
        assertEquals("AST", CallGraphParseService.resolveJavaSourceGraphSwitch("  "));
    }

    @Test
    void javaSourceGraphSwitchKeepsSupportedAlgorithms() {
        assertEquals("AST", CallGraphParseService.resolveJavaSourceGraphSwitch("ast"));
        assertEquals("JavaParser", CallGraphParseService.resolveJavaSourceGraphSwitch(" JavaParser "));
    }

    @Test
    void javaSourceGraphSwitchInvalidValueFallsBackToAst() {
        assertEquals("AST", CallGraphParseService.resolveJavaSourceGraphSwitch("legacy-parser"));
        assertTrue(CallGraphParseService.isInvalidJavaSourceGraphSwitch("legacy-parser"));
        assertFalse(CallGraphParseService.isInvalidJavaSourceGraphSwitch("AST"));
        assertFalse(CallGraphParseService.isInvalidJavaSourceGraphSwitch("JavaParser"));
        assertFalse(CallGraphParseService.isInvalidJavaSourceGraphSwitch(null));
    }
}
