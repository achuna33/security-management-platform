package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CallGraphParseServiceTest {

    @TempDir
    Path tempDir;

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

    @Test
    void readDirectoryEntriesRejectsOversizedCallGraphEntry() throws Exception {
        Path root = Files.createDirectories(tempDir.resolve("artifact"));
        Files.write(root.resolve("Huge.java"), new byte[16]);

        IOException error = assertThrows(
                IOException.class,
                () -> callGraphParseService().readDirectoryEntries(
                        root,
                        Collections.<String>emptyList(),
                        8L,
                        64L));

        assertTrue(error.getMessage().contains("entry exceeds max size"));
    }

    @Test
    void readDirectoryEntriesRejectsCallGraphEntriesOverTotalBudget() throws Exception {
        Path root = Files.createDirectories(tempDir.resolve("artifact"));
        Files.write(root.resolve("One.java"), new byte[6]);
        Files.write(root.resolve("Two.class"), new byte[6]);

        IOException error = assertThrows(
                IOException.class,
                () -> callGraphParseService().readDirectoryEntries(
                        root,
                        Collections.<String>emptyList(),
                        8L,
                        10L));

        assertTrue(error.getMessage().contains("total max size"));
    }

    private CallGraphParseService callGraphParseService() {
        return new CallGraphParseService(
                null,
                null,
                null,
                null,
                new CallGraphRuntimeConfig(1, "full"),
                null);
    }
}
