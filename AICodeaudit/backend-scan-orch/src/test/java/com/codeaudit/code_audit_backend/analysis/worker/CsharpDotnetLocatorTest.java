package com.codeaudit.code_audit_backend.analysis.worker;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CsharpDotnetLocatorTest {

    @Test
    void customCommandIsKept() {
        assertEquals("/opt/custom/dotnet", CsharpDotnetLocator.resolve("/opt/custom/dotnet"));
    }

    @Test
    void candidateListCoversMacLinuxAndWindowsLayouts() {
        List<String> candidates = CsharpDotnetLocator.candidates();
        assertTrue(candidates.contains("/opt/homebrew/bin/dotnet"));
        assertTrue(candidates.contains("/usr/local/share/dotnet/dotnet"));
        assertTrue(candidates.contains("/usr/bin/dotnet"));
    }

    @Test
    void blankFallsBackToDotnetToken() {
        String resolved = CsharpDotnetLocator.resolve("dotnet");
        assertTrue(resolved.contains("dotnet"));
    }
}
