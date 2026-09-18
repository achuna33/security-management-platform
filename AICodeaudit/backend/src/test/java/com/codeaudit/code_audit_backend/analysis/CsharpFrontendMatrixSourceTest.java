package com.codeaudit.code_audit_backend.analysis;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CsharpFrontendMatrixSourceTest {

    @Test
    void analysisEngineTsCsharpMatrixExcludesJavaEngines() throws Exception {
        Path path = Paths.get("..", "frontend", "src", "utils", "analysisEngine.ts");
        if (!Files.isRegularFile(path)) {
            path = Paths.get("frontend", "src", "utils", "analysisEngine.ts");
        }
        String src = new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
        assertTrue(src.contains("export const ENGINE_CSHARP_SAST = 'C#内置引擎'"));
        assertTrue(src.contains("export const LANGUAGE_CSHARP = 'csharp'"));
        assertTrue(src.contains("normalizeLanguage(language) === LANGUAGE_CSHARP"));
        assertTrue(src.contains("return ENGINE_CSHARP_SAST"));
        int fn = src.indexOf("export const getEnginesByLanguage");
        assertTrue(fn > 0);
        int blockStart = src.indexOf("LANGUAGE_CSHARP", fn);
        int blockEnd = src.indexOf("];", blockStart);
        assertTrue(blockStart > fn && blockEnd > blockStart);
        String after = src.substring(blockStart, blockEnd);
        assertTrue(after.contains("ENGINE_CSHARP_SAST"));
        assertTrue(after.contains("ENGINE_AI_MEM"));
        assertFalse(after.contains("ENGINE_JAVA_DEEP"));
        assertFalse(after.contains("ENGINE_INTERNAL"));
        assertFalse(after.contains("ENGINE_CODEQL"));
    }
}
