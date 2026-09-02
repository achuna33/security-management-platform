package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DifyDslPathsSupplementTest {

    @Test
    void locateSupplementTemplateFile_findsExportedBackupTemplate() throws Exception {
        Path path = DifyDslPaths.locateSupplementTemplateFile();
        assertNotNull(path, "should locate AI代码审计应用.supplement.template.yml");
        assertTrue(Files.isRegularFile(path), path.toString());
        String text = new String(Files.readAllBytes(path), java.nio.charset.StandardCharsets.UTF_8);
        assertTrue(text.contains("是否点名补码"));
        assertTrue(text.contains("knowledge-retrieval"));
        assertTrue(text.contains("${AUDIT_LLM_MODEL}"));
        assertTrue(text.contains("audit_token"));
        assertTrue(text.contains("uncertain-conclusion-needed"));
        assertTrue(text.contains("value: 还不确定"));
    }
}
