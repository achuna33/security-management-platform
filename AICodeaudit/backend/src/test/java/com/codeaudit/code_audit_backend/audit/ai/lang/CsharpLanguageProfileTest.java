package com.codeaudit.code_audit_backend.audit.ai.lang;

import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CsharpLanguageProfileTest {

    @Test
    void profileIsNoLongerAStubAndDocumentsFence() throws Exception {
        InputStream in = Thread.currentThread().getContextClassLoader()
                .getResourceAsStream("ai-audit-engine/language-profiles/csharp.md");
        assertNotNull(in, "language-profiles/csharp.md missing on classpath");
        byte[] buf = new byte[8192];
        int n = in.read(buf);
        String text = new String(buf, 0, Math.max(n, 0), StandardCharsets.UTF_8);
        assertTrue(text.length() > 400);
        assertTrue(text.contains("csharp-logical-v1"));
        assertTrue(text.contains("Supplement fence") || text.contains("fence"));
        assertTrue(text.contains("aspnet-core"));
        assertTrue(text.contains("SqlParameter"));
        assertTrue(!text.contains("M0 stub"));
    }
}
