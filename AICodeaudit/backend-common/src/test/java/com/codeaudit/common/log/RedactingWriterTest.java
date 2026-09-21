package com.codeaudit.common.log;

import org.junit.jupiter.api.Test;

import java.io.StringWriter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RedactingWriterTest {

    private String redact(String input) {
        return new RedactingWriter(new StringWriter()).redact(input);
    }

    @Test
    void masksCredentialHeaders() {
        assertEquals("x-worker-token: ***", redact("x-worker-token: abc123"));
        assertEquals("X-Internal-Token=***", redact("X-Internal-Token=abc123"));
        assertEquals("Authorization: ***", redact("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.sig"));
        assertEquals("X-Heartbeat-Token: ***", redact("X-Heartbeat-Token: beat-me"));
    }

    @Test
    void masksKeyValueSecretsButKeepsKeys() {
        assertEquals("token=***", redact("token=abc123"));
        assertEquals("\"password\": \"***\"", redact("\"password\": \"hunter2\""));
        assertEquals("api_key=***", redact("api_key=sk-12345"));
        assertEquals("secret: ***", redact("secret: s3cr3t-value"));
    }

    @Test
    void masksUrlCredentialSegment() {
        assertEquals("postgres://***:***@dbhost:5432/x",
                redact("postgres://user:pass@dbhost:5432/x"));
        assertEquals("mysql://***:***@h/db", redact("mysql://root:root123@h/db"));
    }

    @Test
    void keepsAbsolutePathsAndOrdinaryText() {
        assertEquals("/app/uploads/project-x", redact("/app/uploads/project-x"));
        assertEquals("scan completed with 3 findings", redact("scan completed with 3 findings"));
    }

    @Test
    void redactsAcrossWriteChunkBoundaries() throws Exception {
        StringWriter stringWriter = new StringWriter();
        RedactingWriter writer = new RedactingWriter(stringWriter);
        String secret = "X-Worker-Token: abc-def-ghi";
        // 逐字符写入模拟任意块边界
        for (char c : ("before " + secret + " after\n").toCharArray()) {
            writer.write(new char[]{c}, 0, 1);
        }
        writer.flush();
        assertFalse(stringWriter.toString().contains("abc-def-ghi"));
        assertTrue(stringWriter.toString().contains("X-Worker-Token: ***"));
    }

    @Test
    void extraRulesAppendToDefaults() {
        RedactingWriter writer = new RedactingWriter(new StringWriter(),
                java.util.Collections.singletonList(
                        RedactingWriter.Rule.maskValue("(?i)(internal-uuid=)\\S+")));
        String result = writer.redact("internal-uuid=xyz token=abc");
        assertEquals("internal-uuid=*** token=***", result);
    }
}
