package com.codeaudit.code_audit_backend.agent.record;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class AgentExecutionEventServiceTest {
    @Test
    void nestedCredentialsAndTextTokensAreRemovedBeforeSavingAndJsonRemainsReadable() throws Exception {
        AgentExecutionEventWriter writer = mock(AgentExecutionEventWriter.class);
        AgentExecutionEventService service = new AgentExecutionEventService(writer, new AgentRecordSanitizer(new ObjectMapper()));
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("headers", Collections.singletonMap("Authorization", "Bearer header-credential"));
        payload.put("nested", Collections.singletonMap("api_key", "nested-credential"));
        payload.put("content", "Authorization: Bearer inline-credential\nhttps://relay/v1?api_key=query-credential&route=a");
        payload.put("arguments", "{\"password\":\"argument-credential\",\"path\":\"/target/file\"}");
        payload.put("promptTokens", 42);

        service.record(AgentExecutionEventRecord.builder().runId("run-1").projectId(1L)
                .eventType("MESSAGE").payload(payload).build());

        ArgumentCaptor<AgentExecutionEvent> event = ArgumentCaptor.forClass(AgentExecutionEvent.class);
        verify(writer).save(event.capture());
        String json = event.getValue().getPayloadJson();
        for (String token : Arrays.asList("header-credential", "nested-credential", "inline-credential",
                "query-credential", "argument-credential")) assertFalse(json.contains(token));
        assertEquals(42, new ObjectMapper().readTree(json).get("promptTokens").intValue());
        assertTrue(json.contains("/target/file"));
    }

    @Test
    void recordingFailureDoesNotInterruptTheAudit() {
        AgentExecutionEventWriter writer = mock(AgentExecutionEventWriter.class);
        doThrow(new IllegalStateException("simulated database failure")).when(writer).save(any());
        AgentExecutionEventService service = new AgentExecutionEventService(writer, new AgentRecordSanitizer(new ObjectMapper()));

        assertDoesNotThrow(() -> service.record(AgentExecutionEventRecord.builder()
                .runId("run-1").projectId(1L).eventType("RUN_START").build()));
    }

    @Test
    void brokenLegacyJsonIsReturnedAsRedactedTextWithExplicitTruncation() {
        AgentRecordSanitizer sanitizer = new AgentRecordSanitizer(new ObjectMapper());
        AgentRecordSanitizer.Sanitized safe = sanitizer.parse("{\"content\":\"Authorization: Bearer legacy-credential");
        assertTrue(safe.truncated);
        assertTrue(safe.value.get("invalidJson").booleanValue());
        assertFalse(safe.value.toString().contains("legacy-credential"));
    }

    @Test
    void redactionPrecedesClippingAcrossAQuotedCredentialBoundary() {
        AgentRecordSanitizer sanitizer = new AgentRecordSanitizer(new ObjectMapper());
        String prefix = String.join("", Collections.nCopies(AgentRecordSanitizer.MAX_TEXT - 24, "x"));
        String safe = sanitizer.text(prefix + " password=\"fake-sensitive-data-crossing-limit\" after");

        assertFalse(safe.contains("fake-sensitive"));
        assertTrue(safe.length() <= AgentRecordSanitizer.MAX_TEXT);
        assertTrue(safe.contains("[REDACTED]"));
    }

    @Test
    void rawCredentialHeadersAreFullyRedactedForAllAuthenticationSchemesAndCookies() {
        AgentRecordSanitizer sanitizer = new AgentRecordSanitizer(new ObjectMapper());
        String safe = sanitizer.text("Authorization: Basic ZmFrZTpmYWtl\n"
                + "Proxy-Authorization: Digest username=\"fake-user\", response=\"fake-digest\"\n"
                + "Cookie: session=fake-session; access=fake-access\n"
                + "Set-Cookie: session=fake-response; Path=/; HttpOnly\n"
                + "Result: normal tool output");

        for (String secret : Arrays.asList("ZmFrZTpmYWtl", "fake-user", "fake-digest", "fake-session", "fake-access", "fake-response")) {
            assertFalse(safe.contains(secret));
        }
        assertTrue(safe.contains("Result: normal tool output"));
    }
}
