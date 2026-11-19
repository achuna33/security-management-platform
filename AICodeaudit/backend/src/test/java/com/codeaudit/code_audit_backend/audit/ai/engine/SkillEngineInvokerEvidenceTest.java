package com.codeaudit.code_audit_backend.audit.ai.engine;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryLedger;
import com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRequest;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRuntime;
import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.*;

class SkillEngineInvokerEvidenceTest {
    private HttpServer server;
    private volatile JSONObject received;
    private SkillEngineInvoker invoker;
    private AuditChatHistoryReplayer history;
    private SharedModelConfigResolver resolver;

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            try {
                ByteArrayOutputStream bytes = new ByteArrayOutputStream();
                try (InputStream input = exchange.getRequestBody()) {
                    byte[] buffer = new byte[1024];
                    int count;
                    while ((count = input.read(buffer)) >= 0) bytes.write(buffer, 0, count);
                }
                received = JSON.parseObject(new String(bytes.toByteArray(), StandardCharsets.UTF_8));
                byte[] response = ("{\"choices\":[{\"message\":{\"content\":\"{}\"},\"finish_reason\":\"stop\"}],"
                        + "\"usage\":{\"prompt_tokens\":8,\"completion_tokens\":2}}").getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, response.length);
                exchange.getResponseBody().write(response);
            } finally { exchange.close(); }
        });
        server.start();
        SkillEngineConfigService configService = mock(SkillEngineConfigService.class);
        when(configService.get()).thenReturn(new SkillEngineConfig());
        history = mock(AuditChatHistoryReplayer.class);
        resolver = mock(SharedModelConfigResolver.class);
        SharedModelConfig resolved = new SharedModelConfig();
        resolved.setOk(true);
        resolved.setProtocol(LlmProtocol.OPENAI_COMPATIBLE);
        resolved.setEndpoint("http://127.0.0.1:" + server.getAddress().getPort());
        resolved.setModel("local-test-model");
        resolved.setApiKey("local-test-key");
        when(resolver.resolve(null, null, null)).thenReturn(resolved);
        invoker = new SkillEngineInvoker(configService, history, resolver);
        ReflectionTestUtils.setField(invoker, "timeoutSeconds", 5);
    }

    @AfterEach
    void tearDown() { server.stop(0); }

    @Test
    void nativeSingleShotExportsOnlySourceInActualReplayedHttpRequest() {
        SourceEvidenceBundle source = source();
        SourceEvidenceBundle metadata = JSON.parseObject(JSON.toJSONString(source), SourceEvidenceBundle.class);
        metadata.setContent(null);
        String prompt = "源码证据: " + JSON.toJSONString(metadata) + "\n" + source.getContent();
        NativeAgentAuditContext context = new NativeAgentAuditContext();
        context.setCallChain(com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext.builder()
                .chainFrames(Collections.singletonList(com.codeaudit.code_audit_backend.audit.ai.CallChainFrame.builder()
                        .sourceEvidence(metadata).methodBlock(source.getContent()).build())).build());
        NativeAgentRuntime runtime = new NativeAgentRuntime(invoker, null, null, null);
        when(history.buildMessages(isNull(), any())).thenReturn(Collections.singletonList(AuditLlmMessage.user(prompt)));
        NativeAgentRequest request = NativeAgentRequest.auditGraph(null, prompt, null, null, null, context);
        NativeAgentOutcome outcome = runtime.run(request, null);
        assertEquals("{}", outcome.getFullAnswer());
        assertEquals(prompt, received.getJSONArray("messages").getJSONObject(0).getString("content"));
        assertTrue(outcome.getEvidenceDelivery().retains(source));
        assertFalse(outcome.getEvidenceDelivery().isSnapshotBound());
        when(history.buildMessages(isNull(), any())).thenReturn(Collections.singletonList(AuditLlmMessage.user("history compacted")));
        NativeAgentOutcome compacted = runtime.run(request, null);
        assertEquals("history compacted", received.getJSONArray("messages").getJSONObject(0).getString("content"));
        assertFalse(compacted.getEvidenceDelivery().retains(source));
        assertEquals(1, compacted.getEvidenceDelivery().getReceipts().size());
    }

    @Test
    void configurationFailureCannotInheritPreviousSentReceipt() {
        SourceEvidenceBundle source = source();
        EvidenceDeliveryLedger ledger = new EvidenceDeliveryLedger();
        ledger.registerInitialSources(Collections.singletonList(source));
        String prompt = JSON.toJSONString(source);
        ledger.beforeSend(Collections.singletonList(AuditLlmMessage.user(prompt)));
        assertTrue(ledger.report().retains(source));
        when(resolver.resolve(null, null, null)).thenReturn(SharedModelConfig.fail("ENGINE_NOT_CONFIGURED", "not configured"));
        SkillEngineInvoker.EngineStreamOutcome failure = invoker.streamWithEvidence(null, prompt, null, null, null,
                null, false, false, ledger);
        assertNotNull(failure.getError());
        assertFalse(failure.getEvidenceDelivery().retains(source));
        assertNull(received);
        verifyNoInteractions(history);
    }

    private SourceEvidenceBundle source() {
        return SourceEvidenceBundle.fromSource("local-artifact", "policy.ts",
                "allow(用户, 😀);\r\n".getBytes(StandardCharsets.UTF_8), 1, 1, Integer.MAX_VALUE, 1000);
    }

    @Test
    void toolContinuationRevalidatesActualHttpInputAndConfigFailureCannotReuseIt() {
        SourceEvidenceBundle source = source();
        String output = "read range\n" + source.getContent();
        EvidenceDeliveryLedger ledger = new EvidenceDeliveryLedger();
        ledger.recordRendered("source-read", output, output, Collections.singletonList(source));
        EvidenceDeliveryLedger.Continuation handoff = ledger.continuation();
        AuditLlmResult retained = invoker.completeTurnWithEvidence(Collections.singletonList(
                AuditLlmMessage.tool("source-read", output)), null, null, handoff);
        assertNull(retained.getError());
        assertEquals(output, received.getJSONArray("messages").getJSONObject(0).getString("content"));
        assertTrue(retained.getEvidenceDelivery().retains(source));
        AuditLlmResult compacted = invoker.completeTurnWithEvidence(Collections.singletonList(
                AuditLlmMessage.tool("source-read", "summary")), null, null, handoff);
        assertTrue(compacted.getEvidenceDelivery().getFinalInputReceiptIds().isEmpty());
        handoff.beforeSend(Collections.singletonList(AuditLlmMessage.tool("source-read", output)));
        when(resolver.resolve(null, null, null)).thenReturn(SharedModelConfig.fail("ENGINE_NOT_CONFIGURED", "not configured"));
        AuditLlmResult failed = invoker.completeTurnWithEvidence(Collections.singletonList(
                AuditLlmMessage.tool("source-read", output)), null, null, handoff);
        assertNotNull(failed.getError());
        assertTrue(failed.getEvidenceDelivery().getFinalInputReceiptIds().isEmpty());
    }
}
