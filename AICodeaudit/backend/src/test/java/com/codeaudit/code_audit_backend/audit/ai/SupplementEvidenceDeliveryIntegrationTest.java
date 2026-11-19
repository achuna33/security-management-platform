package com.codeaudit.code_audit_backend.audit.ai;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentGraphRunner;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolAdapter;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.PiScenePolicy;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
import com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBatch;
import com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.SupplementMethodsTool;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;

class SupplementEvidenceDeliveryIntegrationTest {
    @TempDir Path tempDir;

    @Test
    void actualArchiveSupplementGraphAndNegativeGuardShareDeliveredProof() throws Exception {
        runScenario(24000, false);
    }

    @Test
    void structuredSupplementCapCannotCloseOriginalCompleteMethod() throws Exception {
        runScenario(1800, true);
    }

    private void runScenario(int cap, boolean clipped) throws Exception {
        Path artifact = tempDir.resolve("source.zip");
        StringBuilder source = new StringBuilder("class Policy { void check() { String value = \"租户😀\";\n");
        for (int index = 0; index < 500; index++) source.append("value = value.trim();\n");
        source.append("} }");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(artifact))) {
            zip.putNextEntry(new ZipEntry("Policy.java"));
            zip.write(source.toString().getBytes(StandardCharsets.UTF_8)); zip.closeEntry();
        }
        try (ProjectArchiveSession session = ProjectArchiveSession.open(tempDir.toString(), "source.zip", null)) {
            CallChainFrame frame = CallChainFrame.builder().logicalSignature("Policy.check()V").methodName("check")
                    .file("Policy.java").role(CallChainFrame.FrameRole.INTERMEDIATE).build();
            CallChainAuditContext context = CallChainAuditContext.builder()
                    .auditEvidence(AuditEvidenceContext.builder().available(true).evidenceComplete(true).build())
                    .chainFrames(new java.util.ArrayList<CallChainFrame>(Collections.singletonList(frame))).missingCode(true).build();
            NativeAgentAuditContext agentContext = new NativeAgentAuditContext();
            agentContext.setCallChain(context); agentContext.setArchiveSession(session);
            CallChainCodeExtractor formatter = new CallChainCodeExtractor();
            agentContext.setChunkResolver((parsed, signatures) -> {
                SourceEvidenceBundle evidence = session.readEntryMethod("Policy.java", "check", 1, 24000);
                assertEquals("METHOD_COMPLETE", evidence.getExtent());
                context.applyMethodEvidenceToFrame(frame, evidence);
                assertNotNull(evidence.getContent());
                return formatter.buildSupplementCodeBlocks(context.getChainFrames().get(0))
                        + "\nlookup limit: external policy declarations are not included";
            });
            AgentToolbox toolbox = new AgentToolbox().register(AgentToolAdapter.fromAgentTool(new SupplementMethodsTool(
                    mock(com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodService.class))));
            AtomicInteger turns = new AtomicInteger();
            AtomicReference<String> received = new AtomicReference<String>();
            AgentGraphRunner graph = new AgentGraphRunner((messages, definitions) -> {
                AuditLlmResult result = new AuditLlmResult();
                if (turns.incrementAndGet() == 1) {
                    result.setFullAnswer("{\"need_more_information\":true,\"requested_methods\":[\"Policy.check()V\"]}");
                    result.setToolCalls(Collections.singletonList(new AuditLlmToolCall("supplement", "supplement_methods", "{}")));
                } else {
                    messages.stream().filter(message -> "supplement".equals(message.getToolCallId()))
                            .findFirst().ifPresent(message -> received.set(message.getContent()));
                    result.setFullAnswer("{\"is_vulnerable\":\"不是漏洞\",\"status\":\"success\"}");
                }
                return result;
            }, toolbox).setMaxToolOutputChars(cap).setToolContextEnricher((toolName, arguments, parsed) -> {
                arguments.put("context", agentContext); arguments.put("parsed", parsed); return arguments;
            });
            NativeAgentOutcome outcome = graph.run("inspect code based on evidence", "review current scope",
                    PiScenePolicy.forInspection(2), null, null, null);
            assertNotNull(received.get());
            SourceEvidenceBatch batch = JSON.parseObject(received.get(), SourceEvidenceBatch.class);
            assertEquals(SourceEvidenceBatch.KIND, batch.getKind());
            assertTrue(received.get().length() <= cap);
            context.setEvidenceDelivery(outcome.getEvidenceDelivery());
            assertTrue(context.getChainFrames().get(0).isFullCode());
            if (clipped) {
                assertTrue(batch.isTruncated());
                assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(context, "不是漏洞", true, null, null));
                assertTrue(HitDefectAuditOrchestrator.forcedReviewReason(context, "不是漏洞", true).contains("CODE_DELIVERY_UNPROVEN"));
            } else {
                assertTrue(batch.getUnverifiedText().contains("external policy declarations"));
                assertTrue(outcome.getEvidenceDelivery().retains(context.getChainFrames().get(0).getSourceEvidence()));
                assertFalse(HitDefectAuditOrchestrator.shouldForceNeedsReview(context, "不是漏洞", true, null, null));
            }
        }
    }
}
