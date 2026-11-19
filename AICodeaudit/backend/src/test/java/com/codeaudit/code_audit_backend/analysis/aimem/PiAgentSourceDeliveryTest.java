package com.codeaudit.code_audit_backend.analysis.aimem;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.ContextGovernor;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.ContextBudgetLedger;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.ContextCompactor;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.PiAgentLoop;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
import com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryLedger;
import com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import static org.junit.jupiter.api.Assertions.*;

class PiAgentSourceDeliveryTest {
    @TempDir Path tempDir;

    @Test
    void rawUnicodeCrLfAndLeadingEmptyLinesHaveExactSourceReceipt() throws Exception {
        String source = "\r\n\n允许(用户, 😀);\r\n";
        PiAgentTools tools = tools(zip("src/Policy.ts", source.getBytes(StandardCharsets.UTF_8)));
        String output = read(tools, "src/Policy.ts", "");
        SourceEvidenceBundle evidence = onlySource(tools, output);
        assertEquals(source, evidence.getContent());
        assertEquals("FILE_COMPLETE", evidence.getExtent());
        assertEquals(1, evidence.getDeliveredRange().getStartLine());
        assertEquals(4, evidence.getDeliveredRange().getEndLine());
        assertTrue(output.contains("sourceReceiptId=" + evidence.getDeliveryReceiptId()));
        assertEquals(1, occurrences(output, " receiptId="));
        EvidenceDeliveryLedger ledger = new EvidenceDeliveryLedger();
        ledger.recordRendered("source", output, output, tools.sourceEvidenceForOutput(output));
        ledger.beforeSend(Collections.singletonList(AuditLlmMessage.tool("source", output)));
        assertTrue(ledger.report().retains(evidence));
        assertFalse(ledger.report().isSnapshotBound());
        assertTrue(ledger.report().getLimitations().contains("SOURCE_SNAPSHOT_UNBOUND"));
        assertNull(ledger.report().getReceipts().get(evidence.getDeliveryReceiptId()).getContent());
    }

    @Test
    void longLinePagingCannotSplitSurrogateOrClaimFileComplete() throws Exception {
        String prefix = repeat("x", 399);
        String source = prefix + "😀" + repeat("y", 300);
        PiAgentTools tools = tools(zip("src/Policy.js", source.getBytes(StandardCharsets.UTF_8)));
        String first = read(tools, "src/Policy.js", ",\"limit\":400");
        SourceEvidenceBundle firstSource = onlySource(tools, first);
        assertEquals(prefix, firstSource.getContent());
        assertEquals("WINDOW", firstSource.getExtent());
        assertTrue(first.contains("NEXT offset=399"));
        String second = read(tools, "src/Policy.js", ",\"offset\":399,\"limit\":400");
        SourceEvidenceBundle secondSource = onlySource(tools, second);
        assertTrue(secondSource.getContent().startsWith("😀"));
        assertEquals(400, secondSource.getDeliveredRange().getStartColumn());
        assertEquals(source, firstSource.getContent() + secondSource.getContent());
        assertEquals("WINDOW", secondSource.getExtent());
        assertEquals(firstSource.getSourceSha256(), secondSource.getSourceSha256());
        String split = read(tools, "src/Policy.js", ",\"offset\":400,\"limit\":400");
        assertTrue(tools.sourceEvidenceForOutput(split).isEmpty());
    }

    @Test
    void nestedArchiveBytesAndEmptyFilesAreNotDerivedSource() throws Exception {
        byte[] source = "policy(租户);\n".getBytes(StandardCharsets.UTF_8);
        PiAgentTools nested = tools(zip("lib/app.jar", zip("src/Policy.java", source)));
        String output = read(nested, "lib/app.jar!/src/Policy.java", "");
        SourceEvidenceBundle evidence = onlySource(nested, output);
        assertEquals("lib/app.jar!/src/Policy.java", evidence.getFile());
        assertEquals(SourceEvidenceBundle.sha256(source), evidence.getSourceSha256());
        PiAgentTools empty = tools(zip("src/empty.py", new byte[0]));
        SourceEvidenceBundle emptySource = onlySource(empty, read(empty, "src/empty.py", ""));
        assertEquals("", emptySource.getContent());
        assertEquals("FILE_COMPLETE", emptySource.getExtent());
    }

    @Test
    void invalidUtf8AndBytecodePreviewCannotBecomeRawSourceProof() throws Exception {
        PiAgentTools invalid = tools(zip("src/invalid.py", new byte[]{(byte) 0xff}));
        String bad = read(invalid, "src/invalid.py", "");
        assertTrue(invalid.sourceEvidenceForOutput(bad).isEmpty());
        PiAgentTools bytecode = tools(zip("src/Policy.class", new byte[]{0, 1, 2, 3}));
        String preview = read(bytecode, "src/Policy.class", "");
        assertTrue(bytecode.sourceEvidenceForOutput(preview).isEmpty());
    }

    @Test
    void oversizedArtifactCannotIssueRawByteCompletenessReceipt() throws Exception {
        byte[] large = new byte[16 * 1024 * 1024 + 1];
        java.util.Arrays.fill(large, (byte) 'x');
        PiAgentTools tools = tools(zip("src/Large.js", large));
        String output = read(tools, "src/Large.js", "");
        assertTrue(tools.sourceEvidenceForOutput(output).isEmpty());
        Map<String, Object> summary = tools.reconcileSummaryForRuntime(
                Collections.<String, Object>singletonMap("status", "PARTIAL"));
        assertTrue(JSON.toJSONString(summary.get("unresolved")).contains("artifact-truncated-"));
    }

    @Test
    void passReceiptBecomesPartialWhenSourceEvictedAndCanRecoverAfterReread() throws Exception {
        PiAgentTools tools = tools(zip("src/Policy.py", "check(user)\n".getBytes(StandardCharsets.UTF_8)));
        tools.enableEvidenceDeliveryTracking();
        tools.execute("find", "{\"path\":\"/target\"}");
        String output = read(tools, "src/Policy.py", "");
        String receipt = operationReceipt(output);
        String pass = "{\"passId\":\"configuration-deployment\",\"receiptIds\":[\"" + receipt
                + "\"],\"note\":\"read current policy\",\"scope\":{\"dimensions\":[]}}";
        assertTrue(tools.execute("audit_pass", pass).startsWith("error:"));
        EvidenceDeliveryLedger ledger = new EvidenceDeliveryLedger();
        ledger.recordRendered("read", output, output, tools.sourceEvidenceForOutput(output));
        ledger.beforeSend(Collections.singletonList(AuditLlmMessage.tool("read", output)));
        tools.applyEvidenceDelivery(ledger.report());
        assertTrue(tools.execute("audit_pass", pass).startsWith("accepted audit pass"));
        Map<String, Object> summary = tools.summaryWithEvidenceDelivery(
                Collections.<String, Object>singletonMap("status", "PARTIAL"), ledger.report());
        assertEquals("COMPLETE", passStatus(summary, "configuration-deployment"));
        ledger.beforeSend(Collections.singletonList(AuditLlmMessage.user("source summary")));
        Map<String, Object> evicted = tools.summaryWithEvidenceDelivery(summary, ledger.report());
        assertEquals("PARTIAL", passStatus(evicted, "configuration-deployment"));
        assertTrue(tools.execute("audit_pass", pass).startsWith("error:"));
        String reread = read(tools, "src/Policy.py", "");
        ledger.recordRendered("reread", reread, reread, tools.sourceEvidenceForOutput(reread));
        ledger.beforeSend(Collections.singletonList(AuditLlmMessage.tool("reread", reread)));
        tools.applyEvidenceDelivery(ledger.report());
        assertTrue(tools.execute("audit_pass", pass).startsWith("accepted audit pass"));
        assertEquals("COMPLETE", passStatus(tools.summaryWithEvidenceDelivery(summary, ledger.report()), "configuration-deployment"));
    }

    @Test
    void actualLoopCompactionRevokesFinalSourceDeliveryAndPersistsDebt() throws Exception {
        PiSkillCatalog catalog = PiSkillCatalog.load(null);
        PiAgentTools tools = tools(zip("src/Policy.py", "check(user)\n".getBytes(StandardCharsets.UTF_8)));
        AtomicInteger turns = new AtomicInteger();
        ContextGovernor governor = new ContextGovernor(new ContextBudgetLedger(12000, 0), new ContextCompactor(2));
        PiAgentLoop loop = new PiAgentLoop((messages, definitions) -> {
            AuditLlmResult result = new AuditLlmResult();
            int turn = turns.incrementAndGet();
            if (turn == 1) {
                result.setToolCalls(Collections.singletonList(new AuditLlmToolCall("read-policy", "read",
                        "{\"path\":\"/target/src/Policy.py\"}")));
            } else if (turn == 2) {
                assertTrue(messages.stream().anyMatch(message -> "read-policy".equals(message.getToolCallId())));
                result.setFullAnswer(repeat("analysis ", 12000));
            } else {
                assertFalse(messages.stream().anyMatch(message -> "read-policy".equals(message.getToolCallId())));
                result.setFullAnswer("investigation incomplete");
            }
            return result;
        }, 3).setContextGovernor(governor);
        PiAgentLoop.RunResult result = loop.runWithSummary(AnalysisRequest.builder().build(), catalog, tools, null,
                new ArrayList<AuditLlmMessage>());
        assertTrue(governor.getCompactionCount() > 0);
        assertEquals(1, result.getEvidenceDelivery().getReceipts().size());
        assertTrue(result.getEvidenceDelivery().getFinalInputReceiptIds().isEmpty());
        assertEquals("PARTIAL", result.getAuditSummary().get("status"));
        assertTrue(JSON.toJSONString(result.getAuditSummary().get("unresolved")).contains("source-delivery"));
        assertTrue(result.getAuditSummary().containsKey("evidenceDelivery"));
        assertFalse(JSON.toJSONString(result.getAuditSummary().get("evidenceDelivery")).contains("check(user)"));
    }

    @Test
    void actualLoopPostRendererClipNeverPublishesUndeliveredSource() throws Exception {
        String name = repeat("nested/", 1800) + "Policy.py";
        PiSkillCatalog catalog = PiSkillCatalog.load(null);
        PiAgentTools tools = tools(zip(name, "check(user)".getBytes(StandardCharsets.UTF_8)));
        AtomicInteger turns = new AtomicInteger();
        PiAgentLoop loop = new PiAgentLoop((messages, definitions) -> {
            AuditLlmResult result = new AuditLlmResult();
            if (turns.incrementAndGet() == 1) result.setToolCalls(Collections.singletonList(
                    new AuditLlmToolCall("long-path", "read", "{\"path\":\"/target/" + name + "\"}")));
            else result.setFullAnswer("investigation incomplete");
            return result;
        }, 2);
        PiAgentLoop.RunResult result = loop.runWithSummary(AnalysisRequest.builder().build(), catalog, tools, null,
                new ArrayList<AuditLlmMessage>());
        assertTrue(result.getEvidenceDelivery().getReceipts().isEmpty());
        assertTrue(result.getEvidenceDelivery().getLimitations().contains("RENDERED_SOURCE_OUTPUT_TRUNCATED"));
        assertTrue(JSON.toJSONString(result.getAuditSummary().get("unresolved")).contains("source-delivery"));
    }

    private PiAgentTools tools(byte[] archive) throws Exception {
        Path path = Files.createTempFile(tempDir, "source-", ".zip");
        Files.write(path, archive);
        return new PiAgentTools(path, PiSkillCatalog.load(null), 2000, 10);
    }

    private byte[] zip(String name, byte[] contents) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ZipOutputStream archive = new ZipOutputStream(bytes)) {
            archive.putNextEntry(new ZipEntry(name)); archive.write(contents); archive.closeEntry();
        }
        return bytes.toByteArray();
    }

    private String read(PiAgentTools tools, String path, String extra) {
        return tools.execute("read", "{\"path\":\"/target/" + path + "\"" + extra + "}");
    }

    private SourceEvidenceBundle onlySource(PiAgentTools tools, String output) {
        List<SourceEvidenceBundle> evidence = tools.sourceEvidenceForOutput(output);
        assertEquals(1, evidence.size(), output);
        return evidence.get(0);
    }

    private String repeat(String value, int count) {
        StringBuilder result = new StringBuilder();
        for (int index = 0; index < count; index++) result.append(value);
        return result.toString();
    }

    private int occurrences(String text, String token) {
        int count = 0;
        for (int index = text.indexOf(token); index >= 0; index = text.indexOf(token, index + token.length())) count++;
        return count;
    }

    private String operationReceipt(String output) {
        int start = output.indexOf(" receiptId=") + " receiptId=".length();
        int end = start;
        while (end < output.length() && (Character.isLetterOrDigit(output.charAt(end)) || output.charAt(end) == '-')) end++;
        return output.substring(start, end);
    }

    private String passStatus(Map<String, Object> summary, String passId) {
        for (Object row : (List<?>) summary.get("passLedger")) {
            Map<?, ?> pass = (Map<?, ?>) row;
            if (passId.equals(pass.get("passId"))) return String.valueOf(pass.get("status"));
        }
        fail("missing pass " + passId);
        return null;
    }
}
