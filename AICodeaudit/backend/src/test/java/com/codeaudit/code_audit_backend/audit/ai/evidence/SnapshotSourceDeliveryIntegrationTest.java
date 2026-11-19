package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.ArchiveSearchTools;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;
import static org.junit.jupiter.api.Assertions.*;

class SnapshotSourceDeliveryIntegrationTest {
    @TempDir
    Path directory;

    @Test
    void verifiedSnapshotToolOutputRetainsRealMethodProofAndFinalInputReceipt() throws Exception {
        Path archive = directory.resolve("immutable.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(archive))) {
            output.putNextEntry(new ZipEntry("Orders.java"));
            output.write("class Orders { void load() { System.out.println(1); } }".getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }
        AuditRunContext context = context(archive);
        EvidenceDeliveryLedger ledger = new EvidenceDeliveryLedger();
        ledger.bind(context);
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            Map<String, Object> args = new HashMap<String, Object>();
            args.put("path", "Orders.java");
            args.put("methodName", "load");
            String actual = AgentToolbox.capOutput(ArchiveSearchTools.readSourceFile(session).execute(args), 8000);
            SourceEvidenceBundle bundle = JSON.parseObject(actual, SourceEvidenceBundle.class);
            assertEquals("METHOD_COMPLETE", bundle.getExtent());
            assertEquals(context.getSnapshotId(), bundle.getSnapshotId());
            assertEquals(context.getArtifactRef(), bundle.getArtifactRef());
            ledger.record("read-1", "read_source_file", actual);
            ledger.beforeSend(Collections.singletonList(AuditLlmMessage.tool("read-1", actual)));
            assertEquals(1, ledger.getFinalInputReceiptIds().size());
            assertTrue(ledger.getTrustedReceipts().containsKey(bundle.getDeliveryReceiptId()));
            ledger.beforeSend(Collections.singletonList(AuditLlmMessage.user("summary only")));
            assertTrue(ledger.getFinalInputReceiptIds().isEmpty());
            ledger.reset();
            ledger.record("search-1", "grep_source", actual);
            assertTrue(ledger.getTrustedReceipts().isEmpty());
        }
        Files.write(archive, "changed".getBytes(StandardCharsets.UTF_8));
        assertThrows(java.io.IOException.class, () -> ProjectArchiveSession.openSnapshot(context, null));
    }

    private AuditRunContext context(Path archive) throws Exception {
        AuditRunContext context = new AuditRunContext();
        context.setProjectId(7L);
        context.setOwnerKind("ENTRY_PATROL");
        context.setOwnerId(2L);
        context.setSnapshotId(3L);
        context.setArtifactRef(archive.toString());
        context.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(archive)));
        context.setInventoryVersion("inventory/2");
        context.setExtractorVersion("extractor/2");
        context.setFactsDigest("facts");
        context.setPolicyDigest("policy");
        context.setConfigDigest("config");
        context.setModelFingerprint("mock/model");
        context.setPromptDigest("prompt");
        context.setSkillDigest("skills");
        context.setToolsetDigest("tools");
        context.setEvaluationMode("mock");
        return context;
    }

    @Test
    void snapshotBoundWorkerFactsReachActualToolAndFinalInputWhileOldFactsStayUnknown() throws Exception {
        String source = "// 中文😀\r\nfunction load() { return '订单'; } const suffix = 2;";
        byte[] sourceBytes = source.getBytes(StandardCharsets.UTF_8);
        Path archive = directory.resolve("worker.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(archive))) {
            output.putNextEntry(new ZipEntry("orders.ts"));
            output.write(sourceBytes);
            output.closeEntry();
        }
        AuditRunContext context = context(archive);
        Map<String, Object> boundary = new LinkedHashMap<>();
        boundary.put("contractVersion", 2); boundary.put("file", "orders.ts");
        boundary.put("methodName", "load"); boundary.put("qualifiedName", "load");
        boundary.put("sourceSha256", SourceEvidenceBundle.sha256(sourceBytes));
        boundary.put("byteStart", source.substring(0, source.indexOf("function")).getBytes(StandardCharsets.UTF_8).length);
        boundary.put("byteEndExclusive", source.substring(0, source.indexOf(" const suffix")).getBytes(StandardCharsets.UTF_8).length);
        boundary.put("parser", "typescript-api"); boundary.put("parserVersion", "5.6.3");
        boundary.put("parseStatus", "PARSED"); boundary.put("bodyState", "BODY_PRESENT");
        Map<String, Object> facts = new LinkedHashMap<>();
        facts.put("nodes", Collections.singletonList(Collections.singletonMap("sourceBoundary", boundary)));
        Map<String, Object> args = new HashMap<>();
        args.put("path", "orders.ts"); args.put("methodName", "load");
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null,
                SourceMethodBoundary.fromSnapshotFacts(facts, context.getArtifactSha256()))) {
            SourceEvidenceBundle missing = JSON.parseObject(ArchiveSearchTools.readSourceFile(session).execute(args), SourceEvidenceBundle.class);
            assertEquals("UNSUPPORTED", missing.getResolution());
        }
        facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true));
        EvidenceDeliveryLedger ledger = new EvidenceDeliveryLedger();
        ledger.bind(context);
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null,
                SourceMethodBoundary.fromSnapshotFacts(facts, context.getArtifactSha256()))) {
            String actual = AgentToolbox.capOutput(ArchiveSearchTools.readSourceFile(session).execute(args), 8000);
            SourceEvidenceBundle bundle = JSON.parseObject(actual, SourceEvidenceBundle.class);
            assertEquals("METHOD_COMPLETE", bundle.getExtent());
            assertEquals("function load() { return '订单'; }", bundle.getContent());
            assertEquals(context.getSnapshotId(), bundle.getSnapshotId());
            ledger.record("worker-read", "read_source_file", actual);
            ledger.beforeSend(Collections.singletonList(AuditLlmMessage.tool("worker-read", actual)));
            assertTrue(ledger.getFinalInputReceiptIds().contains(bundle.getDeliveryReceiptId()));
        }
    }
}
