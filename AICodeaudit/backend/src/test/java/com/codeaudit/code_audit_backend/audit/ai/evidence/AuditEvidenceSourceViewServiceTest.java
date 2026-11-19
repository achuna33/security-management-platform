package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.model.*;
import com.codeaudit.code_audit_backend.repository.AuditPlanRepository;
import com.codeaudit.code_audit_backend.scan.inventory.EvidenceSnapshotBuilder;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class AuditEvidenceSourceViewServiceTest {
    @TempDir
    Path directory;
    private final AuditAssessmentViewService assessments = mock(AuditAssessmentViewService.class);
    private final AuditPlanRepository plans = mock(AuditPlanRepository.class);
    private final EvidenceSnapshotBuilder snapshots = mock(EvidenceSnapshotBuilder.class);
    private final ObjectMapper mapper = new ObjectMapper();
    private final AuditEvidenceSourceViewService service = new AuditEvidenceSourceViewService(assessments, plans, snapshots, mapper);
    private final String source = "// 中文😀\r\nclass Orders {\r\n    String load() {\r\n        return \"订单😀\";\r\n    } String suffix() { return \"not sent\"; }\r\n}";
    private AuditRunContext context;
    private SourceEvidenceBundle metadata;
    private String delivered;
    private Map<String, Object> authorized;

    @BeforeEach
    void setup() throws Exception {
        Path artifact = directory.resolve("frozen.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            output.putNextEntry(new ZipEntry("Orders.java"));
            output.write(source.getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }
        context = new AuditRunContext();
        context.setProjectId(7L); context.setOwnerKind("ENTRY_PATROL"); context.setOwnerId(11L);
        context.setSnapshotId(3L); context.setPlanId(17L); context.setArtifactRef(artifact.toString());
        context.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(artifact)));
        context.setInventoryVersion("entry/2"); context.setExtractorVersion("source/2"); context.setFactsDigest("facts");
        context.setPolicyDigest("policy"); context.setConfigDigest("config"); context.setPromptDigest("prompt");
        context.setModelFingerprint("mock/model"); context.setSkillDigest("skill"); context.setToolsetDigest("tool");
        context.setEvaluationMode("mock");
        AuditPlanEntity plan = new AuditPlanEntity();
        plan.setId(17L); plan.setProjectId(7L); plan.setSnapshotId(3L); plan.setContractVersion(2);
        plan.setRunFingerprint(context.fingerprint());
        plan.setManifestJson(mapper.writeValueAsString(Collections.singletonMap("runContext", context)));
        when(plans.findById(17L)).thenReturn(Optional.of(plan));
        AuditEvidenceSnapshot snapshot = new AuditEvidenceSnapshot();
        snapshot.setArtifactSha256(context.getArtifactSha256()); snapshot.setFactsDigest(context.getFactsDigest());
        when(snapshots.requireReady(7L, 3L)).thenReturn(snapshot);
        authorized = new LinkedHashMap<>();
        authorized.put("projectId", 7L); authorized.put("snapshotId", 3L); authorized.put("runFingerprint", context.fingerprint());
        selectDelivery(24000);
        when(assessments.assessment(17L, 21L)).thenAnswer(invocation -> authorized);
    }

    @Test
    void rehydratesOnlyVerifiedOriginalRangeWithoutSameLineSuffix() {
        Map<String, Object> view = service.source(17L, 21L, metadata.getDeliveryReceiptId());
        assertEquals(delivered, view.get("content"));
        assertFalse(view.get("content").toString().contains("suffix"));
        assertEquals(true, view.get("sourceVerified"));
        assertEquals(true, view.get("displayOnly"));
        SourceEvidenceBundle displayed = (SourceEvidenceBundle) view.get("metadata");
        assertNull(displayed.getContent());
        assertEquals(metadata.getDeliveredRange(), displayed.getDeliveredRange());
    }

    @Test
    void clippedDeliveryRemainsClippedAndUsesUtf16Coordinates() throws Exception {
        selectDelivery(38);
        assertTrue(metadata.isTruncated());
        Map<String, Object> view = service.source(17L, 21L, metadata.getDeliveryReceiptId());
        assertEquals(delivered, view.get("content"));
        assertTrue(((SourceEvidenceBundle) view.get("metadata")).isTruncated());
        assertEquals(metadata.getResolvedMethodRange(), ((SourceEvidenceBundle) view.get("metadata")).getResolvedMethodRange());
    }

    @Test
    void authorizationRunsBeforePlanOrSnapshotRead() {
        when(assessments.assessment(17L, 21L)).thenThrow(new ResponseStatusException(HttpStatus.FORBIDDEN, "PROJECT_ACCESS_DENIED"));
        assertEquals(403, assertThrows(ResponseStatusException.class, () -> service.source(17L, 21L, metadata.getDeliveryReceiptId())).getRawStatusCode());
        verifyNoInteractions(plans, snapshots);
    }

    @Test
    void receiptMustBelongToAssessmentAndMatchSnapshotAndContent() throws Exception {
        String unknown = String.join("", Collections.nCopies(64, "a"));
        assertEquals(404, assertThrows(ResponseStatusException.class, () -> service.source(17L, 21L, unknown)).getRawStatusCode());
        metadata.setSnapshotId(4L); writeAssessment();
        assertEquals(409, assertThrows(ResponseStatusException.class, () -> service.source(17L, 21L, metadata.getDeliveryReceiptId())).getRawStatusCode());
        metadata.setSnapshotId(3L); metadata.setDeliveredSha256("stale"); writeAssessment();
        assertEquals(409, assertThrows(ResponseStatusException.class, () -> service.source(17L, 21L, metadata.getDeliveryReceiptId())).getRawStatusCode());
    }

    @Test
    void sourceTamperingAndStoredTraversalCannotReadCurrentOrUnrelatedFiles() throws Exception {
        metadata.setFile("../Orders.java"); writeAssessment();
        assertEquals(409, assertThrows(ResponseStatusException.class, () -> service.source(17L, 21L, metadata.getDeliveryReceiptId())).getRawStatusCode());
        metadata.setFile("Orders.java"); writeAssessment();
        Files.write(Paths.get(context.getArtifactRef()), "changed".getBytes(StandardCharsets.UTF_8));
        assertEquals(409, assertThrows(ResponseStatusException.class, () -> service.source(17L, 21L, metadata.getDeliveryReceiptId())).getRawStatusCode());
    }

    private void selectDelivery(int maxChars) throws Exception {
        metadata = SourceMethodResolver.resolve(context.getArtifactRef(), "Orders.java", source.getBytes(StandardCharsets.UTF_8), "load", 3, maxChars);
        metadata.setSnapshotId(3L); delivered = metadata.getContent(); metadata.setContent(null);
        writeAssessment();
    }

    private void writeAssessment() {
        AuditUnitAssessment assessment = new AuditUnitAssessment();
        assessment.getReceipts().add(metadata.getDeliveryReceiptId());
        assessment.getEvidenceMetadata().put(metadata.getDeliveryReceiptId(), metadata);
        authorized.put("assessment", mapper.valueToTree(assessment));
    }
}
