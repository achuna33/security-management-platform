package com.codeaudit.code_audit_backend.audit.ai.supplement;

import com.codeaudit.code_audit_backend.audit.ai.*;
import com.codeaudit.code_audit_backend.audit.ai.codestore.SupplementSourceRouter;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;
import static org.junit.jupiter.api.Assertions.*;

class SupplementMethodEvidenceIntegrationTest {
    @TempDir
    Path directory;

    @Test
    void actualArchiveRouterContextAndResendPreserveProofWithoutDuplicatingContent() throws Exception {
        String source = "class Orders { void load() { System.out.println(\"订单😀\"); } void suffix() {} }";
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(directory.resolve("source.zip")))) {
            output.putNextEntry(new ZipEntry("Orders.java"));
            output.write(source.getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }
        CallChainCodeExtractor extractor = new CallChainCodeExtractor();
        ReflectionTestUtils.setField(extractor, "uploadFilePath", directory.toString());
        ReflectionTestUtils.setField(extractor, "maxCodeChars", 24000);
        ReflectionTestUtils.setField(extractor, "fullCodeFrameCount", 6);
        SupplementSourceRouter router = new SupplementSourceRouter(null, null, null, null, extractor, null, null);
        SupplementMethodService service = new SupplementMethodService(extractor, router);
        CallChainFrame frame = CallChainFrame.builder().logicalSignature("Orders.load()V").normalizedSignature("Orders.load()V")
                .className("Orders").methodName("load").file("Orders.java").line("1")
                .role(CallChainFrame.FrameRole.INTERMEDIATE).codeSource(CallChainFrame.CodeSource.MISSING).build();
        CallChainAuditContext context = CallChainAuditContext.builder()
                .chainFrames(new ArrayList<>(Collections.singletonList(frame))).build();
        SupplementMethodRequest request = SupplementMethodRequest.builder().projectId(7L)
                .requestedMethods(Collections.singletonList("Orders.load()V"))
                .alreadySupplemented(new LinkedHashSet<>()).build();
        try (ProjectArchiveSession session = extractor.openArchiveSession("source.zip")) {
            SupplementMethodResult first = service.resolve(context, session, request);
            assertEquals(SupplementMethodStatus.FOUND, first.getItems().get(0).getStatus());
            assertEquals("METHOD_COMPLETE", first.getItems().get(0).getSourceEvidence().getExtent());
            assertNotNull(first.getItems().get(0).getSourceEvidence().getDeliveryReceiptId());
            assertNull(first.getItems().get(0).getSourceEvidence().getContent());
            assertTrue(context.getChainFrames().get(0).isFullCode());
            assertFalse(context.getChainFrames().get(0).getMethodBlock().contains("suffix"));
            assertTrue(first.getSupplementText().contains("订单😀"));
            assertTrue(first.getSupplementText().contains("源码证据"));
            assertTrue(context.getFrames().get(0).isFullCode());
            SupplementMethodResult replay = service.resolve(context, session, request);
            assertEquals(SupplementMethodStatus.ALREADY_SENT, replay.getItems().get(0).getStatus());
            assertTrue(replay.getSupplementText().contains("订单😀"));
            assertEquals(first.getItems().get(0).getSourceEvidence().getDeliveryReceiptId(),
                    replay.getItems().get(0).getSourceEvidence().getDeliveryReceiptId());
        }
    }
}
