package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CallChainCodeExtractorTest {

    private CallChainCodeExtractor extractor;

    private static final String SAMPLE_GRAPH = "{"
            + "\"relationship\":\"x->y->z\","
            + "\"x\":{\"properties\":{"
            + "\"logicalId\":\"com.example.vuln.controller.FileReadController.readFile(Ljava/lang/String;)Ljava/lang/String;\","
            + "\"className\":\"com.example.vuln.controller.FileReadController\","
            + "\"name\":\"readFile\",\"line\":\"42\"}},"
            + "\"y\":{\"properties\":{"
            + "\"logicalId\":\"com.example.vuln.service.FileReadService.readFile(Ljava/lang/String;)Ljava/lang/String;\","
            + "\"className\":\"com.example.vuln.service.FileReadService\","
            + "\"name\":\"readFile\",\"line\":\"88\"}},"
            + "\"z\":{\"properties\":{"
            + "\"logicalId\":\"java.io.FileReader.(Ljava/lang/String;)V\","
            + "\"className\":\"java.io.FileReader\","
            + "\"name\":\"\",\"line\":\"\"}}"
            + "}";

    @BeforeEach
    void setUp() {
        extractor = new CallChainCodeExtractor();
        ReflectionTestUtils.setField(extractor, "uploadFilePath", "/tmp");
        ReflectionTestUtils.setField(extractor, "maxCodeChars", 48000);
        ReflectionTestUtils.setField(extractor, "fullCodeFrameCount", 6);
        ReflectionTestUtils.setField(extractor, "codePriorityMode", "sink-centric");
        ReflectionTestUtils.setField(extractor, "sinkNeighborFrames", 2);
    }

    @Test
    void parseCallChainNodes_preservesOrderAndMetadata() {
        List<CallChainNode> nodes = extractor.parseCallChainNodes(SAMPLE_GRAPH);
        assertEquals(3, nodes.size());
        assertEquals(0, nodes.get(0).getIndex());
        assertEquals(CallChainFrame.FrameRole.SOURCE, nodes.get(0).getRole());
        assertEquals("com.example.vuln.controller.FileReadController", nodes.get(0).getClassName());
        assertEquals("readFile", nodes.get(0).getMethodName());
        assertEquals(CallChainFrame.FrameRole.SINK, nodes.get(2).getRole());
        assertEquals("java.io.FileReader.(Ljava/lang/String;)V", nodes.get(2).getLogicalSignature());
    }

    @Test
    void normalizer_mapsConstructorSignature() {
        String raw = "java.io.FileReader.(Ljava/lang/String;)V";
        assertEquals("java.io.FileReader.<init>(Ljava/lang/String;)V",
                CallChainSignatureNormalizer.normalize(raw));
        assertTrue(CallChainSignatureNormalizer.lookupKeys(raw).contains(raw));
    }

    @Test
    void resolveFrameByMethodHint_disambiguatesReadFile() {
        List<CallChainFrame> chain = Arrays.asList(
                frame(0, "com.example.vuln.controller.FileReadController.readFile(Ljava/lang/String;)Ljava/lang/String;",
                        "FileReadController", "readFile", CallChainFrame.FrameRole.SOURCE),
                frame(1, "com.example.vuln.service.FileReadService.readFile(Ljava/lang/String;)Ljava/lang/String;",
                        "FileReadService", "readFile", CallChainFrame.FrameRole.INTERMEDIATE),
                frame(2, "java.io.FileReader.(Ljava/lang/String;)V",
                        "java.io.FileReader", "<init>", CallChainFrame.FrameRole.SINK)
        );
        CallChainAuditContext ctx = CallChainAuditContext.builder()
                .chainFrames(chain)
                .frames(chain)
                .build();

        CallChainFrame service = ctx.resolveFrameByMethodHint(
                "com.example.vuln.service.FileReadService.readFile");
        assertNotNull(service);
        assertEquals(1, service.getIndex());

        assertNull(ctx.resolveFrameByMethodHint("readFile"));
    }

    @Test
    void formatCodeBlocks_missingFrameShowsSignature() {
        CallChainFrame missing = frame(2, "java.io.FileReader.(Ljava/lang/String;)V",
                "java.io.FileReader", "<init>", CallChainFrame.FrameRole.SINK);
        missing.setCodeSource(CallChainFrame.CodeSource.MISSING);
        missing.setFullCode(false);
        missing.setMethodBlock(null);

        String blocks = extractor.formatCodeBlocks(Arrays.asList(missing));
        assertTrue(blocks.contains("java.io.FileReader.(Ljava/lang/String;)V"));
        assertTrue(blocks.contains("项目内未找到实现"));
    }

    @Test
    void buildContext_withoutZip_marksProjectFramesMissing() {
        VulnerabilityDTO vuln = new VulnerabilityDTO();
        vuln.setId(1L);
        vuln.setType("file_read");
        vuln.setDescription("path traversal");
        vuln.setSlink(".*FileReader.*");
        vuln.setCallGraph(SAMPLE_GRAPH);

        CallChainAuditContext ctx = extractor.buildContext(vuln, ProjectArchiveSession.open("/tmp", null, null));
        assertNotNull(ctx);
        assertEquals(3, ctx.getChainFrames().size());
        assertTrue(ctx.getStack().contains("调用链"));
        assertTrue(ctx.getType().contains("file_read"));
        assertTrue(ctx.getSlink().contains("FileReader"));
        for (CallChainFrame f : ctx.getChainFrames()) {
            assertEquals(CallChainFrame.CodeSource.MISSING, f.getCodeSource());
        }
    }

    @Test
    void buildSinkCentricOrder_prioritizesSinkAndEntry() {
        @SuppressWarnings("unchecked")
        List<Integer> order = (List<Integer>) ReflectionTestUtils.invokeMethod(
                extractor, "buildSinkCentricOrder", 3);
        assertEquals(Integer.valueOf(2), order.get(0));
        assertEquals(Integer.valueOf(0), order.get(1));
    }

    private static CallChainFrame frame(int index, String sig, String className, String methodName,
                                        CallChainFrame.FrameRole role) {
        return CallChainFrame.builder()
                .index(index)
                .logicalSignature(sig)
                .normalizedSignature(CallChainSignatureNormalizer.normalize(sig))
                .className(className)
                .methodName(methodName)
                .role(role)
                .codeSource(CallChainFrame.CodeSource.PROJECT)
                .fullCode(false)
                .build();
    }
}
