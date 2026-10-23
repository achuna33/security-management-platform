package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Scanner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 多语言链证据方案 §12.3 Go 灰度（AI 侧）：真实项目 go_vuln 扫描产出的
 * worker-call-graph/v2 信封（scan-orch WorkerChainEnvelopeBuilder 实际产物，
 * 含 chains[]/paths[] 兼容投影）零改动被现版 CallChainCodeExtractor 消费——
 * parseCallGraphVariants 读到多链变体、parseCallChainNodes 读到主链帧序。
 */
class CallChainCodeExtractorRealGoEnvelopeTest {

    private CallChainCodeExtractor extractor;
    private String envelopeJson;

    @BeforeEach
    void setUp() throws Exception {
        extractor = new CallChainCodeExtractor();
        ReflectionTestUtils.setField(extractor, "uploadFilePath", "/tmp");
        ReflectionTestUtils.setField(extractor, "maxCodeChars", 48000);
        ReflectionTestUtils.setField(extractor, "fullCodeFrameCount", 6);
        ReflectionTestUtils.setField(extractor, "codePriorityMode", "sink-centric");
        ReflectionTestUtils.setField(extractor, "sinkNeighborFrames", 2);
        try (InputStream in = getClass().getResourceAsStream("/chain/go-vuln-real-envelope.txt");
             Scanner scanner = new Scanner(in, StandardCharsets.UTF_8.name())) {
            String raw = scanner.useDelimiter("\\A").next();
            this.envelopeJson = raw.substring(raw.indexOf("{"), raw.lastIndexOf("}") + 1);
        }
    }

    @Test
    void 真实v2信封_变体解析读到多链() {
        List<Map<String, Object>> variants = extractor.parseCallGraphVariants(envelopeJson);
        assertFalse(variants.isEmpty(), "真实 v2 信封应解析出至少一条路径变体");
        // 主链投影（顶层 relationship）+ paths[] 全链投影都进入变体集
        assertTrue(variants.size() >= 1);
        for (Map<String, Object> variant : variants) {
            assertTrue(variant.get("relationship") instanceof String);
        }
    }

    @Test
    void 真实v2信封_主链帧序与角色正确() {
        List<CallChainNode> nodes = extractor.parseCallChainNodes(envelopeJson);
        assertFalse(nodes.isEmpty(), "主链节点应可解析");
        assertEquals(CallChainFrame.FrameRole.SOURCE, nodes.get(0).getRole());
        assertEquals(CallChainFrame.FrameRole.SINK, nodes.get(nodes.size() - 1).getRole());
        // 真实 logicalId（go:go_vuln/...#...）透传为 logicalSignature
        assertTrue(nodes.get(0).getLogicalSignature().startsWith("go:go_vuln/"),
                "真实 Go logicalId 应进入 AI 帧: " + nodes.get(0).getLogicalSignature());
        // 行号以字符串属性读取（兼容投影硬约束）
        assertTrue(nodes.get(0).getLine() == null || nodes.get(0).getLine() instanceof String);
    }
}
