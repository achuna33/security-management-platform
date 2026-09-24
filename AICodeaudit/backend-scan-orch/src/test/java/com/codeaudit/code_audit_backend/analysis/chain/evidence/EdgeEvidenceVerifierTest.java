package com.codeaudit.code_audit_backend.analysis.chain.evidence;

import com.codeaudit.code_audit_backend.analysis.chain.evidence.EdgeEvidenceVerifier.EdgeProposal;
import com.codeaudit.code_audit_backend.analysis.chain.evidence.EdgeEvidenceVerifier.VerifyResult;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S4/TODO-072 边级证据守门（INV-5）：图已核直通、三类幻觉边全拒（虚构文件/行号片段漂移/
 * 类型模式不符）、真实路由与反射证据通过。
 */
class EdgeEvidenceVerifierTest {

    private static final EdgeEvidenceVerifier.InMemoryCodeSource CODE =
            new EdgeEvidenceVerifier.InMemoryCodeSource()
                    .add("src/routes.java",
                            "package com.foo;",
                            "@GetMapping(\"/api/order\")",
                            "public ResponseEntity<Order> create(OrderRequest req) {",
                            "    return orderService.handle(req);",
                            "}")
                    .add("src/reflect.java",
                            "Class<?> cls = Class.forName(\"com.foo.Payer\");",
                            "Method m = cls.getMethod(\"pay\", String.class);",
                            "m.invoke(instance, input);");

    private static final EdgeEvidenceVerifier EXISTING = new EdgeEvidenceVerifier(
            (from, to) -> "graph-a".equals(from) && to != null && to.startsWith("graph-b#"), CODE);

    private static EdgeProposal proposal(String kind, String file, Integer start, Integer end,
                                         String snippet, String toKey) {
        return EdgeProposal.builder()
                .fromKey("from#method()").toKey(toKey)
                .kind(kind)
                .evidenceFile(file).evidenceLineStart(start).evidenceLineEnd(end)
                .evidenceSnippet(snippet)
                .build();
    }

    @Test
    void 图已核_直通且带佐证注记() {
        EdgeProposal graphEdge = EdgeProposal.builder()
                .fromKey("graph-a").toKey("graph-b#target()")
                .kind("STATIC_CALL").build();
        VerifyResult result = EXISTING.verify(graphEdge);
        assertTrue(result.isVerified());
        assertTrue(result.isCorroborated());
        assertEquals("EXISTING_IN_GRAPH", result.getReason());
    }

    @Test
    void 虚构文件_拒绝FILE_NOT_FOUND() {
        VerifyResult result = EXISTING.verify(
                proposal("REFLECTION", "src/not-exist.java", 1, 3, "Class.forName", "com.foo.X#x()"));
        assertFalse(result.isVerified());
        assertEquals("FILE_NOT_FOUND", result.getReason());
    }

    @Test
    void 片段不存在_拒绝SNIPPET_NOT_FOUND() {
        VerifyResult result = EXISTING.verify(
                proposal("ROUTE_BINDING", "src/routes.java", 1, 3, "完全无关的片段内容", "/api/order#x"));
        assertFalse(result.isVerified());
        assertEquals("SNIPPET_NOT_FOUND", result.getReason());
    }

    @Test
    void 无片段且行号越界_拒绝SNIPPET_NOT_FOUND() {
        VerifyResult result = EXISTING.verify(
                proposal("UNKNOWN", "src/routes.java", 999, 999, null, "x#y"));
        assertFalse(result.isVerified());
        assertEquals("SNIPPET_NOT_FOUND", result.getReason());
    }

    @Test
    void 反射边_目标类名匹配通过_目标不符拒绝() {
        VerifyResult ok = EXISTING.verify(proposal("REFLECTION", "src/reflect.java", 1, 2,
                "Class.forName(\"com.foo.Payer\")", "com.foo.Payer#pay()"));
        assertTrue(ok.isVerified());
        assertEquals("EVIDENCE_MATCHED", ok.getReason());

        VerifyResult mismatch = EXISTING.verify(proposal("REFLECTION", "src/reflect.java", 1, 2,
                "Class.forName(\"com.foo.Payer\")", "com.other.Target#pay()"));
        assertFalse(mismatch.isVerified());
        assertEquals("KIND_PATTERN_MISMATCH", mismatch.getReason());
    }

    @Test
    void 路由边_真实注册语句通过_无路由形态拒绝() {
        VerifyResult ok = EXISTING.verify(proposal("ROUTE_BINDING", "src/routes.java", 2, 2,
                "@GetMapping(\"/api/order\")", "/api/order#create"));
        assertTrue(ok.isVerified());

        VerifyResult mismatch = EXISTING.verify(proposal("ROUTE_BINDING", "src/reflect.java", 1, 1,
                "Class<?> cls = Class.forName", "/api/order#create"));
        assertFalse(mismatch.isVerified());
        assertEquals("KIND_PATTERN_MISMATCH", mismatch.getReason());
    }

    @Test
    void 静态调用边_目标方法名出现在证据中通过() {
        VerifyResult ok = EXISTING.verify(proposal("STATIC_CALL", "src/routes.java", 4, 4,
                "orderService.handle(req);", "com.foo.OrderService#handle()"));
        assertTrue(ok.isVerified());

        VerifyResult mismatch = EXISTING.verify(proposal("STATIC_CALL", "src/routes.java", 4, 4,
                "orderService.handle(req);", "com.foo.Other#unrelated()"));
        assertFalse(mismatch.isVerified());
        assertEquals("KIND_PATTERN_MISMATCH", mismatch.getReason());
    }

    @Test
    void 非法提议_拒绝INVALID() {
        assertFalse(EXISTING.verify(null).isVerified());
        assertEquals("INVALID", EXISTING.verify(null).getReason());
        assertFalse(EXISTING.verify(EdgeProposal.builder().fromKey(" ").toKey("b").build()).isVerified());
    }
}
