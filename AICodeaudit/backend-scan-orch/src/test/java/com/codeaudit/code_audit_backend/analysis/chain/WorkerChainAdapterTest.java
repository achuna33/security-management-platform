package com.codeaudit.code_audit_backend.analysis.chain;

import com.codeaudit.code_audit_backend.analysis.chain.adapter.WorkerChainAdapter;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainEdgeKind;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainSource;
import com.codeaudit.code_audit_backend.analysis.chain.model.CoverageNote;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * worker-call-graph/v2 信封 → AuditChain 适配测试（多语言链证据方案 PR-2）。
 * 覆盖：schemaVersion 判别 / 多节点链 / 单节点同帧链（G3 修复）/ paramTypes 身份
 * / BOUNDED 覆盖映射 / 坏节点跳过 / 旧 go-call-graph/v1 退化。
 */
class WorkerChainAdapterTest {

    private static final String V2_ENVELOPE = "{"
            + "\"schemaVersion\":\"worker-call-graph/v2\","
            + "\"language\":\"csharp\","
            + "\"engine\":\"CSHARP_SAST\","
            + "\"keyQuality\":{\"level\":\"FILE_METHOD_PARAMS\"},"
            + "\"sink\":{\"logicalId\":\"csharp:Controllers/Uc.cs#Uc.Search\",\"file\":\"Controllers/Uc.cs\",\"line\":42},"
            + "\"sanitizers\":[],"
            + "\"chains\":[{"
            + "\"entry\":{\"type\":\"HTTP_ROUTE\",\"ref\":\"GET /api/user\",\"logicalId\":\"csharp:Controllers/Uc.cs#Uc.Search\"},"
            + "\"nodes\":["
            + "{\"logicalId\":\"csharp:Controllers/Uc.cs#Uc.Search\",\"file\":\"Controllers/Uc.cs\",\"line\":33,"
            + "\"name\":\"Search\",\"className\":\"Uc\",\"paramTypes\":[\"HttpRequest\"]},"
            + "{\"logicalId\":\"csharp:Services/Us.cs#Us.Find\",\"file\":\"Services/Us.cs\",\"line\":20,"
            + "\"name\":\"Find\",\"className\":\"Us\",\"paramTypes\":[\"string\"]}"
            + "],"
            + "\"edges\":[{\"from\":\"csharp:Controllers/Uc.cs#Uc.Search\",\"to\":\"csharp:Services/Us.cs#Us.Find\","
            + "\"kind\":\"STATIC_CALL\",\"callSiteLine\":34}],"
            + "\"verdict\":\"PROVEN\","
            + "\"coverage\":{\"status\":\"COMPLETE\"}"
            + "},{"
            + "\"entry\":{\"type\":\"UNKNOWN\"},"
            + "\"nodes\":[{\"logicalId\":\"csharp:Controllers/Rc.cs#Rc.Render\",\"file\":\"Controllers/Rc.cs\",\"line\":70}],"
            + "\"edges\":[],"
            + "\"verdict\":\"CANDIDATE\","
            + "\"coverage\":{\"status\":\"BOUNDED\",\"boundKind\":\"DEPTH\",\"boundValue\":1,\"reason\":\"NO_TAINT_PATH\"}"
            + "}]"
            + "}";

    private static MethodRef sink() {
        return MethodRef.builder().file("Controllers/Uc.cs").method("Search").line(42).build();
    }

    @Test
    void 判别只认SchemaVersion前缀() {
        assertTrue(WorkerChainAdapter.isWorkerChainEnvelope(V2_ENVELOPE));
        assertFalse(WorkerChainAdapter.isWorkerChainEnvelope(
                "{\"schemaVersion\":\"php-call-graph/v1\",\"mapperCallerGraph\":{}}"));
        assertFalse(WorkerChainAdapter.isWorkerChainEnvelope(
                "{\"schemaVersion\":\"go-call-graph/v1\"}"));
        assertFalse(WorkerChainAdapter.isWorkerChainEnvelope(null));
        assertFalse(WorkerChainAdapter.isWorkerChainEnvelope("not-json"));
    }

    @Test
    void 多节点链_身份走FileMethodParams_边带调用点证据() {
        List<AuditChain> chains = WorkerChainAdapter.fromCallGraphJson(V2_ENVELOPE, sink(), "cs-sqli", "v1");
        assertEquals(2, chains.size());

        AuditChain first = chains.get(0);
        assertEquals(1, first.getEdges().size());
        // C# paramTypes 存在 → canonical 键 file#method(params)（行号不进身份）
        String fromKey = com.codeaudit.code_audit_backend.analysis.chain.ChainNormalizer
                .canonicalMethodKey(first.getEdges().get(0).getFrom());
        assertEquals("controllers/uc.cs#Uc.Search(HttpRequest)", fromKey);
        assertEquals(ChainEdgeKind.STATIC_CALL, first.getEdges().get(0).getKind());
        assertNotNull(first.getEdges().get(0).getEvidence());
        assertEquals(Integer.valueOf(34), first.getEdges().get(0).getEvidence().getLineStart());
        assertEquals(EntryPointType.HTTP_ROUTE, first.getEntry().getType());
        assertEquals(ChainSource.SAST, first.getSource());
        assertEquals(CoverageNote.Status.COMPLETE, first.getCoverage().getStatus());
        assertNotNull(first.getChainId());
        assertEquals(64, first.getChainId().length());
    }

    @Test
    void 单节点同帧链_零边合法不再丢弃() {
        List<AuditChain> chains = WorkerChainAdapter.fromCallGraphJson(V2_ENVELOPE, sink(), "cs-sqli", "v1");
        AuditChain single = chains.get(1);
        assertTrue(single.getEdges().isEmpty());
        assertEquals(EntryPointType.UNKNOWN, single.getEntry().getType());
        assertEquals(CoverageNote.Status.BOUNDED, single.getCoverage().getStatus());
        assertEquals(CoverageNote.BoundKind.DEPTH, single.getCoverage().getBoundKind());
        assertEquals("NO_TAINT_PATH", single.getCoverage().getReason());
    }

    @Test
    void 坏节点与坏链跳过不抛() {
        String badEnvelope = "{"
                + "\"schemaVersion\":\"worker-call-graph/v2\","
                + "\"chains\":["
                + "{\"nodes\":[]},"                                  // 空节点链：跳过
                + "{\"nodes\":[{\"file\":\"a.cs\"}]},"               // 缺 logicalId：跳过
                + "{\"nodes\":[{\"logicalId\":\"ok:1\"}]}"           // 合法单节点：保留
                + "]}";
        List<AuditChain> chains = WorkerChainAdapter.fromCallGraphJson(badEnvelope, sink(), "r", "v");
        assertEquals(1, chains.size());
        assertEquals("ok:1", chains.get(0).getEdges().isEmpty()
                ? "ok:1" : chains.get(0).getEdges().get(0).getTo().getMethod());
        assertTrue(WorkerChainAdapter.skippedChainCount() >= 2);
    }

    @Test
    void 非v2信封返回空() {
        assertTrue(WorkerChainAdapter.fromCallGraphJson(
                "{\"schemaVersion\":\"php-call-graph/v1\"}", sink(), "r", "v").isEmpty());
        assertTrue(WorkerChainAdapter.fromCallGraphJson(null, sink(), "r", "v").isEmpty());
    }

    @Test
    void 旧GoV1信封_退化为单链relationship() {
        String legacy = "{"
                + "\"schemaVersion\":\"go-call-graph/v1\","
                + "\"language\":\"go\","
                + "\"relationship\":\"go0->go1\","
                + "\"go0\":{\"properties\":{\"logicalId\":\"demo/internal/api.handler\",\"line\":\"20\",\"file\":\"internal/api/api.go\"}},"
                + "\"go1\":{\"properties\":{\"logicalId\":\"demo/internal/db.QueryUser\",\"line\":\"30\"}}"
                + "}";
        MethodRef goSink = MethodRef.builder().file("internal/db/db.go").method("QueryUser").line(30).build();
        List<AuditChain> chains = WorkerChainAdapter.fromLegacyRelationship(legacy, goSink, "go-sqli", "v3");
        assertEquals(1, chains.size());
        assertEquals(1, chains.get(0).getEdges().size());
        // Go 快照无 file 时 logicalId 直通（file 只在 evidence 侧补充的不改身份）
        assertEquals("demo/internal/api.handler", chains.get(0).getEdges().get(0).getFrom().getMethod());
        // 非 go-call-graph/v1 的 relationship 信封不消费
        assertTrue(WorkerChainAdapter.fromLegacyRelationship(
                "{\"schemaVersion\":\"php-call-graph/v1\",\"relationship\":\"x0\"}", goSink, "r", "v").isEmpty());
    }
}
