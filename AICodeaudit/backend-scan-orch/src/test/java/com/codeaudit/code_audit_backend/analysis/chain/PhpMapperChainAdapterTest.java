package com.codeaudit.code_audit_backend.analysis.chain;

import com.codeaudit.code_audit_backend.analysis.chain.adapter.PhpMapperChainAdapter;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainSource;
import com.codeaudit.code_audit_backend.analysis.chain.model.CoverageNote;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * PHP mapperCallerGraph 包络 → AuditChain 适配测试（S1/TODO-069 PR-3）。
 * 包络形态对齐 PhpFindingPersistenceService.toFindingCallGraphJson 真实产出：
 * relationship 键序权威、phpN.properties.logicalId 节点、sanitizers/truncated/limit 注解。
 */
class PhpMapperChainAdapterTest {

    private static String envelope(boolean truncated, String sanitizersJson) {
        return "{"
                + "\"schemaVersion\":\"php-call-graph/v1\","
                + "\"language\":\"php\","
                + "\"workerGraph\":{\"nodes\":[],\"edges\":[]},"
                + sanitizersJson
                + "\"relationship\":\"php0->php1\","
                + "\"mapperCallerGraph\":{"
                + "\"schemaVersion\":\"mapper-caller-graph/v1\","
                + "\"pathCount\":2,\"limit\":8,\"truncated\":" + truncated + ","
                + "\"chains\":["
                + "{\"relationship\":\"php0->php1->php2\","
                + "\"php0\":{\"properties\":{\"logicalId\":\"php:vul/sqli/a.php#file-scope\",\"line\":1,\"entryType\":\"file\"}},"
                + "\"php1\":{\"properties\":{\"logicalId\":\"php:vul/sqli/b.php#run\",\"line\":12}},"
                + "\"php2\":{\"properties\":{\"logicalId\":\"php:vul/sqli/c.php#query\",\"line\":48}}},"
                + "{\"relationship\":\"php0->php1\","
                + "\"php0\":{\"properties\":{\"logicalId\":\"php:vul/sqli/a.php#file-scope\",\"line\":1,\"entryType\":\"http\"}},"
                + "\"php1\":{\"properties\":{\"logicalId\":\"php:vul/sqli/c.php#query\",\"line\":48}}"
                + "}]}}"
                ;
    }

    private static MethodRef sink() {
        return MethodRef.builder().file("vul/sqli/c.php").method("query").line(48).build();
    }

    @Test
    void 包络转链_节点序与入口映射正确() {
        List<AuditChain> chains = PhpMapperChainAdapter.fromCallGraphJson(
                envelope(false, ""), sink(), "php-sql-injection-raw-query", "v5");
        assertEquals(2, chains.size());

        AuditChain first = chains.get(0);
        assertEquals(2, first.getEdges().size());
        assertEquals("php:vul/sqli/a.php#file-scope", first.getEdges().get(0).getFrom().getMethod());
        assertEquals("php:vul/sqli/c.php#query", first.getEdges().get(1).getTo().getMethod());
        assertEquals(ChainSource.SAST, first.getSource());
        assertEquals(CoverageNote.Status.COMPLETE, first.getCoverage().getStatus());
        // 首链入口 entryType=file → UNKNOWN（file-scope 归 UNKNOWN 留 ref）
        assertEquals(EntryPointType.UNKNOWN, first.getEntry().getType());
        // 次链入口 entryType=http → HTTP_ROUTE
        assertEquals(EntryPointType.HTTP_ROUTE, chains.get(1).getEntry().getType());
        // 两条链路径不同 → chainId 不同
        assertNotEquals(first.getChainId(), chains.get(1).getChainId());
    }

    @Test
    void 截断包络_覆盖标注为BOUNDED() {
        List<AuditChain> chains = PhpMapperChainAdapter.fromCallGraphJson(
                envelope(true, ""), sink(), "r", "v");
        assertEquals(CoverageNote.Status.BOUNDED, chains.get(0).getCoverage().getStatus());
        assertEquals(CoverageNote.BoundKind.CHAINS, chains.get(0).getCoverage().getBoundKind());
        assertEquals(Integer.valueOf(8), chains.get(0).getCoverage().getBoundValue());
    }

    @Test
    void sanitizers进等价类键_有无不可同桶() {
        MethodRef sink = sink();
        List<AuditChain> withSanitizer = PhpMapperChainAdapter.fromCallGraphJson(
                envelope(false, "\"sanitizers\":[\"htmlspecialchars\"],"), sink, "r", "v");
        List<AuditChain> without = PhpMapperChainAdapter.fromCallGraphJson(
                envelope(false, ""), sink, "r", "v");
        assertEquals(withSanitizer.size(), without.size());
        assertNotEquals(withSanitizer.get(0).getEqClassKey(), without.get(0).getEqClassKey());
    }

    @Test
    void 非PHP包络与脏数据防御() {
        assertTrue(PhpMapperChainAdapter.fromCallGraphJson(null, sink(), "r", "v").isEmpty());
        assertTrue(PhpMapperChainAdapter.fromCallGraphJson("{}", sink(), "r", "v").isEmpty());
        assertTrue(PhpMapperChainAdapter.fromCallGraphJson(
                "{\"mapperCallerGraph\":{\"chains\":[]}}", sink(), "r", "v").isEmpty());
        // relationship 缺 logicalId 的链跳过，不抛异常
        List<AuditChain> chains = PhpMapperChainAdapter.fromCallGraphJson(
                "{\"mapperCallerGraph\":{\"chains\":[{\"relationship\":\"php0->php1\","
                        + "\"php0\":{\"properties\":{}},"
                        + "\"php1\":{\"properties\":{\"logicalId\":\"php:x#only\"}}}]}}",
                sink(), "r", "v");
        assertTrue(chains.isEmpty());
    }

    @Test
    void 环折叠_php链同样适用() {
        String cyclic = "{\"mapperCallerGraph\":{\"chains\":[{"
                + "\"relationship\":\"php0->php1->php2->php1->php3\","
                + "\"php0\":{\"properties\":{\"logicalId\":\"a\",\"entryType\":\"file\"}},"
                + "\"php1\":{\"properties\":{\"logicalId\":\"b\"}},"
                + "\"php2\":{\"properties\":{\"logicalId\":\"c\"}},"
                + "\"php3\":{\"properties\":{\"logicalId\":\"d\"}}}]}}";
        List<AuditChain> chains = PhpMapperChainAdapter.fromCallGraphJson(cyclic, sink(), "r", "v");
        assertEquals(1, chains.size());
        assertEquals(3, chains.get(0).getEdges().size());
        assertEquals(1, chains.get(0).getBackEdges().size());
    }

    @Test
    void 同帧单节点链_零边物化_sink即节点() {
        // entryReach 深度 0：relationship 声明即单节点（入口与汇点同方法，如 Install.php#baseConfig）
        String intraFrame = "{\"mapperCallerGraph\":{\"chains\":[{"
                + "\"relationship\":\"php0\","
                + "\"php0\":{\"properties\":{\"logicalId\":\"php:app/api/controller/Install.php#baseConfig\",\"line\":502,\"entryType\":\"controller\"}}"
                + "}]}}";
        MethodRef sink = MethodRef.builder()
                .file("app/api/controller/Install.php").method("baseConfig").line(502).build();
        List<AuditChain> chains = PhpMapperChainAdapter.fromCallGraphJson(intraFrame, sink, "r", "v");
        assertEquals(1, chains.size());
        AuditChain chain = chains.get(0);
        // 零边单节点：不伪造 X→X 自环边（归一化也会剔除）
        assertTrue(chain.getEdges() == null || chain.getEdges().isEmpty());
        assertEquals(ChainSource.SAST, chain.getSource());
        assertEquals(CoverageNote.Status.COMPLETE, chain.getCoverage().getStatus());
        // entryType=controller → 宽松映射 UNKNOWN 但保留 ref
        assertEquals(EntryPointType.UNKNOWN, chain.getEntry().getType());
        assertEquals("controller", chain.getEntry().getRef());
        // 幂等：同输入再物化 chainId 不变
        List<AuditChain> again = PhpMapperChainAdapter.fromCallGraphJson(intraFrame, sink, "r", "v");
        assertEquals(chain.getChainId(), again.get(0).getChainId());
        // 同帧链与多节点链 chainId 必然不同（节点序列不同）
        List<AuditChain> multi = PhpMapperChainAdapter.fromCallGraphJson(envelope(false, ""), sink(), "r", "v");
        assertEquals(2, multi.size());
        assertNotEquals(chain.getChainId(), multi.get(0).getChainId());
    }
}
