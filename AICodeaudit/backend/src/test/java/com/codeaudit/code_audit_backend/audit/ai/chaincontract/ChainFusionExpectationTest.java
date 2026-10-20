package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.analysis.chain.graph.CallGraphAdjacency;
import com.codeaudit.code_audit_backend.analysis.chain.identity.ChainIdentity;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChainEdge;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainEdgeKind;
import com.codeaudit.code_audit_backend.analysis.chain.model.CoverageNote;
import com.codeaudit.code_audit_backend.analysis.chain.model.EdgeOrigin;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-153/PR-B：期望链统一入口（DC3）——GRAPH = 枚举代表元 ∪ 缺失 SAST 链兜底；
 * 降级语义；forceGraph（SHADOW 观察不受 enum-source 限制）。
 */
class ChainFusionExpectationTest {

    private static final String ENTRY = "com.foo.A#a";
    private static final String MID = "com.foo.Svc#m";
    private static final String SINK = "com.foo.Dao#exec";

    private static AuditChain chainOf(String... keys) {
        List<AuditChainEdge> edges = new ArrayList<AuditChainEdge>();
        for (int i = 1; i < keys.length; i++) {
            edges.add(AuditChainEdge.builder()
                    .from(node(keys[i - 1])).to(node(keys[i]))
                    .kind(ChainEdgeKind.UNKNOWN).origin(EdgeOrigin.SAST_SEEDED).build());
        }
        return ChainIdentity.normalize(AuditChain.builder()
                .sink(node(keys[keys.length - 1]))
                .edges(edges)
                .build());
    }

    private static MethodRef node(String key) {
        return MethodRef.builder().method(key).identityKey(key).build();
    }

    /** 内存邻接：边 + 入口。 */
    private static CallGraphAdjacency adjacencyOf(Map<String, List<String>> callers, Map<String, String> entries) {
        return new CallGraphAdjacency() {
            @Override
            public List<CallerEdge> callersOf(String nodeKey) {
                List<String> froms = callers.get(nodeKey);
                if (froms == null) {
                    return Collections.emptyList();
                }
                List<CallerEdge> edges = new ArrayList<CallerEdge>(froms.size());
                for (String from : froms) {
                    edges.add(CallerEdge.builder().fromKey(from)
                            .kind("STATIC_CALL").origin("SAST_SEEDED").heuristic(false).build());
                }
                return edges;
            }

            @Override
            public EntryInfo entryInfoOf(String nodeKey) {
                String type = entries.get(nodeKey);
                return type == null
                        ? EntryInfo.builder().entry(false).type("INTERNAL").build()
                        : EntryInfo.builder().entry(true).type(type).ref("/api/x").build();
            }
        };
    }

    private static Map<String, List<String>> callers(String... pairs) {
        Map<String, List<String>> map = new HashMap<String, List<String>>();
        for (int i = 0; i + 1 < pairs.length; i += 2) {
            List<String> list = map.get(pairs[i + 1]);
            if (list == null) {
                list = new ArrayList<String>();
                map.put(pairs[i + 1], list);
            }
            list.add(pairs[i]);
        }
        return map;
    }

    @Test
    void GRAPH干净_期望集含存量链与代表元() {
        CallGraphAdjacency adjacency = adjacencyOf(
                callers(MID, SINK, ENTRY, MID),
                Collections.singletonMap(ENTRY, "HTTP_ROUTE"));
        List<AuditChain> stored = Collections.singletonList(chainOf(ENTRY, MID, SINK));

        ChainExpectationResolver.ChainExpectation expectation = ChainExpectationResolver.resolve(
                stored, adjacency, "GRAPH", 8, false);

        assertEquals(ChainExpectationResolver.SOURCE_GRAPH, expectation.source);
        assertNull(expectation.degradeReason);
        assertNotNull(expectation.auditReport);
        assertTrue(expectation.auditReport.isClean());
        Set<String> expectedIds = new HashSet<String>();
        for (AuditChain chain : expectation.all) {
            expectedIds.add(chain.getChainId());
        }
        assertTrue(expectedIds.contains(stored.get(0).getChainId()),
                "干净路径期望集必含存量链（枚举构造保证）");
    }

    @Test
    void 断链_缺失链并入期望集并标BOUNDED_绝不静默() {
        // 图缺 Svc→Dao：存量链后缀不中 → missing，但必须并入期望集兜底
        CallGraphAdjacency broken = adjacencyOf(
                callers("com.foo.B#b", SINK),
                Collections.singletonMap("com.foo.B#b", "CLI"));
        List<AuditChain> stored = Collections.singletonList(chainOf(ENTRY, MID, SINK));

        ChainExpectationResolver.ChainExpectation expectation = ChainExpectationResolver.resolve(
                stored, broken, "GRAPH", 8, false);

        assertEquals(ChainExpectationResolver.SOURCE_GRAPH, expectation.source);
        assertNotNull(expectation.auditReport);
        assertEquals(1, expectation.auditReport.missing.size());
        assertEquals(ChainEnumerationAuditor.NO_ENTRY_REACHABLE,
                expectation.auditReport.missing.get(0).reason);

        AuditChain fallback = expectation.auditReport.missing.get(0).chain;
        assertNotNull(fallback.getCoverage());
        assertEquals(CoverageNote.Status.BOUNDED, fallback.getCoverage().getStatus());
        assertEquals(ChainEnumerationAuditor.MISSING_COVERAGE_REASON_PREFIX
                + ChainEnumerationAuditor.NO_ENTRY_REACHABLE, fallback.getCoverage().getReason());
        // 兜底链进入期望集（断言对象，不看日志）
        boolean unioned = false;
        for (AuditChain chain : expectation.all) {
            if (chain.getChainId().equals(fallback.getChainId())) {
                unioned = true;
            }
        }
        assertTrue(unioned, "缺失链必须并入期望集（DC3：绝不静默丢弃）");
    }

    @Test
    void 空枚举_降级INJECT记empty_enumeration() {
        // 空图：sink 无 caller 无入口 → 枚举零链 → 回退存量链
        CallGraphAdjacency empty = adjacencyOf(new HashMap<String, List<String>>(),
                new HashMap<String, String>());
        List<AuditChain> stored = Collections.singletonList(chainOf(ENTRY, MID, SINK));

        ChainExpectationResolver.ChainExpectation expectation = ChainExpectationResolver.resolve(
                stored, empty, "GRAPH", 8, false);

        assertEquals(ChainExpectationResolver.SOURCE_INJECT, expectation.source);
        assertEquals(ChainExpectationResolver.DEGRADE_EMPTY_ENUMERATION, expectation.degradeReason);
        assertEquals(1, expectation.all.size());
        assertEquals(stored.get(0).getChainId(), expectation.all.get(0).getChainId());
    }

    @Test
    void 邻接缺失_降级INJECT记no_adjacency() {
        List<AuditChain> stored = Collections.singletonList(chainOf(ENTRY, MID, SINK));
        ChainExpectationResolver.ChainExpectation expectation = ChainExpectationResolver.resolve(
                stored, null, "GRAPH", 8, false);
        assertEquals(ChainExpectationResolver.SOURCE_INJECT, expectation.source);
        assertEquals(ChainExpectationResolver.DEGRADE_NO_ADJACENCY, expectation.degradeReason);
        assertEquals(stored.size(), expectation.all.size());
    }

    @Test
    void forceGraph_INJECT配置下仍走枚举对拍() {
        // SHADOW 观察口径（DC5）：不受 chain-enum-source=INJECT 限制
        CallGraphAdjacency adjacency = adjacencyOf(
                callers(MID, SINK, ENTRY, MID),
                Collections.singletonMap(ENTRY, "HTTP_ROUTE"));
        List<AuditChain> stored = Collections.singletonList(chainOf(ENTRY, MID, SINK));

        ChainExpectationResolver.ChainExpectation expectation = ChainExpectationResolver.resolve(
                stored, adjacency, "INJECT", 8, true);
        assertEquals(ChainExpectationResolver.SOURCE_GRAPH, expectation.source);
        assertNotNull(expectation.auditReport);
        assertTrue(expectation.auditReport.isClean());
    }

    @Test
    void INJECT直通_不触碰图设施() {
        List<AuditChain> stored = Arrays.asList(chainOf(ENTRY, MID, SINK));
        ChainExpectationResolver.ChainExpectation expectation = ChainExpectationResolver.resolve(
                stored, null, "INJECT", 8, false);
        assertEquals(ChainExpectationResolver.SOURCE_INJECT, expectation.source);
        assertNull(expectation.degradeReason);
        assertNull(expectation.enumeration);
        assertNull(expectation.auditReport);
        assertEquals(stored.get(0).getChainId(), expectation.all.get(0).getChainId());
    }
}
