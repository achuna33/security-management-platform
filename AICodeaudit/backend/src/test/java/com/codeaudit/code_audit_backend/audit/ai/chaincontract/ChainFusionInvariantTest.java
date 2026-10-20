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
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-153/PR-F：链融合不变量 Harness（resolver/auditor 级，对象断言不看日志）。
 * <ul>
 *   <li>INV-4 正向：stored ⊆ 枚举（后缀）→ audit clean，期望集=代表元；</li>
 *   <li>INV-4 负向：删一条边 → missing（reason 正确）+ 期望集包含该链；</li>
 *   <li>BOUNDED：触界 → reason=ENUM_BOUNDED 且仍并入期望集。</li>
 * </ul>
 * INV-7 跨源不变量见 backend-scan-orch ChainIdentityTest（snapshot 与枚举同链同 id）。
 */
class ChainFusionInvariantTest {

    private static final String ENTRY = "com.foo.A#a";
    private static final String MID = "com.foo.Svc#m";
    private static final String SINK = "com.foo.Dao#exec";

    // ------------------------------------------------------------------
    // 构造工具（内存邻接 + 键序列链）
    // ------------------------------------------------------------------

    private static MethodRef node(String key) {
        return MethodRef.builder().method(key).identityKey(key).build();
    }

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

    /** 内存邻接 Builder：edge(from,to) 建反向 callers 映射；entry(key,type) 声明入口。 */
    private static final class InMemoryAdjacency {
        private final Map<String, List<String>> callers = new HashMap<String, List<String>>();
        private final Map<String, String> entries = new HashMap<String, String>();

        InMemoryAdjacency edge(String from, String to) {
            List<String> list = callers.get(to);
            if (list == null) {
                list = new ArrayList<String>();
                callers.put(to, list);
            }
            list.add(from);
            return this;
        }

        InMemoryAdjacency entry(String key, String type) {
            entries.put(key, type);
            return this;
        }

        CallGraphAdjacency build() {
            return new CallGraphAdjacency() {
                @Override
                public List<CallerEdge> callersOf(String nodeKey) {
                    List<String> froms = InMemoryAdjacency.this.callers.get(nodeKey);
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
                    String type = InMemoryAdjacency.this.entries.get(nodeKey);
                    return type == null
                            ? EntryInfo.builder().entry(false).type("INTERNAL").build()
                            : EntryInfo.builder().entry(true).type(type).ref("/api/x").build();
                }
            };
        }
    }

    // ------------------------------------------------------------------
    // 不变量
    // ------------------------------------------------------------------

    @Test
    void INV4正向_SAST边在图_枚举包含且期望集为代表元() {
        CallGraphAdjacency adjacency = new InMemoryAdjacency()
                .edge(ENTRY, MID).edge(MID, SINK).entry(ENTRY, "HTTP_ROUTE").build();
        List<AuditChain> stored = Collections.singletonList(chainOf(ENTRY, MID, SINK));

        ChainExpectationResolver.ChainExpectation expectation = ChainExpectationResolver.resolve(
                stored, adjacency, "GRAPH", 8, false);

        assertTrue(expectation.auditReport.isClean(), "stored ⊆ 枚举（后缀对拍）→ clean");
        assertEquals(ChainExpectationResolver.SOURCE_GRAPH, expectation.source);
        assertTrue(expectation.all.size() >= 1);
        // 期望集含存量链 id（代表元即枚举出的同一条链）
        boolean contains = false;
        for (AuditChain chain : expectation.all) {
            if (stored.get(0).getChainId().equals(chain.getChainId())) {
                contains = true;
            }
        }
        assertTrue(contains);
    }

    @Test
    void INV4负向_删边必missing且期望集仍含该链() {
        // 图缺 MID→SINK（SAST 边未落图）：断链必须响亮，缺失链并入期望集
        CallGraphAdjacency broken = new InMemoryAdjacency()
                .edge("com.foo.B#b", SINK).entry("com.foo.B#b", "CLI").build();
        List<AuditChain> stored = Collections.singletonList(chainOf(ENTRY, MID, SINK));

        ChainExpectationResolver.ChainExpectation expectation = ChainExpectationResolver.resolve(
                stored, broken, "GRAPH", 8, false);

        assertNotNull(expectation.auditReport);
        assertEquals(1, expectation.auditReport.missing.size());
        assertEquals(ChainEnumerationAuditor.NO_ENTRY_REACHABLE,
                expectation.auditReport.missing.get(0).reason);
        AuditChain missing = expectation.auditReport.missing.get(0).chain;
        boolean unioned = false;
        for (AuditChain chain : expectation.all) {
            if (missing.getChainId().equals(chain.getChainId())) {
                unioned = true;
                assertEquals(CoverageNote.Status.BOUNDED, chain.getCoverage().getStatus());
                assertTrue(chain.getCoverage().getReason()
                        .startsWith(ChainEnumerationAuditor.MISSING_COVERAGE_REASON_PREFIX));
            }
        }
        assertTrue(unioned, "负向不变量：缺失链必须并入期望集（断言对象，不看日志）");
        // 代表元（B→Dao 链）也在期望集里——只能比 SAST 多
        assertTrue(expectation.all.size() >= 2);
    }

    @Test
    void 触界_ENUM_BOUNDED_仍并入期望集() {
        // 手工构造触界枚举结果：sink 枚举过但聚合 BOUNDED，后缀不中 → ENUM_BOUNDED 兜底
        List<AuditChain> stored = Collections.singletonList(chainOf(ENTRY, MID, SINK));
        com.codeaudit.code_audit_backend.analysis.chain.graph.GraphEnumerationResult bounded =
                new com.codeaudit.code_audit_backend.analysis.chain.graph.GraphEnumerationResult(
                        Collections.<AuditChain>emptyList(),
                        Collections.singletonList(chainOf("com.foo.B#b", SINK)),
                        Collections.singletonList(SINK),
                        Collections.<String>emptyList(), 1, 1,
                        CoverageNote.builder().status(CoverageNote.Status.BOUNDED)
                                .boundKind(CoverageNote.BoundKind.CHAINS).boundValue(200)
                                .reason("链数触界").build());

        ChainEnumerationAuditor.Report report = ChainEnumerationAuditor.audit(stored, bounded);
        assertEquals(1, report.missing.size());
        assertEquals(ChainEnumerationAuditor.ENUM_BOUNDED, report.missing.get(0).reason);
        // 兜底并入（resolver 口径）
        List<AuditChain> unioned = ChainContractBudget.cap(
                unionForTest(stored, report), 40);
        assertEquals(1, unioned.size(), "BOUNDED 缺失链并入期望集（cap 不丢兜底）");
    }

    /** resolver 内部 union 语义的最小复刻（missing 链集合；仅本用例断言用）。 */
    private static List<AuditChain> unionForTest(List<AuditChain> stored,
                                                 ChainEnumerationAuditor.Report report) {
        List<AuditChain> union = new ArrayList<AuditChain>(report.missing.size());
        for (ChainEnumerationAuditor.Missing miss : report.missing) {
            union.add(miss.chain);
        }
        return union;
    }

    @Test
    void 跨链不变量_不同物理链不同id() {
        assertNotEquals(chainOf(ENTRY, MID, SINK).getChainId(),
                chainOf(ENTRY, SINK).getChainId());
    }
}
