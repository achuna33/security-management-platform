package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.analysis.chain.graph.CallGraphAdjacency;
import com.codeaudit.code_audit_backend.analysis.chain.graph.GraphEnumerationResult;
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
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-153/PR-B：枚举自证审计器（INV-4 真校验）——后缀对拍与缺失原因分类。
 * 覆盖：① 后缀命中 clean；② 删边断链 NO_ENTRY_REACHABLE；③ sink 被 cap
 * SINK_NOT_IN_GRAPH；④ 触界 ENUM_BOUNDED；⑤ 身份不一致 IDENTITY_MISMATCH；⑥ 单节点链。
 */
class ChainEnumerationAuditorTest {

    private static final String ENTRY = "com.foo.A#a";
    private static final String MID = "com.foo.Svc#m";
    private static final String SINK = "com.foo.Dao#exec";
    private static final String OTHER_SINK = "com.foo.Other#o";

    // ------------------------------------------------------------------
    // 构造工具
    // ------------------------------------------------------------------

    /** 键序列 → 已归一化链（terminal 口径，与各适配器产物同构）。 */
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

    /** 内存邻接：callers 映射 + 入口集。 */
    private static final class Graph {
        final Map<String, List<String>> callers = new HashMap<String, List<String>>();
        final Map<String, String> entries = new HashMap<String, String>();

        Graph edge(String from, String to) {
            List<String> list = callers.get(to);
            if (list == null) {
                list = new ArrayList<String>();
                callers.put(to, list);
            }
            list.add(from);
            return this;
        }

        Graph entry(String key, String type) {
            entries.put(key, type);
            return this;
        }

        CallGraphAdjacency adjacency() {
            return new CallGraphAdjacency() {
                @Override
                public List<CallerEdge> callersOf(String nodeKey) {
                    List<String> froms = Graph.this.callers.get(nodeKey);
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
                    String type = Graph.this.entries.get(nodeKey);
                    return type == null
                            ? EntryInfo.builder().entry(false).type("INTERNAL").build()
                            : EntryInfo.builder().entry(true).type(type).ref("/api/x").build();
                }
            };
        }
    }

    private static Graph intactGraph() {
        return new Graph().edge(ENTRY, MID).edge(MID, SINK).entry(ENTRY, "HTTP_ROUTE");
    }

    // ------------------------------------------------------------------
    // 用例
    // ------------------------------------------------------------------

    @Test
    void 后缀命中_对拍clean() {
        Graph g = intactGraph();
        List<AuditChain> stored = Collections.singletonList(chainOf(ENTRY, MID, SINK));
        GraphEnumerationResult outcome = GraphChainSource.enumerateAndFoldWithAudit(
                g.adjacency(), stored, "graph", null, 8);
        ChainEnumerationAuditor.Report report = ChainEnumerationAuditor.audit(stored, outcome);
        assertTrue(report.isClean(), "SAST 边在图 → 构造保证枚举 ⊇ 存量（后缀命中）");
        assertEquals(1, report.checkedChains);
        assertTrue(report.enumeratedChains >= 1);
    }

    @Test
    void 删边断链_NO_ENTRY_REACHABLE() {
        // 图缺 Svc→Dao（SAST 边未落图），但 sink 已枚举（B→Dao）→ 后缀不中 = 断链
        Graph g = new Graph().edge("com.foo.B#b", SINK).entry("com.foo.B#b", "CLI");
        List<AuditChain> stored = Collections.singletonList(chainOf(ENTRY, MID, SINK));
        GraphEnumerationResult outcome = GraphChainSource.enumerateAndFoldWithAudit(
                g.adjacency(), stored, "graph", null, 8);
        ChainEnumerationAuditor.Report report = ChainEnumerationAuditor.audit(stored, outcome);
        assertEquals(1, report.missing.size());
        assertEquals(ChainEnumerationAuditor.NO_ENTRY_REACHABLE, report.missing.get(0).reason);
        assertEquals(Integer.valueOf(1), report.byReason.get(ChainEnumerationAuditor.NO_ENTRY_REACHABLE));
    }

    @Test
    void sink被cap_SINK_NOT_IN_GRAPH() {
        // 两个 sink、maxSinks=1：第二个 sink 的链从未被枚举 → SINK_NOT_IN_GRAPH
        Graph g = intactGraph();
        g.edge("com.foo.X#x", OTHER_SINK);
        g.entry("com.foo.X#x", "HTTP_ROUTE");
        List<AuditChain> stored = Arrays.asList(
                chainOf(ENTRY, MID, SINK), chainOf("com.foo.X#x", OTHER_SINK));
        GraphEnumerationResult outcome = GraphChainSource.enumerateAndFoldWithAudit(
                g.adjacency(), stored, "graph", null, 1);
        assertEquals(2, outcome.sinkKeyTotal);
        assertEquals(1, outcome.sinkKeysRequested.size());
        ChainEnumerationAuditor.Report report = ChainEnumerationAuditor.audit(stored, outcome);
        assertEquals(1, report.missing.size());
        assertEquals(ChainEnumerationAuditor.SINK_NOT_IN_GRAPH, report.missing.get(0).reason);
    }

    @Test
    void 触界_ENUM_BOUNDED() {
        // 手工构造触界结果：sink 已枚举、未断链推断，但聚合 coverage=BOUNDED
        List<AuditChain> stored = Collections.singletonList(chainOf(ENTRY, MID, SINK));
        GraphEnumerationResult boundedOutcome = new GraphEnumerationResult(
                Collections.<AuditChain>emptyList(),
                Collections.singletonList(chainOf("com.foo.B#b", SINK)),
                Collections.singletonList(SINK),
                Collections.<String>emptyList(), 1, 1,
                CoverageNote.builder().status(CoverageNote.Status.BOUNDED)
                        .boundKind(CoverageNote.BoundKind.CHAINS).boundValue(200).reason("链数触界").build());
        ChainEnumerationAuditor.Report report = ChainEnumerationAuditor.audit(stored, boundedOutcome);
        assertEquals(1, report.missing.size());
        assertEquals(ChainEnumerationAuditor.ENUM_BOUNDED, report.missing.get(0).reason);
    }

    @Test
    void 后缀命中但存量chainId陈旧_IDENTITY_MISMATCH() {
        // 枚举链含该后缀，但存量链 chainId 是遗留旧值（非 terminal 口径）→ 身份不一致
        AuditChain stale = chainOf(ENTRY, MID, SINK).toBuilder()
                .chainId("deadbeef").build();
        List<AuditChain> stored = Collections.singletonList(stale);
        GraphEnumerationResult outcome = new GraphEnumerationResult(
                Collections.<AuditChain>emptyList(),
                Collections.singletonList(chainOf("com.foo.X#x", ENTRY, MID, SINK)),
                Collections.singletonList(SINK),
                Collections.<String>emptyList(), 1, 1, null);
        ChainEnumerationAuditor.Report report = ChainEnumerationAuditor.audit(stored, outcome);
        assertEquals(1, report.missing.size());
        assertEquals(ChainEnumerationAuditor.IDENTITY_MISMATCH, report.missing.get(0).reason);
    }

    @Test
    void 单节点链_后缀命中clean() {
        AuditChain single = chainOf(SINK);
        GraphEnumerationResult outcome = new GraphEnumerationResult(
                Collections.<AuditChain>emptyList(),
                Collections.singletonList(chainOf(ENTRY, SINK)),
                Collections.singletonList(SINK),
                Collections.<String>emptyList(), 1, 1, null);
        ChainEnumerationAuditor.Report report = ChainEnumerationAuditor.audit(
                Collections.singletonList(single), outcome);
        assertTrue(report.isClean(), "单节点链是任何以该节点结尾的枚举链的后缀");
    }

    @Test
    void 图不认识sink_零链产出_SINK_NOT_IN_GRAPH() {
        Graph g = new Graph(); // 空图：sink 无 caller 无入口 → 枚举零链
        List<AuditChain> stored = Collections.singletonList(chainOf(ENTRY, MID, SINK));
        GraphEnumerationResult outcome = GraphChainSource.enumerateAndFoldWithAudit(
                g.adjacency(), stored, "graph", null, 8);
        assertEquals(Collections.singletonList(SINK), outcome.sinkKeysWithoutChains);
        ChainEnumerationAuditor.Report report = ChainEnumerationAuditor.audit(stored, outcome);
        assertEquals(1, report.missing.size());
        assertEquals(ChainEnumerationAuditor.SINK_NOT_IN_GRAPH, report.missing.get(0).reason);
    }
}
