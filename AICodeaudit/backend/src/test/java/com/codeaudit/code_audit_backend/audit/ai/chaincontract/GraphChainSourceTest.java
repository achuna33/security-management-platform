package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.analysis.chain.graph.CallGraphAdjacency;
import com.codeaudit.code_audit_backend.analysis.chain.graph.UnionGraphChainEnumerator;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChainEdge;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainEdgeKind;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainSource;
import com.codeaudit.code_audit_backend.analysis.chain.model.CoverageNote;
import com.codeaudit.code_audit_backend.analysis.chain.model.EdgeOrigin;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPoint;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S5/TODO-073 深接线：GRAPH 链源（枚举+折叠+构造保证）、verdicts-only 解析、
 * 模式开关语义与覆盖摘要。
 */
class GraphChainSourceTest {

    private static final CallGraphAdjacency ADJACENCY = new CallGraphAdjacency() {
        @Override
        public List<CallerEdge> callersOf(String nodeKey) {
            // 存量 SAST 链的边（A→Svc→Dao）已按 S3 落图；另有 SAST 未发现的 B→Dao 直连
            if ("com.foo.Dao#exec".equals(nodeKey)) {
                List<CallerEdge> edges = new ArrayList<CallerEdge>();
                edges.add(CallerEdge.builder().fromKey("com.foo.Svc#m").kind("STATIC_CALL")
                        .origin("SAST_SEEDED").heuristic(false).build());
                edges.add(CallerEdge.builder().fromKey("com.foo.B#b").kind("STATIC_CALL")
                        .origin("SAST_SEEDED").heuristic(false).build());
                return edges;
            }
            if ("com.foo.Svc#m".equals(nodeKey)) {
                List<CallerEdge> edges = new ArrayList<CallerEdge>();
                edges.add(CallerEdge.builder().fromKey("com.foo.A#a").kind("STATIC_CALL")
                        .origin("SAST_SEEDED").heuristic(false).build());
                return edges;
            }
            return Collections.emptyList();
        }

        @Override
        public EntryInfo entryInfoOf(String nodeKey) {
            if ("com.foo.A#a".equals(nodeKey)) {
                return EntryInfo.builder().entry(true).type("HTTP_ROUTE").ref("/api/a").build();
            }
            if ("com.foo.B#b".equals(nodeKey)) {
                // CLI 入口（不同入口族 → 独立等价类，折叠不并类）
                return EntryInfo.builder().entry(true).type("CLI").ref("main").build();
            }
            return EntryInfo.builder().entry(false).type("INTERNAL").build();
        }
    };

    private static AuditChain storedChain(String entryRef) {
        MethodRef entry = MethodRef.builder().method("com.foo.A#a").build();
        MethodRef mid = MethodRef.builder().method("com.foo.Svc#m").build();
        MethodRef sink = MethodRef.builder().method("com.foo.Dao#exec").build();
        return AuditChain.builder()
                .chainId(ChainNormalizerHolder.chainId(entryRef, entry, mid, sink))
                .sink(sink)
                .edges(Arrays.asList(
                        AuditChainEdge.builder().from(entry).to(mid)
                                .kind(ChainEdgeKind.STATIC_CALL).origin(EdgeOrigin.SAST_SEEDED).build(),
                        AuditChainEdge.builder().from(mid).to(sink)
                                .kind(ChainEdgeKind.STATIC_CALL).origin(EdgeOrigin.SAST_SEEDED).build()))
                .entry(EntryPoint.builder().type(EntryPointType.HTTP_ROUTE).ref(entryRef).build())
                .eqClassKey("eq-" + entryRef)
                .coverage(CoverageNote.builder().status(CoverageNote.Status.COMPLETE).build())
                .source(ChainSource.SAST)
                .build();
    }

    /** chainId 构造辅助（避免测试类静态导入 normalizer 冲突）。 */
    private static final class ChainNormalizerHolder {
        static String chainId(String entryRef, MethodRef... nodes) {
            return com.codeaudit.code_audit_backend.analysis.chain.ChainNormalizer.chainId(
                    nodes[nodes.length - 1], Arrays.asList(nodes));
        }
    }

    @Test
    void GRAPH模式_枚举供给含SAST链且可多于存量_折叠去重() {
        // 存量 1 条链（A→Svc→Dao）；图上另有 B→Dao 直连（SAST 未发现）
        List<AuditChain> stored = Collections.singletonList(storedChain("/api/x"));

        List<AuditChain> reps = GraphChainSource.enumerateAndFold(
                ADJACENCY, stored, "graph", null, 8);

        // 构造保证：枚举结果 ≥ 存量链；图上 B 链（入口族 /api 不同 → 独立等价类）也被枚举
        assertTrue(reps.size() >= 1);
        boolean containsStored = false;
        boolean containsBChain = false;
        for (AuditChain rep : reps) {
            List<String> nodeKeys = new ArrayList<String>();
            if (!rep.getEdges().isEmpty()) {
                nodeKeys.add(rep.getEdges().get(0).getFrom().getMethod());
                for (AuditChainEdge edge : rep.getEdges()) {
                    nodeKeys.add(edge.getTo().getMethod());
                }
            }
            if (nodeKeys.equals(Arrays.asList("com.foo.A#a", "com.foo.Svc#m", "com.foo.Dao#exec"))) {
                containsStored = true;
            }
            if (nodeKeys.equals(Arrays.asList("com.foo.B#b", "com.foo.Dao#exec"))) {
                containsBChain = true;
            }
        }
        assertTrue(containsStored, "存量 SAST 链必须被枚举包含（构造保证）");
        assertTrue(containsBChain, "图上 SAST 未发现的 B 链也应被枚举——只能比 SAST 多");
        // 覆盖标注存在（COMPLETE，未触界）
        assertEquals(CoverageNote.Status.COMPLETE, reps.get(0).getCoverage().getStatus());
    }

    @Test
    void 降级语义_邻接缺失或无存量链返回空() {
        assertTrue(GraphChainSource.enumerateAndFold(null,
                Collections.singletonList(storedChain("/api/x")), "g", null, 8).isEmpty());
        assertTrue(GraphChainSource.enumerateAndFold(ADJACENCY,
                Collections.<AuditChain>emptyList(), "g", null, 8).isEmpty());
        assertTrue(GraphChainSource.enumerateAndFold(ADJACENCY, null, "g", null, 8).isEmpty());
    }

    @Test
    void 模式开关_大小写与空白容错() {
        assertTrue(GraphChainSource.isGraphMode("GRAPH"));
        assertTrue(GraphChainSource.isGraphMode(" graph "));
        assertFalse(GraphChainSource.isGraphMode("INJECT"));
        assertFalse(GraphChainSource.isGraphMode(null));
        assertFalse(GraphChainSource.isGraphMode(""));
    }

    @Test
    void 覆盖摘要_COMPLETE与BOUNDED() {
        AuditChain complete = storedChain("/api/c");
        AuditChain bounded = storedChain("/api/b");
        bounded.setCoverage(CoverageNote.builder().status(CoverageNote.Status.BOUNDED)
                .boundKind(CoverageNote.BoundKind.DEPTH).boundValue(12).reason("深度触界").build());
        assertTrue(GraphChainSource.coverageNote(Collections.singletonList(complete)).contains("COMPLETE"));
        String boundedNote = GraphChainSource.coverageNote(Arrays.asList(complete, bounded));
        assertTrue(boundedNote.contains("BOUNDED"));
        assertTrue(boundedNote.contains("DEPTH=12"));
    }

    // ------------------------------------------------------------------
    // TODO-153/PR-B：enumerateAndFoldWithAudit（带审计载体）
    // ------------------------------------------------------------------

    @Test
    void 带审计枚举_全量代表元_sink口径与计数() {
        List<AuditChain> stored = Collections.singletonList(storedChain("/api/x"));
        com.codeaudit.code_audit_backend.analysis.chain.graph.GraphEnumerationResult outcome =
                GraphChainSource.enumerateAndFoldWithAudit(ADJACENCY, stored, "graph", null, 8);

        assertEquals(1, outcome.storedChainCount);
        assertEquals(Collections.singletonList("com.foo.Dao#exec"), outcome.sinkKeysRequested,
                "sink 候选取 terminal 口径规范键（修复 D3）");
        assertEquals(1, outcome.sinkKeyTotal);
        assertTrue(outcome.sinkKeysWithoutChains.isEmpty());
        assertTrue(outcome.allChains.size() >= outcome.representatives.size(),
                "全量（折叠前去重）≥ 代表元");
        assertEquals(CoverageNote.Status.COMPLETE, outcome.coverage.getStatus());
        // 旧入口委托新实现：结果一致
        List<AuditChain> legacy = GraphChainSource.enumerateAndFold(ADJACENCY, stored, "graph", null, 8);
        assertEquals(outcome.representatives.size(), legacy.size());
    }

    @Test
    void 触界聚合_BOUNDED传染代表元_不再误报COMPLETE() {
        // 30 个 caller 超默认分支界（maxBranchPerNode=25）→ BRANCH 触界
        CallGraphAdjacency branchy = new CallGraphAdjacency() {
            @Override
            public List<CallerEdge> callersOf(String nodeKey) {
                if (!"com.foo.Dao#exec".equals(nodeKey)) {
                    return Collections.emptyList();
                }
                List<CallerEdge> edges = new ArrayList<CallerEdge>();
                for (int i = 0; i < 30; i++) {
                    edges.add(CallerEdge.builder().fromKey("com.foo.C" + i + "#c")
                            .kind("STATIC_CALL").origin("SAST_SEEDED").heuristic(false).build());
                }
                return edges;
            }

            @Override
            public EntryInfo entryInfoOf(String nodeKey) {
                return "com.foo.C0#c".equals(nodeKey)
                        ? EntryInfo.builder().entry(true).type("HTTP_ROUTE").ref("/api/c0").build()
                        : EntryInfo.builder().entry(false).type("INTERNAL").build();
            }
        };
        List<AuditChain> stored = Collections.singletonList(storedChain("/api/x"));
        com.codeaudit.code_audit_backend.analysis.chain.graph.GraphEnumerationResult outcome =
                GraphChainSource.enumerateAndFoldWithAudit(branchy, stored, "graph", null, 8);

        assertEquals(CoverageNote.Status.BOUNDED, outcome.coverage.getStatus());
        assertEquals(CoverageNote.BoundKind.BRANCH, outcome.coverage.getBoundKind());
        assertTrue(!outcome.representatives.isEmpty());
        for (AuditChain representative : outcome.representatives) {
            assertEquals(CoverageNote.Status.BOUNDED, representative.getCoverage().getStatus(),
                    "聚合 BOUNDED 必须传染代表元——折叠不得吞掉触界信息");
        }
        assertTrue(GraphChainSource.coverageNote(outcome.representatives).contains("BOUNDED"));
    }

    @Test
    void 解析器_verdictsOnly判定数组_有效判定优先于chains回填() {
        String verdictsOnly = "{\"verdicts\":["
                + "{\"chainId\":\"" + hash64('a') + "\",\"verdict\":\"confirmed\"}"
                + "]}";
        ChainContractAnswer parsed = ChainContractAnswerParser.parse(verdictsOnly);
        assertTrue(parsed.getChains().isEmpty());
        assertEquals(1, parsed.getVerdicts().size());
        // 有效判定源：verdicts 优先，chains 回退
        assertEquals(1, parsed.effectiveDispositions().size());
        assertEquals(hash64('a'), parsed.effectiveDispositions().get(0).getChainId());

        ChainContractAnswer both = ChainContractAnswerParser.parse(
                "{\"chains\":[{\"chainId\":\"" + hash64('c') + "\",\"verdict\":\"REFUTED\"}],"
                        + "\"verdicts\":[{\"chainId\":\"" + hash64('v') + "\",\"verdict\":\"CONFIRMED\"}]}");
        assertEquals(hash64('v'), both.effectiveDispositions().get(0).getChainId());
    }

    private static String hash64(char c) {
        StringBuilder sb = new StringBuilder(64);
        for (int i = 0; i < 64; i++) {
            sb.append(c);
        }
        return sb.toString();
    }
}
