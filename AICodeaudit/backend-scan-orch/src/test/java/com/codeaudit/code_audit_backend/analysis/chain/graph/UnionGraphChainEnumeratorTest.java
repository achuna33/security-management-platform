package com.codeaudit.code_audit_backend.analysis.chain.graph;

import com.codeaudit.code_audit_backend.analysis.chain.ChainNormalizer;
import com.codeaudit.code_audit_backend.analysis.chain.graph.UnionGraphChainEnumerator.Bounds;
import com.codeaudit.code_audit_backend.analysis.chain.graph.UnionGraphChainEnumerator.EnumerationResult;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.CoverageNote;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S3/TODO-071 ∪ 图枚举器：确定性、四种触界如实标注、环折叠（简单路径）、
 * INV-4 图侧构造保证预演（邻接含 SAST 边 ⟹ 枚举 ⊇ SAST 链）。
 */
class UnionGraphChainEnumeratorTest {

    /** 内存邻接：callers 映射 + 入口集合（TreeMap/TreeSet 保证字典序稳定）。 */
    private static final class MemoryAdjacency implements CallGraphAdjacency {
        final Map<String, List<CallerEdge>> callers = new HashMap<String, List<CallerEdge>>();
        final Map<String, EntryInfo> entries = new HashMap<String, EntryInfo>();

        void edge(String from, String to) {
            List<CallerEdge> list = callers.get(to);
            if (list == null) {
                list = new ArrayList<CallerEdge>();
                callers.put(to, list);
            }
            list.add(CallerEdge.builder().fromKey(from).kind("STATIC_CALL")
                    .origin("SAST_SEEDED").heuristic(false).build());
        }

        void entry(String key, String type, String ref) {
            entries.put(key, EntryInfo.builder().entry(true).type(type).ref(ref).build());
        }

        @Override
        public List<CallerEdge> callersOf(String nodeKey) {
            List<CallerEdge> list = callers.get(nodeKey);
            if (list == null) {
                return new ArrayList<CallerEdge>();
            }
            List<CallerEdge> sorted = new ArrayList<CallerEdge>(list);
            sorted.sort((a, b) -> a.getFromKey().compareTo(b.getFromKey()));
            return sorted;
        }

        @Override
        public EntryInfo entryInfoOf(String nodeKey) {
            EntryInfo info = entries.get(nodeKey);
            return info != null ? info : EntryInfo.builder().entry(false).type("INTERNAL").build();
        }
    }

    private static MethodRef sink(String key) {
        return MethodRef.builder().method(key).build();
    }

    /** 图： entry1 → mid → sink；entry2 → mid → sink（两入口两链）。 */
    private static MemoryAdjacency twoEntryGraph() {
        MemoryAdjacency g = new MemoryAdjacency();
        g.edge("mid", "sink");
        g.edge("entry1", "mid");
        g.edge("entry2", "mid");
        g.entry("entry1", "HTTP_ROUTE", "/api/a");
        g.entry("entry2", "HTTP_ROUTE", "/api/b");
        return g;
    }

    @Test
    void 双入口两链_入口与路径正确() {
        EnumerationResult result = new UnionGraphChainEnumerator(twoEntryGraph())
                .enumerate(sink("sink"), "r", "v");
        assertEquals(2, result.chains.size());
        assertEquals(CoverageNote.Status.COMPLETE, result.coverage.getStatus());
        Set<String> entryRefs = new HashSet<String>();
        for (AuditChain chain : result.chains) {
            assertEquals(2, chain.getEdges().size());
            assertEquals(EntryPointType.HTTP_ROUTE, chain.getEntry().getType());
            entryRefs.add(chain.getEntry().getRef());
        }
        assertEquals(new HashSet<String>(Arrays.asList("/api/a", "/api/b")), entryRefs);
    }

    @Test
    void 确定性_同图同界输出逐字节一致() {
        UnionGraphChainEnumerator enumerator = new UnionGraphChainEnumerator(twoEntryGraph());
        List<AuditChain> first = enumerator.enumerate(sink("sink"), "r", "v").chains;
        List<AuditChain> second = enumerator.enumerate(sink("sink"), "r", "v").chains;
        assertEquals(first.size(), second.size());
        for (int i = 0; i < first.size(); i++) {
            assertEquals(first.get(i).getChainId(), second.get(i).getChainId());
        }
        // chainId 有序（字典序）
        assertTrue(first.get(0).getChainId().compareTo(first.get(1).getChainId()) < 0);
    }

    @Test
    void INV4图侧构造保证_邻接含SAST边则枚举必含该链() {
        MemoryAdjacency g = new MemoryAdjacency();
        // SAST 链：A → B → C → S（SAST 边先落图）
        g.edge("A", "B");
        g.edge("B", "C");
        g.edge("C", "S");
        g.entry("A", "HTTP_ROUTE", "/api/x");
        // 图上另有 SAST 未发现的链（D → C → S）：构造保证下枚举必然多于 SAST 链
        g.edge("D", "C");
        g.entry("D", "CLI", "main");

        List<MethodRef> sastNodes = Arrays.asList(sink("A"), sink("B"), sink("C"), sink("S"));
        String sastChainId = ChainNormalizer.chainId(sink("S"), sastNodes);

        EnumerationResult result = new UnionGraphChainEnumerator(g)
                .enumerate(sink("S"), "r", "v");
        assertEquals(CoverageNote.Status.COMPLETE, result.coverage.getStatus());
        Set<String> enumerated = new HashSet<String>();
        for (AuditChain chain : result.chains) {
            enumerated.add(chain.getChainId());
        }
        assertTrue(enumerated.contains(sastChainId), "SAST 链必须被枚举包含（构造保证）");
        assertEquals(2, result.chains.size(), "含 SAST 未发现的 D 链——只能比 SAST 多");
        // TODO-153/PR-A：terminal 口径——枚举链 terminalKey 非空且 ChainIdentity 重算与落值一致
        for (AuditChain chain : result.chains) {
            org.junit.jupiter.api.Assertions.assertNotNull(chain.getTerminalKey());
            org.junit.jupiter.api.Assertions.assertEquals(chain.getChainId(),
                    com.codeaudit.code_audit_backend.analysis.chain.identity.ChainIdentity.chainId(chain));
        }
    }

    @Test
    void 环图_简单路径语义不爆炸() {
        MemoryAdjacency g = new MemoryAdjacency();
        g.edge("B", "S");
        g.edge("A", "B");
        g.edge("B", "A"); // 环 A→B→A
        g.entry("A", "HTTP_ROUTE", "/api/a");
        EnumerationResult result = new UnionGraphChainEnumerator(g)
                .enumerate(sink("S"), "r", "v");
        assertEquals(1, result.chains.size());
        assertEquals(CoverageNote.Status.COMPLETE, result.coverage.getStatus());
    }

    @Test
    void 深度触界_如实标注BOUNDED() {
        MemoryAdjacency g = new MemoryAdjacency();
        // 深链 n0→n1→…→n9→sink（11 节点 10 边），maxDepth=5 触界
        for (int i = 0; i < 9; i++) {
            g.edge("n" + i, "n" + (i + 1));
        }
        g.edge("n9", "sink");
        g.entry("n0", "HTTP_ROUTE", "/api/deep");
        EnumerationResult result = new UnionGraphChainEnumerator(g, new Bounds(5, 200, 25, 10_000))
                .enumerate(sink("sink"), "r", "v");
        assertEquals(CoverageNote.Status.BOUNDED, result.coverage.getStatus());
        assertEquals(CoverageNote.BoundKind.DEPTH, result.coverage.getBoundKind());
        assertEquals(Integer.valueOf(5), result.coverage.getBoundValue());
    }

    @Test
    void 链数与分支触界_如实标注() {
        // 分支界：单节点 30 个调用者，BRANCH=25 截断
        MemoryAdjacency g = new MemoryAdjacency();
        for (int i = 0; i < 30; i++) {
            String caller = String.format("caller%02d", i);
            g.edge(caller, "sink");
            g.entry(caller, "HTTP_ROUTE", "/api/" + caller);
        }
        EnumerationResult branchResult = new UnionGraphChainEnumerator(g, new Bounds(12, 200, 25, 10_000))
                .enumerate(sink("sink"), "r", "v");
        assertEquals(CoverageNote.Status.BOUNDED, branchResult.coverage.getStatus());
        assertEquals(CoverageNote.BoundKind.BRANCH, branchResult.coverage.getBoundKind());
        assertEquals(25, branchResult.chains.size());

        // 链数界：15 个调用者（不触分支界 25），maxChains=10
        MemoryAdjacency g2 = new MemoryAdjacency();
        for (int i = 0; i < 15; i++) {
            String caller = String.format("c%02d", i);
            g2.edge(caller, "sink");
            g2.entry(caller, "HTTP_ROUTE", "/api/" + caller);
        }
        EnumerationResult chainsResult = new UnionGraphChainEnumerator(g2, new Bounds(12, 10, 25, 10_000))
                .enumerate(sink("sink"), "r", "v");
        assertEquals(CoverageNote.Status.BOUNDED, chainsResult.coverage.getStatus());
        assertEquals(CoverageNote.BoundKind.CHAINS, chainsResult.coverage.getBoundKind());
        assertEquals(10, chainsResult.chains.size());
    }

    @Test
    void 时间触界_可注入时钟触发() {
        MemoryAdjacency g = twoEntryGraph();
        // 时钟恒返回未来值 → deadline 立即超时 → TIME 触界、零链
        UnionGraphChainEnumerator enumerator = new UnionGraphChainEnumerator(
                g, new Bounds(12, 200, 25, 10_000), () -> Long.MAX_VALUE);
        EnumerationResult result = enumerator.enumerate(sink("sink"), "r", "v");
        assertEquals(CoverageNote.Status.BOUNDED, result.coverage.getStatus());
        assertEquals(CoverageNote.BoundKind.TIME, result.coverage.getBoundKind());
    }
}
