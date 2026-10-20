package com.codeaudit.code_audit_backend.analysis.chain.graph;

import com.codeaudit.code_audit_backend.analysis.chain.ChainNormalizer;
import com.codeaudit.code_audit_backend.analysis.chain.identity.ChainIdentity;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChainEdge;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainEdgeKind;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainSource;
import com.codeaudit.code_audit_backend.analysis.chain.model.CoverageNote;
import com.codeaudit.code_audit_backend.analysis.chain.model.EdgeOrigin;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPoint;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.function.LongSupplier;

/**
 * S3/TODO-071：∪ 图链枚举器——对任一 sink 做有界简单路径枚举（入口→sink），
 * 输出 S1 {@link AuditChain}。确定性：同图同界同输出（展开按 key 字典序）。
 * 四种触界（母方案 KD3）：DEPTH/CHAINS/BRANCH/TIME，如实标注 BOUNDED。
 * 超集构造保证前提：SAST 边在图中（S3 边落图）⟹ 枚举结果 ⊇ SAST 链，与模型行为无关。
 */
public class UnionGraphChainEnumerator {

    /** 枚举界（默认对齐方案 §4.2）。 */
    public static final class Bounds {
        public final int maxDepth;
        public final int maxChains;
        public final int maxBranchPerNode;
        public final long timeBudgetMs;

        public Bounds() {
            this(12, 200, 25, 10_000L);
        }

        public Bounds(int maxDepth, int maxChains, int maxBranchPerNode, long timeBudgetMs) {
            this.maxDepth = maxDepth;
            this.maxChains = maxChains;
            this.maxBranchPerNode = maxBranchPerNode;
            this.timeBudgetMs = timeBudgetMs;
        }
    }

    public static final class EnumerationResult {
        public final List<AuditChain> chains;
        public final CoverageNote coverage;

        EnumerationResult(List<AuditChain> chains, CoverageNote coverage) {
            this.chains = Collections.unmodifiableList(chains);
            this.coverage = coverage;
        }
    }

    private final CallGraphAdjacency adjacency;
    private final Bounds bounds;
    private final LongSupplier clock;

    public UnionGraphChainEnumerator(CallGraphAdjacency adjacency) {
        this(adjacency, new Bounds());
    }

    public UnionGraphChainEnumerator(CallGraphAdjacency adjacency, Bounds bounds) {
        this(adjacency, bounds, System::currentTimeMillis);
    }

    public UnionGraphChainEnumerator(CallGraphAdjacency adjacency, Bounds bounds, LongSupplier clock) {
        this.adjacency = adjacency;
        this.bounds = bounds;
        this.clock = clock;
    }

    /** 反向 DFS：从 sink 沿 callers 上溯到入口，收集简单路径（访问集去环）。 */
    public EnumerationResult enumerate(MethodRef sink, String ruleKey, String ruleVersion) {
        if (sink == null) {
            return new EnumerationResult(Collections.<AuditChain>emptyList(),
                    CoverageNote.builder().status(CoverageNote.Status.COMPLETE).build());
        }
        String sinkKey = ChainNormalizer.canonicalMethodKey(sink);
        long deadline = clock.getAsLong() + bounds.timeBudgetMs;
        List<List<String>> paths = new ArrayList<List<String>>();
        BoundFlag flag = new BoundFlag();
        java.util.Set<String> visited = new java.util.HashSet<String>();
        visited.add(sinkKey);
        List<String> current = new ArrayList<String>();
        current.add(sinkKey);
        dfs(sinkKey, current, visited, paths, deadline, flag);

        List<AuditChain> chains = new ArrayList<AuditChain>(paths.size());
        for (List<String> path : paths) {
            // path 为 sink→入口（反向收集），组装为入口→sink
            Collections.reverse(path);
            chains.add(toChain(path, sink, ruleKey, ruleVersion));
        }
        // 确定性输出：按 chainId 字典序
        Collections.sort(chains, new java.util.Comparator<AuditChain>() {
            @Override
            public int compare(AuditChain a, AuditChain b) {
                return a.getChainId().compareTo(b.getChainId());
            }
        });
        return new EnumerationResult(chains, flag.toCoverage());
    }

    private void dfs(String nodeKey, List<String> current, java.util.Set<String> visited,
                     List<List<String>> paths, long deadline, BoundFlag flag) {
        if (paths.size() >= bounds.maxChains) {
            flag.mark(CoverageNote.BoundKind.CHAINS, bounds.maxChains, "链数触界");
            return;
        }
        if (current.size() > bounds.maxDepth) {
            flag.mark(CoverageNote.BoundKind.DEPTH, bounds.maxDepth, "调用深度触界");
            return;
        }
        if ((paths.size() & 7) == 0 && clock.getAsLong() > deadline) {
            flag.mark(CoverageNote.BoundKind.TIME, (int) bounds.timeBudgetMs, "时间预算触界");
            return;
        }
        CallGraphAdjacency.EntryInfo entry = adjacency.entryInfoOf(nodeKey);
        if (entry != null && entry.isEntry()) {
            List<String> path = new ArrayList<String>(current);
            paths.add(path);
        }
        List<CallGraphAdjacency.CallerEdge> callers = adjacency.callersOf(nodeKey);
        if (callers == null) {
            return;
        }
        if (callers.size() > bounds.maxBranchPerNode) {
            flag.mark(CoverageNote.BoundKind.BRANCH, bounds.maxBranchPerNode,
                    "节点调用者超分支界截断：" + nodeKey);
            callers = callers.subList(0, bounds.maxBranchPerNode);
        }
        for (CallGraphAdjacency.CallerEdge edge : callers) {
            String from = edge.getFromKey();
            if (from == null || visited.contains(from)) {
                continue; // 环：简单路径语义
            }
            visited.add(from);
            current.add(from);
            dfs(from, current, visited, paths, deadline, flag);
            current.remove(current.size() - 1);
            visited.remove(from);
        }
    }

    private AuditChain toChain(List<String> entryToSink, MethodRef sink,
                               String ruleKey, String ruleVersion) {
        List<MethodRef> nodes = new ArrayList<MethodRef>(entryToSink.size());
        for (String key : entryToSink) {
            // 图节点键即引擎稳定身份：identityKey 承载（TODO-153/PR-A terminal 口径）
            nodes.add(MethodRef.builder().method(key).identityKey(key).build());
        }
        List<AuditChainEdge> edges = new ArrayList<AuditChainEdge>(nodes.size() - 1);
        for (int i = 1; i < nodes.size(); i++) {
            edges.add(AuditChainEdge.builder()
                    .from(nodes.get(i - 1))
                    .to(nodes.get(i))
                    .kind(ChainEdgeKind.UNKNOWN)
                    .origin(EdgeOrigin.SAST_SEEDED)
                    .build());
        }
        EntryPoint entry = entryOf(entryToSink.get(0));
        return ChainIdentity.normalize(AuditChain.builder()
                .sink(sink)
                .terminalKey(entryToSink.get(entryToSink.size() - 1))
                .ruleKey(ruleKey)
                .ruleVersion(ruleVersion)
                .edges(edges)
                .entry(entry)
                .eqClassKey(ChainNormalizer.equivalenceClassKey(entry, null, sink))
                .source(ChainSource.SAST)
                .build());
    }

    private EntryPoint entryOf(String nodeKey) {
        CallGraphAdjacency.EntryInfo info = adjacency.entryInfoOf(nodeKey);
        if (info == null || !info.isEntry()) {
            return EntryPoint.builder().type(EntryPointType.INTERNAL).build();
        }
        EntryPointType type;
        try {
            type = EntryPointType.valueOf(info.getType());
        } catch (Exception e) {
            type = EntryPointType.UNKNOWN;
        }
        return EntryPoint.builder().type(type).ref(info.getRef()).build();
    }

    private static final class BoundFlag {
        private CoverageNote.BoundKind kind;
        private Integer value;
        private String reason;

        void mark(CoverageNote.BoundKind kind, int value, String reason) {
            if (this.kind == null) {
                this.kind = kind;
                this.value = Integer.valueOf(value);
                this.reason = reason;
            }
        }

        CoverageNote toCoverage() {
            if (kind == null) {
                return CoverageNote.builder().status(CoverageNote.Status.COMPLETE).build();
            }
            return CoverageNote.builder()
                    .status(CoverageNote.Status.BOUNDED)
                    .boundKind(kind)
                    .boundValue(value)
                    .reason(reason)
                    .build();
        }
    }
}
