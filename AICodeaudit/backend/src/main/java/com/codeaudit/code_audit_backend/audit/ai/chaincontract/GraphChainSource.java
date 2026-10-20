package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.analysis.chain.fold.EquivalenceClassifier;
import com.codeaudit.code_audit_backend.analysis.chain.graph.CallGraphAdjacency;
import com.codeaudit.code_audit_backend.analysis.chain.graph.GraphEnumerationResult;
import com.codeaudit.code_audit_backend.analysis.chain.graph.UnionGraphChainEnumerator;
import com.codeaudit.code_audit_backend.analysis.chain.identity.ChainIdentity;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.CoverageNote;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * S5/TODO-073：GRAPH 模式链源——枚举供给（替代 INJECT 的存量链清单）。
 * <p>
 * 枚举起点（sink）桥接：以**存量链末节点规范键**（{@code ChainIdentity.terminalKey}，
 * terminal 口径，TODO-153/PR-B 修复 D3——此前取 {@code edge.to.method} 裸值，
 * 对 v2/FILE_METHOD 节点会拿错键导致枚举空）为 sink 候选。
 * 枚举结果按 chainId 去重 → 等价类折叠 → 代表元作为注入/校验集合：
 * 判定完备性只需覆盖代表元（成员判定继承），类不丢。
 * 超集构造保证（母方案 KD3）：SAST 边在图 ⟹ 枚举 ⊇ SAST 链，与模型行为无关。
 * <p>
 * PR-B：{@link #enumerateAndFoldWithAudit} 额外携带折叠前全量、sink 键与聚合覆盖
 * （任一 BOUNDED 取最严重，且传染到代表元——杜绝「触界被折叠吞掉、coverageNote 误报
 * COMPLETE（枚举空间已穷尽）」），供 ChainEnumerationAuditor 做 ⊇ 对拍。
 */
public final class GraphChainSource {

    private GraphChainSource() {
    }

    public static boolean isGraphMode(String chainEnumSource) {
        return "GRAPH".equalsIgnoreCase(chainEnumSource == null ? "" : chainEnumSource.trim());
    }

    /**
     * @param adjacency     图邻接（null → 返回空，调用方降级 INJECT/跳过）
     * @param storedChains  存量链（sink 候选来源；空 → 空）
     * @param maxSinks      sink 候选上限（护栏，默认 8）
     */
    public static List<AuditChain> enumerateAndFold(CallGraphAdjacency adjacency,
                                                    List<AuditChain> storedChains,
                                                    String ruleKey,
                                                    String ruleVersion,
                                                    int maxSinks) {
        return enumerateAndFoldWithAudit(adjacency, storedChains, ruleKey, ruleVersion, maxSinks)
                .representatives;
    }

    /**
     * 枚举 + 折叠 + 审计载体（TODO-153/PR-B）：返回折叠代表元、折叠前全量（chainId 去重）、
     * 实际枚举 sink 键（cap 后）、sink 候选总数与跨 sink 聚合覆盖。
     */
    public static GraphEnumerationResult enumerateAndFoldWithAudit(CallGraphAdjacency adjacency,
                                                                   List<AuditChain> storedChains,
                                                                   String ruleKey,
                                                                   String ruleVersion,
                                                                   int maxSinks) {
        int storedCount = storedChains == null ? 0 : storedChains.size();
        if (adjacency == null || storedChains == null || storedChains.isEmpty()) {
            return new GraphEnumerationResult(Collections.<AuditChain>emptyList(),
                    Collections.<AuditChain>emptyList(), Collections.<String>emptyList(),
                    Collections.<String>emptyList(), 0, storedCount, null);
        }
        // 1) sink 候选：terminal 口径规范键（terminalKey → 末边 to → sink），去重保序
        Set<String> uniqueSinkKeys = new LinkedHashSet<String>();
        for (AuditChain chain : storedChains) {
            String sinkKey = ChainIdentity.terminalKey(chain);
            if (StringUtils.hasText(sinkKey)) {
                uniqueSinkKeys.add(sinkKey);
            }
        }
        if (uniqueSinkKeys.isEmpty()) {
            return new GraphEnumerationResult(Collections.<AuditChain>emptyList(),
                    Collections.<AuditChain>emptyList(), Collections.<String>emptyList(),
                    Collections.<String>emptyList(), 0, storedCount, null);
        }
        List<String> requested = new ArrayList<String>(uniqueSinkKeys);
        int cap = Math.max(1, maxSinks);
        if (requested.size() > cap) {
            requested = new ArrayList<String>(requested.subList(0, cap));
        }
        // 2) 逐 sink 枚举 + chainId 去重 + 覆盖聚合（任一 BOUNDED 取最严重）
        Set<String> seenIds = new HashSet<String>();
        List<AuditChain> enumerated = new ArrayList<AuditChain>();
        List<String> sinksWithoutChains = new ArrayList<String>();
        CoverageNote aggregate = null;
        UnionGraphChainEnumerator enumerator = new UnionGraphChainEnumerator(adjacency);
        for (String sinkKey : requested) {
            MethodRef sink = MethodRef.builder().method(sinkKey).build();
            UnionGraphChainEnumerator.EnumerationResult enumeration =
                    enumerator.enumerate(sink, ruleKey, ruleVersion);
            if (enumeration.chains.isEmpty()) {
                sinksWithoutChains.add(sinkKey); // 图不认识该节点 / 无 caller 无入口
            }
            for (AuditChain chain : enumeration.chains) {
                if (seenIds.add(chain.getChainId())) {
                    enumerated.add(chain);
                }
            }
            aggregate = mergeCoverage(aggregate, enumeration.coverage);
        }
        // 3) 等价类折叠 → 代表元（类覆盖保守标注）；聚合 BOUNDED 传染代表元（诚实标注，
        //    折叠吞掉触界信息会让 coverageNote 误报 COMPLETE）
        List<AuditChain> representatives = new ArrayList<AuditChain>();
        for (EquivalenceClassifier.FoldedClass folded : EquivalenceClassifier.fold(enumerated)) {
            AuditChain representative = folded.representative;
            representative.setCoverage(EquivalenceClassifier.classCoverage(folded));
            if (aggregate != null && CoverageNote.Status.BOUNDED.equals(aggregate.getStatus())
                    && !CoverageNote.Status.BOUNDED.equals(representative.getCoverage().getStatus())) {
                representative.setCoverage(aggregate);
            }
            representatives.add(representative);
        }
        return new GraphEnumerationResult(representatives, enumerated,
                Collections.unmodifiableList(requested), Collections.unmodifiableList(sinksWithoutChains),
                uniqueSinkKeys.size(), storedCount, aggregate);
    }

    /** 覆盖聚合：任一 BOUNDED 取最严重（DEPTH&gt;CHAINS&gt;BRANCH&gt;TIME），否则 COMPLETE。 */
    private static CoverageNote mergeCoverage(CoverageNote current, CoverageNote incoming) {
        if (incoming == null || !CoverageNote.Status.BOUNDED.equals(incoming.getStatus())) {
            return current;
        }
        if (current == null || !CoverageNote.Status.BOUNDED.equals(current.getStatus())) {
            return incoming;
        }
        return boundRank(current.getBoundKind()) >= boundRank(incoming.getBoundKind())
                ? current : incoming;
    }

    private static int boundRank(CoverageNote.BoundKind kind) {
        if (kind == null) {
            return -1;
        }
        List<CoverageNote.BoundKind> order = Arrays.asList(
                CoverageNote.BoundKind.DEPTH, CoverageNote.BoundKind.CHAINS,
                CoverageNote.BoundKind.BRANCH, CoverageNote.BoundKind.TIME);
        int index = order.indexOf(kind);
        return index >= 0 ? order.size() - index : -1;
    }

    /** 覆盖摘要（注入段硬义务文案）：任一代表元 BOUNDED 即注明触界。 */
    public static String coverageNote(List<AuditChain> representatives) {
        int bounded = 0;
        String reason = null;
        for (AuditChain chain : representatives) {
            CoverageNote coverage = chain.getCoverage();
            if (coverage != null && CoverageNote.Status.BOUNDED.equals(coverage.getStatus())) {
                bounded++;
                if (reason == null && StringUtils.hasText(coverage.getReason())) {
                    reason = coverage.getBoundKind() + "=" + coverage.getBoundValue()
                            + "（" + coverage.getReason() + "）";
                }
            }
        }
        if (bounded == 0) {
            return "COMPLETE（枚举空间已穷尽）";
        }
        return "BOUNDED：" + bounded + " 条链触界，如 " + reason;
    }
}
