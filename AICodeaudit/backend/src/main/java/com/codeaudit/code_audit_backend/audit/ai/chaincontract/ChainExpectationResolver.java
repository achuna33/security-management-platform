package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.analysis.chain.graph.CallGraphAdjacency;
import com.codeaudit.code_audit_backend.analysis.chain.graph.GraphEnumerationResult;
import com.codeaudit.code_audit_backend.analysis.chain.identity.ChainIdentity;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.CoverageNote;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * 期望链统一入口（TODO-153/PR-B，DC3）：GRAPH 模式期望集 = 枚举代表元 ∪ 缺失 SAST 链（兜底）。
 * <p>
 * 修复 D2（期望集自证）：枚举结果不再直接作为期望集——每条存量 SAST 链经
 * {@link ChainEnumerationAuditor} 后缀对拍，缺失链标 BOUNDED(SAST_CHAIN_NOT_ENUMERATED)
 * 并入期望集（BOUNDED 标注），绝不静默丢弃；也禁止把缺失链伪造进图。
 * 降级：adjacency 缺席（no-adjacency）或枚举为空（empty-enumeration）回退 INJECT（存量链）。
 * <p>
 * {@code forceGraph}（SHADOW 观察用，DC5）：不受 {@code chain-enum-source=INJECT} 限制，
 * 强制走枚举+对拍——否则默认配置下 SHADOW 观察不到任何融合行为。
 * 纯静态、不抛异常；事件记录由调用方（编排器）按 auditReport/degradeReason 落。
 */
public final class ChainExpectationResolver {

    public static final String SOURCE_INJECT = "INJECT";
    public static final String SOURCE_GRAPH = "GRAPH";

    /** 降级原因：no-adjacency（图设施缺席）/ empty-enumeration（枚举空回退）。 */
    public static final String DEGRADE_NO_ADJACENCY = "no-adjacency";
    public static final String DEGRADE_EMPTY_ENUMERATION = "empty-enumeration";

    private ChainExpectationResolver() {
    }

    /** 解析结果：all = 期望全集（未 cap，cap 属 PR-C）；source/degradeReason/审计载体。 */
    public static final class ChainExpectation {
        public final List<AuditChain> all;
        public final String source;
        public final String degradeReason;
        public final GraphEnumerationResult enumeration;
        public final ChainEnumerationAuditor.Report auditReport;

        ChainExpectation(List<AuditChain> all, String source, String degradeReason,
                         GraphEnumerationResult enumeration,
                         ChainEnumerationAuditor.Report auditReport) {
            this.all = all;
            this.source = source;
            this.degradeReason = degradeReason;
            this.enumeration = enumeration;
            this.auditReport = auditReport;
        }
    }

    /**
     * @param stored      存量链（audit_chain 表按漏洞视角还原）
     * @param adjacency   图邻接（GRAPH 源；null 降级 INJECT）
     * @param enumSource  ai.audit.chain-enum-source（INJECT|GRAPH）
     * @param maxSinks    sink 候选护栏
     * @param forceGraph  强制枚举+对拍（SHADOW 观察；不受 enumSource 限制）
     */
    public static ChainExpectation resolve(List<AuditChain> stored,
                                           CallGraphAdjacency adjacency,
                                           String enumSource,
                                           int maxSinks,
                                           boolean forceGraph) {
        boolean graphRequested = forceGraph || GraphChainSource.isGraphMode(enumSource);
        if (stored == null || stored.isEmpty()) {
            return new ChainExpectation(new ArrayList<AuditChain>(stored == null
                    ? new ArrayList<AuditChain>() : stored),
                    SOURCE_INJECT, null, null, null);
        }
        if (!graphRequested || adjacency == null) {
            return new ChainExpectation(new ArrayList<AuditChain>(stored), SOURCE_INJECT,
                    graphRequested ? DEGRADE_NO_ADJACENCY : null, null, null);
        }
        GraphEnumerationResult outcome = GraphChainSource.enumerateAndFoldWithAudit(
                adjacency, stored, "graph", null, maxSinks);
        if (outcome.representatives.isEmpty()) {
            return new ChainExpectation(new ArrayList<AuditChain>(stored), SOURCE_INJECT,
                    DEGRADE_EMPTY_ENUMERATION, outcome, null);
        }
        ChainEnumerationAuditor.Report report = ChainEnumerationAuditor.audit(stored, outcome);
        List<AuditChain> expected = unionByChainId(outcome.representatives, report.missing);
        return new ChainExpectation(expected, SOURCE_GRAPH, null, outcome, report);
    }

    /**
     * 并集：先代表元后缺失兜底链；同 chainId 保留代表元（枚举链覆盖更全）。
     * 缺失链 coverage = BOUNDED(CHAINS, 枚举规模, SAST_CHAIN_NOT_ENUMERATED:reason)（DC3）。
     */
    private static List<AuditChain> unionByChainId(List<AuditChain> representatives,
                                                   List<ChainEnumerationAuditor.Missing> missing) {
        List<AuditChain> union = new ArrayList<AuditChain>(representatives);
        Set<String> seenIds = new HashSet<String>();
        for (AuditChain representative : representatives) {
            if (representative.getChainId() != null) {
                seenIds.add(representative.getChainId());
            }
        }
        for (ChainEnumerationAuditor.Missing miss : missing) {
            AuditChain chain = miss.chain;
            chain.setCoverage(CoverageNote.builder()
                    .status(CoverageNote.Status.BOUNDED)
                    .boundKind(CoverageNote.BoundKind.CHAINS)
                    .boundValue(Integer.valueOf(representatives.size()))
                    .reason(ChainEnumerationAuditor.MISSING_COVERAGE_REASON_PREFIX + miss.reason)
                    .build());
            if (chain.getChainId() != null && seenIds.add(chain.getChainId())) {
                union.add(chain);
            } else if (chain.getChainId() == null) {
                union.add(chain); // 身份缺失的兜底链也并入（可见性优先）
            }
        }
        return union;
    }
}
