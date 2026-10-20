package com.codeaudit.code_audit_backend.analysis.chain.graph;

import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.CoverageNote;

import java.util.Collections;
import java.util.List;

/**
 * 图枚举带审计结果（TODO-153/PR-B，INV-4 真校验的数据载体）。
 * <p>
 * 相比裸代表元列表，携带折叠前全量、实际枚举的 sink 键与聚合覆盖——供
 * {@code ChainEnumerationAuditor} 做「存量 SAST 链 ⊆ 枚举结果」的后缀对拍，
 * 以及截断诚实标注（sink cap 见 PR-C）。
 * <ul>
 *   <li>{@link #allChains}：折叠前、chainId 去重的全量枚举链（对拍集合）；</li>
 *   <li>{@link #representatives}：等价类折叠后的代表元（注入/校验集合）；</li>
 *   <li>{@link #sinkKeysRequested}：实际参与枚举的 sink 键（cap 后子集，SINK_NOT_IN_GRAPH 判据）；</li>
 *   <li>{@link #sinkKeyTotal}：去重后的 sink 候选总数（> {@code sinkKeysRequested.size()}
 *       即发生 sink 截断，PR-C 记 CHAIN_SINK_TRUNCATED）；</li>
 *   <li>{@link #coverage}：跨 sink 聚合覆盖（任一 BOUNDED 取最严重）。</li>
 * </ul>
 */
public final class GraphEnumerationResult {

    /** 折叠后代表元（注入/校验集合）。 */
    public final List<AuditChain> representatives;

    /** 折叠前、chainId 去重的全量枚举链（对拍集合）。 */
    public final List<AuditChain> allChains;

    /** 实际参与枚举的 sink 键（cap 后子集）。 */
    public final List<String> sinkKeysRequested;

    /** 已请求枚举但零链产出的 sink 键（图不认识该节点/无 caller 无入口——SINK_NOT_IN_GRAPH 判据）。 */
    public final List<String> sinkKeysWithoutChains;

    /** 去重后 sink 候选总数（截断诚实判据）。 */
    public final int sinkKeyTotal;

    /** 存量链条数（对拍基数）。 */
    public final int storedChainCount;

    /** 跨 sink 聚合覆盖：任一 BOUNDED 取最严重（DEPTH&gt;CHAINS&gt;BRANCH&gt;TIME），否则 COMPLETE。 */
    public final CoverageNote coverage;

    public GraphEnumerationResult(List<AuditChain> representatives,
                                  List<AuditChain> allChains,
                                  List<String> sinkKeysRequested,
                                  List<String> sinkKeysWithoutChains,
                                  int sinkKeyTotal,
                                  int storedChainCount,
                                  CoverageNote coverage) {
        this.representatives = representatives == null
                ? Collections.<AuditChain>emptyList() : representatives;
        this.allChains = allChains == null
                ? Collections.<AuditChain>emptyList() : allChains;
        this.sinkKeysRequested = sinkKeysRequested == null
                ? Collections.<String>emptyList() : sinkKeysRequested;
        this.sinkKeysWithoutChains = sinkKeysWithoutChains == null
                ? Collections.<String>emptyList() : sinkKeysWithoutChains;
        this.sinkKeyTotal = sinkKeyTotal;
        this.storedChainCount = storedChainCount;
        this.coverage = coverage == null
                ? CoverageNote.builder().status(CoverageNote.Status.COMPLETE).build() : coverage;
    }
}
