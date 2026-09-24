package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.analysis.chain.fold.EquivalenceClassifier;
import com.codeaudit.code_audit_backend.analysis.chain.graph.CallGraphAdjacency;
import com.codeaudit.code_audit_backend.analysis.chain.graph.UnionGraphChainEnumerator;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.CoverageNote;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * S5/TODO-073：GRAPH 模式链源——枚举供给（替代 INJECT 的存量链清单）。
 * <p>
 * 枚举起点（sink）桥接：以**存量链末节点的 logicalId 键**为 sink 候选（与图节点键同构，
 * 避免漏洞 file 键与图 logicalId 键的身份错位——全量身份桥属 S3 后增强）。
 * 枚举结果按 chainId 去重 → 等价类折叠 → 代表元（类覆盖保守标注）作为注入/校验集合：
 * 判定完备性只需覆盖代表元（成员判定继承），类不丢。
 * 超集构造保证（母方案 KD3）：SAST 边在图 ⟹ 枚举 ⊇ SAST 链，与模型行为无关。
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
        List<AuditChain> result = new ArrayList<AuditChain>();
        if (adjacency == null || storedChains == null || storedChains.isEmpty()) {
            return result;
        }
        // 1) sink 候选：存量链末节点键（logicalId 形态），去重 + 护栏
        Set<String> sinkKeys = new HashSet<String>();
        for (AuditChain chain : storedChains) {
            String sinkKey = lastNodeKey(chain);
            if (StringUtils.hasText(sinkKey)) {
                sinkKeys.add(sinkKey);
                if (sinkKeys.size() >= Math.max(1, maxSinks)) {
                    break;
                }
            }
        }
        if (sinkKeys.isEmpty()) {
            return result;
        }
        // 2) 逐 sink 枚举 + chainId 去重（构造保证：结果 ⊇ 该 sink 的存量链）
        Set<String> seenIds = new HashSet<String>();
        List<AuditChain> enumerated = new ArrayList<AuditChain>();
        UnionGraphChainEnumerator enumerator = new UnionGraphChainEnumerator(adjacency);
        for (String sinkKey : sinkKeys) {
            MethodRef sink = MethodRef.builder().method(sinkKey).build();
            UnionGraphChainEnumerator.EnumerationResult enumeration =
                    enumerator.enumerate(sink, ruleKey, ruleVersion);
            for (AuditChain chain : enumeration.chains) {
                if (seenIds.add(chain.getChainId())) {
                    enumerated.add(chain);
                }
            }
        }
        // 3) 等价类折叠 → 代表元（类覆盖保守标注：任一成员 BOUNDED 则类 BOUNDED）
        for (EquivalenceClassifier.FoldedClass folded : EquivalenceClassifier.fold(enumerated)) {
            AuditChain representative = folded.representative;
            representative.setCoverage(EquivalenceClassifier.classCoverage(folded));
            result.add(representative);
        }
        return result;
    }

    private static String lastNodeKey(AuditChain chain) {
        if (chain == null || chain.getEdges() == null || chain.getEdges().isEmpty()) {
            return null;
        }
        MethodRef last = chain.getEdges().get(chain.getEdges().size() - 1).getTo();
        return last != null && StringUtils.hasText(last.getMethod()) ? last.getMethod() : null;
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
