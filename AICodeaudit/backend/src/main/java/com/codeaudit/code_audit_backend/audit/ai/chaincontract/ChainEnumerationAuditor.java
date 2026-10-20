package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.analysis.chain.ChainNormalizer;
import com.codeaudit.code_audit_backend.analysis.chain.graph.GraphEnumerationResult;
import com.codeaudit.code_audit_backend.analysis.chain.identity.ChainIdentity;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import com.codeaudit.code_audit_backend.analysis.chain.model.CoverageNote;
import lombok.extern.slf4j.Slf4j;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 枚举自证审计器（TODO-153/PR-B，INV-4 真校验——修复 P2「期望集自证」）。
 * <p>
 * GRAPH 模式的期望集此前直接采用枚举结果、从不校验存量 SAST 链是否被枚举到
 * （入口 UNKNOWN 未写 EXPOSES/枚举触界/sink 键不一致都会静默丢链）。本审计器对每条
 * 存量 SAST 链做<b>节点序列后缀包含</b>校验（SAST 链是「source→…→sink」，
 * 枚举链是「entry→…→sink」，两者是后缀关系而非相等），缺失即产出 Missing
 * （原因分类见 DC2），由调用方记 CHAIN_ENUM_MISSING_SAST 并把缺失链并入期望集兜底
 * （绝不静默丢弃）。
 * <ul>
 *   <li>IDENTITY_UNRESOLVED：SAST 链节点键不可解析；</li>
 *   <li>SINK_NOT_IN_GRAPH：sink 未被枚举（不在 sinkKeysRequested——含被 cap 或图缺席）；</li>
 *   <li>ENUM_BOUNDED：枚举触界（聚合 coverage BOUNDED）；</li>
 *   <li>NO_ENTRY_REACHABLE：sink 已枚举且未触界但后缀不中——SAST 边不在图（断链）为主因；</li>
 *   <li>IDENTITY_MISMATCH：后缀命中但存量 chainId 与 terminal 口径重算值不符
 *       （遗留链/脏数据检测，单独计数）；</li>
 *   <li>ENUM_MISSING：保留枚举值（DC2「真丢链」），当前分类树不产生——
 *       NO_ENTRY_REACHABLE 已覆盖「以上都不是」分支。</li>
 * </ul>
 * 纯静态、不抛异常（防御坏链：逐链 try-catch 归入 IDENTITY_UNRESOLVED）。
 */
@Slf4j
public final class ChainEnumerationAuditor {

    public static final String IDENTITY_UNRESOLVED = "IDENTITY_UNRESOLVED";
    public static final String SINK_NOT_IN_GRAPH = "SINK_NOT_IN_GRAPH";
    public static final String NO_ENTRY_REACHABLE = "NO_ENTRY_REACHABLE";
    public static final String ENUM_BOUNDED = "ENUM_BOUNDED";
    public static final String ENUM_MISSING = "ENUM_MISSING";
    public static final String IDENTITY_MISMATCH = "IDENTITY_MISMATCH";

    /** 覆盖标注 reason 前缀（DC3：缺失链 coverage=BOUNDED(SAST_CHAIN_NOT_ENUMERATED:reason)）。 */
    public static final String MISSING_COVERAGE_REASON_PREFIX = "SAST_CHAIN_NOT_ENUMERATED:";

    private ChainEnumerationAuditor() {
    }

    /** 一条未被枚举包含的存量 SAST 链（chain 为 terminal 口径归一化副本）。 */
    public static final class Missing {
        public final AuditChain chain;
        public final String reason;

        Missing(AuditChain chain, String reason) {
            this.chain = chain;
            this.reason = reason;
        }
    }

    /** 对拍报告：missing 空 = clean（枚举 ⊇ 存量，构造保证成立）。 */
    public static final class Report {
        public final List<Missing> missing;
        public final Map<String, Integer> byReason;
        public final int checkedChains;
        public final int enumeratedChains;

        Report(List<Missing> missing, Map<String, Integer> byReason,
               int checkedChains, int enumeratedChains) {
            this.missing = Collections.unmodifiableList(missing);
            this.byReason = Collections.unmodifiableMap(byReason);
            this.checkedChains = checkedChains;
            this.enumeratedChains = enumeratedChains;
        }

        public boolean isClean() {
            return missing.isEmpty();
        }
    }

    /**
     * 对拍：stored 逐条（terminal 口径归一化后）要求枚举全量集合中存在链 E 使
     * nodeKeys(E) 以该链节点键序列为<b>连续后缀</b>。
     *
     * @param storedChains 存量 SAST 链（DB 还原形态即可，内部做归一化副本）
     * @param outcome      {@code GraphChainSource.enumerateAndFoldWithAudit} 结果（null 视为全部缺失）
     */
    public static Report audit(List<AuditChain> storedChains, GraphEnumerationResult outcome) {
        List<Missing> missing = new ArrayList<Missing>();
        Map<String, Integer> byReason = new LinkedHashMap<String, Integer>();
        int checked = storedChains == null ? 0 : storedChains.size();
        int enumerated = outcome == null ? 0 : outcome.allChains.size();
        if (storedChains == null || storedChains.isEmpty()) {
            return new Report(missing, byReason, checked, enumerated);
        }
        // 枚举链节点键预计算（一次性）
        List<List<String>> enumKeySequences = new ArrayList<List<String>>();
        if (outcome != null) {
            for (AuditChain enumeratedChain : outcome.allChains) {
                enumKeySequences.add(ChainIdentity.nodeKeys(enumeratedChain));
            }
        }
        boolean bounded = outcome != null && outcome.coverage != null
                && CoverageNote.Status.BOUNDED.equals(outcome.coverage.getStatus());
        for (AuditChain stored : storedChains) {
            String reason = classify(stored, outcome, enumKeySequences, bounded);
            if (reason != null) {
                missing.add(new Missing(ChainIdentity.normalize(stored), reason));
                Integer count = byReason.get(reason);
                byReason.put(reason, Integer.valueOf(count == null ? 1 : count + 1));
            }
        }
        return new Report(missing, byReason, checked, enumerated);
    }

    /** 单链分类：被枚举包含返回 null；否则返回缺失原因（DC2/B2 步骤）。 */
    private static String classify(AuditChain stored, GraphEnumerationResult outcome,
                                   List<List<String>> enumKeySequences, boolean bounded) {
        List<String> ks;
        try {
            AuditChain normalized = ChainIdentity.normalize(stored);
            ks = ChainIdentity.nodeKeys(normalized);
            if (ks.isEmpty() || ks.contains("?")) {
                return IDENTITY_UNRESOLVED;
            }
            for (List<String> eKeys : enumKeySequences) {
                if (eKeys.size() < ks.size()) {
                    continue;
                }
                if (!eKeys.subList(eKeys.size() - ks.size(), eKeys.size()).equals(ks)) {
                    continue; // 非该链的连续后缀
                }
                // 后缀命中 → 身份一致性：后缀子链 chainId 应等于**存量原值** chainId
                // （比对原值而非归一化副本——normalize 会顺手修正旧值，比对副本将漏检遗留链）
                if (!chainIdOfKeys(ks).equals(stored.getChainId())) {
                    return IDENTITY_MISMATCH;
                }
                return null; // 被枚举包含且身份一致
            }
        } catch (Exception e) {
            log.warn("链对拍分类失败，按 IDENTITY_UNRESOLVED 计：{}", e.getMessage());
            return IDENTITY_UNRESOLVED;
        }
        // 未命中 → 缺失原因分类（B2 步骤 4；截断优先于触界——被 cap 是确定性事实）
        String terminal = null;
        try {
            terminal = ChainIdentity.terminalKey(stored);
        } catch (Exception e) {
            return IDENTITY_UNRESOLVED;
        }
        if (outcome == null || !StringUtils.hasText(terminal)
                || !outcome.sinkKeysRequested.contains(terminal)
                || outcome.sinkKeysWithoutChains.contains(terminal)) {
            return SINK_NOT_IN_GRAPH;
        }
        if (bounded) {
            return ENUM_BOUNDED;
        }
        return NO_ENTRY_REACHABLE;
    }

    /** 由键序列构造链身份（terminal 口径：末键为 sinkRef）。 */
    private static String chainIdOfKeys(List<String> keys) {
        List<MethodRef> refs = new ArrayList<MethodRef>(keys.size());
        for (String key : keys) {
            refs.add(MethodRef.builder().method(key).build());
        }
        return ChainNormalizer.chainId(refs.get(refs.size() - 1), refs);
    }
}
