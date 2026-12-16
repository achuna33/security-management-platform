package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Structured taint outcomes while preserving the legacy Boolean projection. */
public final class TaintTrackingReport {

    private final Map<String, Boolean> legacyVerdicts;
    private final Map<String, FindingVerdict> verdicts;
    private final Map<String, String> reasons;
    private final Map<String, TaintConfidencePolicy.ChainTraceSummary> traceSummaries;
    private final String globalDegradationReason;
    /** P1/TODO-147：被假链剪枝裁掉的链（qualified key）——落库侧据此跳过 finding 创建。 */
    private final java.util.Set<String> prunedKeys;
    /**
     * TODO-194：私有方法可达性证明（qualified key → 结构化证明）——引擎收尾时对
     * "根方法 private + 零调用者"的链签发；落库侧据此把 CANDIDATE/INCONCLUSIVE
     * 终局改写为 NOT_REACHABLE（evidence-only），不再进 AI 审计人工复核。
     */
    private final Map<String, Map<String, Object>> reachabilityProofs;

    public TaintTrackingReport(Map<String, Boolean> legacyVerdicts,
                               Map<String, FindingVerdict> verdicts,
                               Map<String, String> reasons,
                               String globalDegradationReason) {
        this(legacyVerdicts, verdicts, reasons,
                Collections.<String, TaintConfidencePolicy.ChainTraceSummary>emptyMap(),
                globalDegradationReason);
    }

    public TaintTrackingReport(Map<String, Boolean> legacyVerdicts,
                               Map<String, FindingVerdict> verdicts,
                               Map<String, String> reasons,
                               Map<String, TaintConfidencePolicy.ChainTraceSummary> traceSummaries,
                               String globalDegradationReason) {
        this(legacyVerdicts, verdicts, reasons, traceSummaries, globalDegradationReason, null);
    }

    private TaintTrackingReport(Map<String, Boolean> legacyVerdicts,
                                Map<String, FindingVerdict> verdicts,
                                Map<String, String> reasons,
                                Map<String, TaintConfidencePolicy.ChainTraceSummary> traceSummaries,
                                String globalDegradationReason,
                                java.util.Set<String> prunedKeys) {
        this(legacyVerdicts, verdicts, reasons, traceSummaries, globalDegradationReason,
                prunedKeys, null);
    }

    private TaintTrackingReport(Map<String, Boolean> legacyVerdicts,
                                Map<String, FindingVerdict> verdicts,
                                Map<String, String> reasons,
                                Map<String, TaintConfidencePolicy.ChainTraceSummary> traceSummaries,
                                String globalDegradationReason,
                                java.util.Set<String> prunedKeys,
                                Map<String, Map<String, Object>> reachabilityProofs) {
        this.legacyVerdicts = immutableCopy(legacyVerdicts);
        this.verdicts = immutableCopy(verdicts);
        this.reasons = immutableCopy(reasons);
        this.traceSummaries = immutableCopy(traceSummaries);
        this.globalDegradationReason = globalDegradationReason;
        this.prunedKeys = prunedKeys == null
                ? java.util.Collections.<String>emptySet()
                : java.util.Collections.unmodifiableSet(new java.util.HashSet<String>(prunedKeys));
        this.reachabilityProofs = immutableCopy(reachabilityProofs);
    }

    /** P1/TODO-147：返回携带剪枝键集合的副本（原报告其余内容不变）。 */
    public TaintTrackingReport withPrunedKeys(java.util.Set<String> prunedQualifiedKeys) {
        return new TaintTrackingReport(legacyVerdicts, verdicts, reasons, traceSummaries,
                globalDegradationReason, prunedQualifiedKeys, reachabilityProofs);
    }

    /** TODO-194：返回携带可达性证明的副本（原报告其余内容不变）。 */
    public TaintTrackingReport withReachabilityProofs(Map<String, Map<String, Object>> proofs) {
        return new TaintTrackingReport(legacyVerdicts, verdicts, reasons, traceSummaries,
                globalDegradationReason, prunedKeys, proofs);
    }

    /** TODO-194：该漏洞（ruleId + 候选键）的可达性证明；无证明返回 null。 */
    public Map<String, Object> lookupReachabilityProof(Long ruleId, List<String> findingKeys) {
        return lookup(reachabilityProofs, ruleId, findingKeys);
    }

    /** TODO-194：证明签发数（供扫描级统计与日志）。 */
    public int getReachabilityProofCount() {
        return reachabilityProofs.size();
    }

    public static TaintTrackingReport fromLegacy(Map<String, Boolean> legacyVerdicts) {
        Map<String, FindingVerdict> structured = new HashMap<String, FindingVerdict>();
        if (legacyVerdicts != null) {
            for (Map.Entry<String, Boolean> entry : legacyVerdicts.entrySet()) {
                structured.put(entry.getKey(), Boolean.TRUE.equals(entry.getValue())
                        ? FindingVerdict.PROVEN : FindingVerdict.NOT_REACHABLE);
            }
        }
        return new TaintTrackingReport(legacyVerdicts, structured,
                Collections.<String, String>emptyMap(), null);
    }

    public static TaintTrackingReport degraded(String reason) {
        return new TaintTrackingReport(
                Collections.<String, Boolean>emptyMap(),
                Collections.<String, FindingVerdict>emptyMap(),
                Collections.<String, String>emptyMap(),
                reason);
    }

    public Map<String, Boolean> getLegacyVerdicts() {
        return legacyVerdicts;
    }

    /** Phase A：按 vulnKey 聚合的链轨迹统计（含绑定断因分布），供扫描级汇总日志。 */
    public Map<String, TaintConfidencePolicy.ChainTraceSummary> getTraceSummaries() {
        return traceSummaries;
    }

    public String getGlobalDegradationReason() {
        return globalDegradationReason;
    }

    /** P1/TODO-147：被剪枝链数（供扫描级统计与告警）。 */
    public int getPrunedCount() {
        return prunedKeys.size();
    }

    /** P1/TODO-147：该 finding（ruleId + 候选键）的链是否全部被假链剪枝裁掉。 */
    public boolean isPruned(Long ruleId, List<String> findingKeys) {
        if (prunedKeys.isEmpty() || findingKeys == null) {
            return false;
        }
        for (String findingKey : findingKeys) {
            if (findingKey == null) {
                continue;
            }
            if (prunedKeys.contains(TaintFindingKeys.qualified(ruleId, findingKey))
                    || prunedKeys.contains(findingKey)) {
                return true;
            }
        }
        return false;
    }

    public FindingVerdict lookupVerdict(Long ruleId, String findingKey) {
        return lookup(verdicts, ruleId, Collections.singletonList(findingKey));
    }

    public FindingVerdict lookupVerdict(Long ruleId, List<String> findingKeys) {
        return lookup(verdicts, ruleId, findingKeys);
    }

    public String lookupReason(Long ruleId, String findingKey) {
        return lookupReason(ruleId, Collections.singletonList(findingKey));
    }

    public String lookupReason(Long ruleId, List<String> findingKeys) {
        String reason = lookup(reasons, ruleId, findingKeys);
        return reason != null ? reason : globalDegradationReason;
    }

    /**
     * 查询该漏洞（ruleId + findingKey）的可信度（0..1）。
     * 无轨迹（降级报告、legacy 报告、非污点路径）返回 null，调用方沿用静态映射。
     */
    public Double lookupConfidence(Long ruleId, String findingKey) {
        return lookupConfidence(ruleId, Collections.singletonList(findingKey));
    }

    /** 多候选键版本：按列表顺序尝试（file 键在前、引擎记录的 className 键兜底），首个命中生效。 */
    public Double lookupConfidence(Long ruleId, List<String> findingKeys) {
        TaintConfidencePolicy.ChainTraceSummary summary = lookup(traceSummaries, ruleId, findingKeys);
        return TaintConfidencePolicy.resolveConfidence(summary);
    }

    /**
     * 查询该漏洞的评分分解（base/ratio/confirmed 等因子），随 confidence 一起落库到证据 JSON。
     * 无轨迹返回 null。
     */
    public TaintConfidencePolicy.ScoreBreakdown lookupScoreBreakdown(Long ruleId, List<String> findingKeys) {
        TaintConfidencePolicy.ChainTraceSummary summary = lookup(traceSummaries, ruleId, findingKeys);
        return TaintConfidencePolicy.decompose(summary);
    }

    /**
     * 查询该漏洞的逐链明细快照（最多 ChainTraceSummary.MAX_CHAIN_SNAPSHOTS 条，按记录顺序）。
     * 无轨迹返回空列表；链总数超过快照上限时以 scoreBreakdown.totalChains 为准对账。
     */
    public List<Map<String, Object>> lookupChainSnapshots(Long ruleId, List<String> findingKeys) {
        TaintConfidencePolicy.ChainTraceSummary summary = lookup(traceSummaries, ruleId, findingKeys);
        if (summary == null || summary.getChainSnapshots().isEmpty()) {
            return Collections.emptyList();
        }
        List<Map<String, Object>> chains = new java.util.ArrayList<Map<String, Object>>();
        for (TaintConfidencePolicy.ChainSnapshot snapshot : summary.getChainSnapshots()) {
            chains.add(snapshot.toMap());
        }
        return chains;
    }

    /**
     * 查询该漏洞的全链源 API 证据并集（@RequestParam / getHeader / ZipEntry.getName …）：
     * sourceRequired 规则落库前按规则 sourcePattern 匹配——无一命中即源语义不符。
     * <b>无轨迹返回 null（证据缺失≠源不匹配，闸门对 null 放行）</b>；有轨迹但没有
     * 任何源 API 证据时返回空集（链上确实没识别出源，sourceRequired 规则应滤除）。
     */
    public java.util.Set<String> lookupSourceApiEvidence(Long ruleId, List<String> findingKeys) {
        TaintConfidencePolicy.ChainTraceSummary summary = lookup(traceSummaries, ruleId, findingKeys);
        return summary == null ? null : summary.getSourceApiEvidence();
    }

    /** 将一条链的传播轨迹并入聚合统计（线程安全，供并行链任务调用）。 */
    public static void recordTrace(Map<String, TaintConfidencePolicy.ChainTraceSummary> traceSummaries,
                                   ChainTrace trace) {
        if (traceSummaries == null || trace == null) {
            return;
        }
        String qualifiedKey = TaintFindingKeys.qualified(trace.getRuleId(), trace.getFindingKey());
        traceSummaries.compute(qualifiedKey, (key, previous) ->
                TaintConfidencePolicy.ChainTraceSummary.merge(previous, trace));
    }

    public static void record(Map<String, Boolean> legacyVerdicts,
                              Map<String, FindingVerdict> verdicts,
                              Map<String, String> reasons,
                              Long ruleId,
                              String findingKey,
                              FindingVerdict verdict,
                              String reason) {
        String qualifiedKey = TaintFindingKeys.qualified(ruleId, findingKey);
        FindingVerdict merged = verdicts.compute(qualifiedKey, (key, previous) -> {
            FindingVerdict selected = previous == null ? verdict : strongerVerdict(previous, verdict);
            if (selected == verdict && selected != previous) {
                if (reason != null && !reason.trim().isEmpty()) {
                    reasons.put(key, reason);
                } else {
                    reasons.remove(key);
                }
            } else if (selected == verdict && reason != null && !reason.trim().isEmpty()) {
                reasons.putIfAbsent(key, reason);
            }
            return selected;
        });
        Boolean legacyHit = merged != null ? merged.toLegacyHit() : null;
        if (legacyHit != null) {
            TaintFindingKeys.record(legacyVerdicts, ruleId, findingKey, legacyHit.booleanValue());
        } else {
            legacyVerdicts.remove(qualifiedKey);
        }
    }

    private static FindingVerdict strongerVerdict(FindingVerdict previous, FindingVerdict current) {
        return strength(current) > strength(previous) ? current : previous;
    }

    /**
     * 多链聚合时的判定优先级（2026-09-05 整改：发现视角的正面证据优先）——
     * PROVEN（权威坐实）＞ CANDIDATE（真实到达 Sink 的候选，需人工复核）＞
     * INCONCLUSIVE（引擎没看清，保持发现开放）＞ SANITIZED（有净化证据的否定）＞
     * NOT_REACHABLE（污点确实未流过）。修复旧序中 INCONCLUSIVE 压过 CANDIDATE、
     * 把"到达 Sink 的候选证据"藏进"引擎没分析"的问题。
     */
    private static int strength(FindingVerdict verdict) {
        if (verdict == FindingVerdict.PROVEN) {
            return 5;
        }
        if (verdict == FindingVerdict.CANDIDATE) {
            return 4;
        }
        if (verdict == FindingVerdict.INCONCLUSIVE) {
            return 3;
        }
        if (verdict == FindingVerdict.SANITIZED) {
            return 2;
        }
        return verdict == FindingVerdict.NOT_REACHABLE ? 1 : 0;
    }

    private static <T> T lookup(Map<String, T> values, Long ruleId, List<String> findingKeys) {
        if (values == null || values.isEmpty() || findingKeys == null) {
            return null;
        }
        for (String findingKey : findingKeys) {
            if (findingKey == null) {
                continue;
            }
            String qualifiedKey = TaintFindingKeys.qualified(ruleId, findingKey);
            if (values.containsKey(qualifiedKey)) {
                return values.get(qualifiedKey);
            }
            if (values.containsKey(findingKey)) {
                return values.get(findingKey);
            }
        }
        return null;
    }

    private static <K, V> Map<K, V> immutableCopy(Map<K, V> source) {
        return source == null
                ? Collections.<K, V>emptyMap()
                : Collections.unmodifiableMap(new HashMap<K, V>(source));
    }
}
