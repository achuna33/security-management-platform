package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;

import java.util.Map;

/**
 * 证据聚合器（模块层收尾，绞杀者模式第三步：SourceClassifier → SinkMatcher → EvidenceAggregator）。
 *
 * <p>把"verdict 判定落账 + 链轨迹记账"收口为一处：此前
 * {@code TaintTrackingReport.record(...)} 与 {@code trace.setVerdict(...)} 成对散落在
 * 引擎的各个分支（单方法链、断跳、末跳、异常降级、链路不完整），容易漏记其中一半。
 * 现在一次 {@link #settle} 同时完成：</p>
 * <ul>
 *   <li>verdict + 降级原因写入报告 map（legacyVerdicts 仅是 verdict 的兼容投影）；</li>
 *   <li>同一判定镜像到 {@link ChainTrace}（评分证据层消费 trace，不再反向依赖 verdict）。</li>
 * </ul>
 *
 * <p>绞杀者约束：四张 map 的所有权仍在 {@link TaintChainParallelExecutor}，
 * 本类只是包装；线程安全沿用底层 ConcurrentHashMap 与 report 的 compute 合并。</p>
 */
public final class EvidenceAggregator {

    private final Map<String, Boolean> legacyVerdicts;
    private final Map<String, FindingVerdict> verdicts;
    private final Map<String, String> reasons;
    private final Map<String, TaintConfidencePolicy.ChainTraceSummary> traceSummaries;

    public EvidenceAggregator(Map<String, Boolean> legacyVerdicts,
                              Map<String, FindingVerdict> verdicts,
                              Map<String, String> reasons,
                              Map<String, TaintConfidencePolicy.ChainTraceSummary> traceSummaries) {
        this.legacyVerdicts = legacyVerdicts;
        this.verdicts = verdicts;
        this.reasons = reasons;
        this.traceSummaries = traceSummaries;
    }

    /**
     * 记录一条链的最终判定：verdict + reason 落账，并镜像到链轨迹。
     * reason 仅对非 PROVEN 判定有意义（null/空白时不覆盖既有原因）。
     */
    public void settle(Long ruleId, String vulnKey, ChainTrace trace,
                       FindingVerdict verdict, String reason) {
        TaintTrackingReport.record(legacyVerdicts, verdicts, reasons, ruleId, vulnKey, verdict, reason);
        if (trace != null) {
            trace.setVerdict(verdict);
        }
    }

    /** SinkMatcher 判定落账便捷重载。 */
    public void settle(Long ruleId, String vulnKey, ChainTrace trace, SinkMatcher.Outcome outcome) {
        settle(ruleId, vulnKey, trace,
                outcome != null ? outcome.getVerdict() : FindingVerdict.INCONCLUSIVE,
                outcome != null ? outcome.getReason() : "Sink 判定缺失");
    }

    /** 链轨迹并入评分聚合统计（finally 中调用，保证异常路径也不丢轨迹）。 */
    public void recordTrace(ChainTrace trace) {
        TaintTrackingReport.recordTrace(traceSummaries, trace);
    }
}
