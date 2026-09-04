package com.codeaudit.code_audit_backend.audit.cpg.taint;

/**
 * 污点追踪可信度（confidence）口径（2026-09 证据层第二步修订：断因感知）：
 *
 * <blockquote>confidence = 基础分 + (100 − 基础分) × Σ(传播进度 + 剩余进度补偿) / 总链路数</blockquote>
 *
 * <ul>
 *   <li>链入口识别为真实 Web 源：基础分 50；ASSUMED 全参回退（非 Web 入口，如 RPC/MQ/定时任务）：基础分 30；</li>
 *   <li>任一链污点从入口贯通到 Sink 且确认命中（isConfirmedHit）：直接 100%（贯通即坐实，不受入口拖累）；</li>
 *   <li>单链传播进度：贯通链 = 1；中断链 = propagatedHops / totalHops（部分传播计分，
 *       断在第 3/5 跳与第 0 跳不再同分；被 sanitizer 截断的链同样按进度计分——降分但不计零）；</li>
 *   <li>剩余进度补偿（断因感知）：中断链的未传播剩余部分按断因折算补偿——
 *       引擎局限类断因（LEXICAL_SUFFIX_MISS/EMPTY_INDICES/CLASS_NAME_MISMATCH/OVERLOAD_SKIP/PARSE_DEGRADED，
 *       即"证据缺失≠真实不可达"）补偿 {@link #ENGINE_LIMIT_GAP_CREDIT}；
 *       净化截断（SANITIZER，安全证据）与未记录断因（legacy 轨迹）补偿 0，维持既有口径。</li>
 *   <li>单方法链（totalHops=0）：贯通为 1，否则为 0。</li>
 * </ul>
 *
 * <p>返回 0..1（落库 confidence_score）；无轨迹返回 null，调用方沿用判定枚举的静态映射。
 * verdict 体系（PROVEN/CANDIDATE/...）不受影响，可信度是平行数值维度。</p>
 */
public final class TaintConfidencePolicy {

    /** 真实 Web 入口基础分（百分比）。 */
    public static final double WEB_ENTRY_BASE_PERCENT = 50d;

    /** ASSUMED 全参回退入口（非 Web）基础分（百分比）。 */
    public static final double ASSUMED_ENTRY_BASE_PERCENT = 30d;

    /** 引擎局限类断因对中断链剩余进度的补偿系数（占剩余部分的比例）。 */
    public static final double ENGINE_LIMIT_GAP_CREDIT = 0.5d;

    private TaintConfidencePolicy() {
    }

    /**
     * 按漏洞（vulnKey + ruleId）聚合的链路统计计算可信度。
     *
     * @param summary 聚合统计，null 或总链数为 0 时返回 null
     * @return 0..1 的可信度，保留两位小数粒度
     */
    public static Double resolveConfidence(ChainTraceSummary summary) {
        ScoreBreakdown breakdown = decompose(summary);
        return breakdown != null ? Double.valueOf(breakdown.getScore()) : null;
    }

    /**
     * 可信度评分分解：把 base / ratio / confirmed 等因子拆开返回，供落库与校准使用。
     * 无轨迹返回 null（与 resolveConfidence 同口径）。
     */
    public static ScoreBreakdown decompose(ChainTraceSummary summary) {
        if (summary == null || summary.getTotalChains() <= 0) {
            return null;
        }
        if (summary.getSinkConfirmedChains() > 0) {
            return new ScoreBreakdown(1.0d, 100d, 1d, true, summary.getTotalChains(),
                    summary.getCompletedChains(), summary.getSinkConfirmedChains(),
                    0d, summary.getBindingCauseCounts());
        }
        double base = summary.getMinEntryBasePercent() != null
                ? summary.getMinEntryBasePercent().doubleValue()
                : summary.isEntryAssumed()
                ? ASSUMED_ENTRY_BASE_PERCENT
                : WEB_ENTRY_BASE_PERCENT;
        // 因子拆开落库：propagationRatio 仅含真实传播进度，gapCreditRatio 为断因补偿，
        // 两者之和（封顶 1）才是参与计分的有效进度，便于校准时区分贡献来源。
        double propagationRatio = Math.min(1d,
                summary.getPropagatedFractionSum() / (double) summary.getTotalChains());
        double gapCreditRatio = Math.min(1d - propagationRatio,
                summary.getGapCreditFractionSum() / (double) summary.getTotalChains());
        double percent = Math.min(100d, base + (100d - base) * (propagationRatio + gapCreditRatio));
        return new ScoreBreakdown(Math.round(percent) / 100.0d, base, propagationRatio, false,
                summary.getTotalChains(), summary.getCompletedChains(), 0,
                gapCreditRatio, summary.getBindingCauseCounts());
    }

    /** 评分分解：score 为最终可信度（0..1），其余为因子。 */
    public static final class ScoreBreakdown {
        private final double score;
        private final double basePercent;
        private final double propagationRatio;
        private final boolean sinkConfirmed;
        private final int totalChains;
        private final int completedChains;
        private final int sinkConfirmedChains;
        /** 断因补偿占总额的比重（Σ剩余进度补偿 / 总链数），与 propagationRatio 分开落库便于校准。 */
        private final double gapCreditRatio;
        /** 断链原因 → 出现该原因的链数；供断链诊断与落库后分析。 */
        private final java.util.Map<String, Integer> bindingCauseCounts;

        ScoreBreakdown(double score, double basePercent, double propagationRatio, boolean sinkConfirmed,
                       int totalChains, int completedChains, int sinkConfirmedChains) {
            this(score, basePercent, propagationRatio, sinkConfirmed,
                    totalChains, completedChains, sinkConfirmedChains, 0d,
                    java.util.Collections.<String, Integer>emptyMap());
        }

        ScoreBreakdown(double score, double basePercent, double propagationRatio, boolean sinkConfirmed,
                       int totalChains, int completedChains, int sinkConfirmedChains,
                       double gapCreditRatio,
                       java.util.Map<String, Integer> bindingCauseCounts) {
            this.score = score;
            this.basePercent = basePercent;
            this.propagationRatio = propagationRatio;
            this.sinkConfirmed = sinkConfirmed;
            this.totalChains = totalChains;
            this.completedChains = completedChains;
            this.sinkConfirmedChains = sinkConfirmedChains;
            this.gapCreditRatio = gapCreditRatio;
            this.bindingCauseCounts = bindingCauseCounts == null
                    ? java.util.Collections.<String, Integer>emptyMap()
                    : java.util.Collections.unmodifiableMap(
                            new java.util.LinkedHashMap<String, Integer>(bindingCauseCounts));
        }

        public java.util.Map<String, Integer> getBindingCauseCounts() {
            return bindingCauseCounts;
        }

        public double getScore() {
            return score;
        }

        public double getBasePercent() {
            return basePercent;
        }

        public double getPropagationRatio() {
            return propagationRatio;
        }

        public boolean isSinkConfirmed() {
            return sinkConfirmed;
        }

        public int getTotalChains() {
            return totalChains;
        }

        public int getCompletedChains() {
            return completedChains;
        }

        public int getSinkConfirmedChains() {
            return sinkConfirmedChains;
        }

        public double getGapCreditRatio() {
            return gapCreditRatio;
        }

        /** 可落库的 Map 视图（evidence JSON 用）。 */
        public java.util.Map<String, Object> toMap() {
            java.util.Map<String, Object> map = new java.util.LinkedHashMap<String, Object>();
            map.put("score", score);
            map.put("basePercent", basePercent);
            map.put("propagationRatio", propagationRatio);
            map.put("gapCreditRatio", gapCreditRatio);
            map.put("sinkConfirmed", sinkConfirmed);
            map.put("totalChains", totalChains);
            map.put("completedChains", completedChains);
            map.put("sinkConfirmedChains", sinkConfirmedChains);
            if (!bindingCauseCounts.isEmpty()) {
                map.put("bindingCauseCounts", bindingCauseCounts);
            }
            map.put("formula", "base + (100 - base) * Σ(传播进度+断因补偿)/总链数; "
                    + "引擎局限断因补偿剩余进度×" + ENGINE_LIMIT_GAP_CREDIT + "; sinkConfirmed => 1.0");
            return map;
        }
    }

    /** 单链入口基础分：有 taxonomy 分类用多档分值，否则沿用 entryAssumed 两档口径。 */
    private static Double entryBasePercent(ChainTrace trace) {
        String kind = trace.getSourceKind();
        if (kind != null && !kind.isEmpty()) {
            try {
                return Double.valueOf(
                        com.codeaudit.code_audit_backend.audit.cpg.taintv2.SourceClassifier.SourceKind
                                .valueOf(kind).getBasePercent());
            } catch (IllegalArgumentException unknown) {
                // 未知分类名（旧数据/未来枚举）回退两档口径
            }
        }
        return Double.valueOf(trace.isEntryAssumed()
                ? ASSUMED_ENTRY_BASE_PERCENT
                : WEB_ENTRY_BASE_PERCENT);
    }

    /** 单链传播进度：贯通链=1；中断链=propagatedHops/totalHops；单方法链贯通为 1 否则 0。 */
    private static double propagationFraction(ChainTrace trace) {
        if (trace.isFullyPropagated()) {
            return 1d;
        }
        if (trace.getTotalHops() <= 0) {
            return 0d;
        }
        double fraction = ((double) trace.getPropagatedHops()) / ((double) trace.getTotalHops());
        return Math.max(0d, Math.min(1d, fraction));
    }

    /**
     * 中断链剩余进度的断因补偿（占剩余部分的比例）：引擎局限类断因给
     * {@link #ENGINE_LIMIT_GAP_CREDIT}（证据缺失≠真实不可达）；净化截断是安全证据、
     * 未记录断因维持 legacy 口径，均补偿 0。贯通链/单方法链无剩余进度，恒为 0。
     */
    private static double gapCreditFactor(ChainTrace trace) {
        if (trace.isFullyPropagated() || trace.getTotalHops() <= 0 || trace.getBindingCauses().isEmpty()) {
            return 0d;
        }
        for (String cause : trace.getBindingCauses()) {
            if (TaintBindingCause.SANITIZER.name().equals(cause)) {
                return 0d;
            }
        }
        return ENGINE_LIMIT_GAP_CREDIT;
    }

    /**
     * 按 vulnKey 聚合的链路统计；线程安全由 {@link TaintTrackingReport} 的 compute 合并保证。
     */
    public static final class ChainTraceSummary {

        private int totalChains;
        private int completedChains;
        private int sinkConfirmedChains;
        private double propagatedFractionSum;
        private double gapCreditFractionSum;
        private boolean entryAssumed;
        private Double minEntryBasePercent;
        /** Phase A：绑定失败原因 → 出现该原因的链数（供扫描级断因分布）。 */
        private final java.util.Map<String, Integer> bindingCauseCounts = new java.util.LinkedHashMap<String, Integer>();

        /** 将一条链的轨迹并入统计（首次调用可传 null summary，返回新实例）。 */
        public static ChainTraceSummary merge(ChainTraceSummary summary, ChainTrace trace) {
            ChainTraceSummary target = summary != null ? summary : new ChainTraceSummary();
            if (trace == null) {
                return target;
            }
            target.totalChains++;
            if (trace.isFullyPropagated()) {
                target.completedChains++;
            }
            if (trace.isSinkConfirmed()) {
                target.sinkConfirmedChains++;
            }
            double fraction = propagationFraction(trace);
            target.propagatedFractionSum += fraction;
            target.gapCreditFractionSum += (1d - fraction) * gapCreditFactor(trace);
            target.entryAssumed = target.entryAssumed || trace.isEntryAssumed();
            // 入口层多档：取所有链中最低的入口基础分（保守，沿用原 OR 降档语义）
            Double chainBase = entryBasePercent(trace);
            if (chainBase != null) {
                target.minEntryBasePercent = target.minEntryBasePercent == null
                        ? chainBase
                        : Double.valueOf(Math.min(target.minEntryBasePercent.doubleValue(), chainBase.doubleValue()));
            }
            // Phase A：断因计数（一条链可能出现多种原因，各记一次）
            for (String cause : trace.getBindingCauses()) {
                Integer previous = target.bindingCauseCounts.get(cause);
                target.bindingCauseCounts.put(cause, previous == null ? Integer.valueOf(1)
                        : Integer.valueOf(previous.intValue() + 1));
            }
            return target;
        }

        public int getTotalChains() {
            return totalChains;
        }

        public int getCompletedChains() {
            return completedChains;
        }

        public int getSinkConfirmedChains() {
            return sinkConfirmedChains;
        }

        /** 所有链的传播进度之和（贯通链=1，中断链=propagatedHops/totalHops）。 */
        public double getPropagatedFractionSum() {
            return propagatedFractionSum;
        }

        /** 所有链的断因补偿之和（引擎局限断因对剩余进度的补偿），与传播进度分开累计。 */
        public double getGapCreditFractionSum() {
            return gapCreditFractionSum;
        }

        /** 所有链中最低的入口基础分（百分比，多档 taxonomy）；无轨迹分类时为 null。 */
        public Double getMinEntryBasePercent() {
            return minEntryBasePercent;
        }

        public boolean isEntryAssumed() {
            return entryAssumed;
        }

        /** Phase A：绑定失败原因 → 出现该原因的链数（不可变视图）。 */
        public java.util.Map<String, Integer> getBindingCauseCounts() {
            return java.util.Collections.unmodifiableMap(bindingCauseCounts);
        }
    }
}
