package com.codeaudit.code_audit_backend.audit.cpg.taint;

/**
 * 污点追踪可信度（confidence）口径（2026-09-05 整改：断因感知 + 刻度统一）：
 *
 * <blockquote>confidence = 基础分 + (100 − 基础分) × Σ(传播进度 + 剩余进度补偿) / 总链路数</blockquote>
 *
 * <ul>
 *   <li>链入口按 taxonomy 多档基础分（{@code SourceClassifier.SourceKind}）：
 *       WEB_REQUEST 50 / FILE_UPLOAD 45 / RPC、MQ、SCHEDULED 35 / ASSUMED 30 / UNKNOWN 20；
 *       无分类的 legacy 轨迹回退两档（非 ASSUMED 按 Web 50 / ASSUMED 30）；</li>
 *   <li>任一链贯通且 sink 确认命中、verdict 为 PROVEN：直接 100%（贯通即坐实）；
 *       sink 命中但 verdict 被 assumed/不完整绑定拖成 CANDIDATE 时封顶
 *       {@link #SINK_UNCONFIRMED_CONFIDENCE_CAP}——100% 只留给权威确认，
 *       消除"CANDIDATE·100%"的层间矛盾；未确认命中同样封顶 0.9；</li>
 *   <li>否定性判定封顶：链 verdict 为 NOT_REACHABLE（不可达）或 SANITIZED（已净化）时，
 *       单链与聚合（全部链均否定）可信度封顶 {@link #NEGATIVE_VERDICT_CONFIDENCE_CAP}——
 *       判定不成立的发现不得展示高可信度。引擎局限断链（见下）已改判 INCONCLUSIVE，
 *       不再被此封顶吞掉补偿——封顶只作用于真否定；</li>
 *   <li>单链传播进度：贯通链 = 1；中断链 = propagatedHops / totalHops（部分传播计分，
 *       断在第 3/5 跳与第 0 跳不再同分；被 sanitizer 截断的链同样按进度计分——降分但不计零）；</li>
 *   <li>剩余进度补偿（断因感知）：中断链的未传播剩余部分按断因折算补偿——
 *       引擎局限类断因（{@code TaintBindingCause.isEngineLimit()}，即"证据缺失≠真实不可达"）
 *       补偿 {@link #ENGINE_LIMIT_GAP_CREDIT}，但<b>仅对 Web 入口</b>
 *       （WEB_REQUEST/FILE_UPLOAD，legacy 轨迹按非 ASSUMED 判定）生效；非 Web 入口断链不予补偿；
 *       净化截断（SANITIZER，安全证据）与未记录断因（legacy 轨迹）补偿 0。</li>
 *   <li>单方法链（totalHops=0）：贯通为 1，否则为 0。</li>
 * </ul>
 *
 * <p>返回 0..1（落库 confidence_score）；无轨迹返回 null，调用方沿用
 * {@link #staticVerdictConfidence}——全系统唯一的 verdict→可信度静态映射
 * （语义统一为"漏洞为真的可信度"：否定性判定低分，PROVEN 高分），
 * 落库兜底（DefaultEngineFindingFactory）与 AI 审计准入兜底（HitDefectAuditOrchestrator）
 * 均从这里取值，不再各持一套刻度。
 * verdict 体系（PROVEN/CANDIDATE/...）不受影响，可信度是平行数值维度。</p>
 */
public final class TaintConfidencePolicy {

    /** 真实 Web 入口基础分（百分比）。 */
    public static final double WEB_ENTRY_BASE_PERCENT = 50d;

    /** ASSUMED 全参回退入口（非 Web）基础分（百分比）。 */
    public static final double ASSUMED_ENTRY_BASE_PERCENT = 30d;

    /** 引擎局限类断因对中断链剩余进度的补偿系数（占剩余部分的比例）。 */
    public static final double ENGINE_LIMIT_GAP_CREDIT = 0.5d;

    /** sink 未确认时的可信度封顶：100%（贯通确认）只留给 sink 确认命中，
     *  未确认再高传播完整度也不能满分（修复"贯通未确认=100%"的顶格矛盾）。 */
    public static final double SINK_UNCONFIRMED_CONFIDENCE_CAP = 0.9d;

    /** 否定性判定（NOT_REACHABLE 不可达 / SANITIZED 已净化）的可信度封顶：
     *  判定不成立的发现，可信度不得进入"中"档以上（修复"不可达·100%"式自相矛盾）。 */
    public static final double NEGATIVE_VERDICT_CONFIDENCE_CAP = 0.4d;

    /** 静态兜底刻度：无轨迹（降级报告/legacy 投影/历史存量行）时按 verdict 取可信度。
     *  方向与轨迹口径一致——"漏洞为真的可信度"：否定性判定压到否定封顶档，
     *  PROVEN 略低于 1.0（满分只留给轨迹层 sink 确认命中），
     *  修复旧兜底 SANITIZED=0.95 / NOT_REACHABLE=0.75 与否定封顶 0.4 的自相矛盾。 */
    private static final double STATIC_VERDICT_PROVEN = 0.95d;
    private static final double STATIC_VERDICT_CANDIDATE = 0.45d;
    private static final double STATIC_VERDICT_INCONCLUSIVE = 0.3d;
    private static final double STATIC_VERDICT_NEGATIVE = 0.4d;

    private TaintConfidencePolicy() {
    }

    /**
     * verdict → 可信度的全系统唯一静态映射（无轨迹时的兜底刻度）。
     * 落库兜底与 AI 审计准入兜底共用，保证同一 verdict 在任何链路拿到同一分数。
     */
    public static double staticVerdictConfidence(
            com.codeaudit.code_audit_backend.analysis.FindingVerdict verdict) {
        if (verdict == null) {
            return 0.5d;
        }
        switch (verdict) {
            case PROVEN:
                return STATIC_VERDICT_PROVEN;
            case CANDIDATE:
                return STATIC_VERDICT_CANDIDATE;
            case INCONCLUSIVE:
                return STATIC_VERDICT_INCONCLUSIVE;
            case SANITIZED:
            case NOT_REACHABLE:
            default:
                return STATIC_VERDICT_NEGATIVE;
        }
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
        boolean sinkConfirmed = summary.getSinkConfirmedChains() > 0;
        if (summary.getSinkConfirmedProvenChains() > 0) {
            // 贯通且权威确认（PROVEN）即坐实：分数钉在 1.0，因子仍按真实值落库供对账
            return new ScoreBreakdown(1.0d, base, propagationRatio, true, summary.getTotalChains(),
                    summary.getCompletedChains(), summary.getSinkConfirmedChains(),
                    gapCreditRatio, summary.getBindingCauseCounts());
        }
        double percent = Math.min(100d, base + (100d - base) * (propagationRatio + gapCreditRatio));
        // sink 命中但非 PROVEN（assumed/不完整绑定拖成 CANDIDATE）→ 封顶 0.9：
        // 100% 只留给权威确认，消除"CANDIDATE·100%"层间矛盾
        double capPercent = sinkConfirmed
                ? SINK_UNCONFIRMED_CONFIDENCE_CAP * 100d
                : unconfirmedCapPercent(summary);
        percent = Math.min(percent, capPercent);
        return new ScoreBreakdown(Math.round(percent) / 100.0d, base, propagationRatio, sinkConfirmed,
                summary.getTotalChains(), summary.getCompletedChains(),
                summary.getSinkConfirmedChains(),
                gapCreditRatio, summary.getBindingCauseCounts());
    }

    /** 否定性判定（不可达/已净化/结构性不可利用）：漏洞不成立的结论，可信度按低档封顶。 */
    private static boolean isNegativeVerdict(
            com.codeaudit.code_audit_backend.analysis.FindingVerdict verdict) {
        return verdict == com.codeaudit.code_audit_backend.analysis.FindingVerdict.NOT_REACHABLE
                || verdict == com.codeaudit.code_audit_backend.analysis.FindingVerdict.SANITIZED
                // G4（2026-11-04）：UNEXPLOITABLE 与 NOT_REACHABLE 同为否定性事实
                || verdict == com.codeaudit.code_audit_backend.analysis.FindingVerdict.UNEXPLOITABLE;
    }

    /** 未确认封顶（百分比）：全部链均为否定性判定时再降到否定性封顶（仅未确认链使用）。 */
    private static double unconfirmedCapPercent(ChainTraceSummary summary) {
        if (summary.getNegativeVerdictChains() == summary.getTotalChains()) {
            return NEGATIVE_VERDICT_CONFIDENCE_CAP * 100d;
        }
        return SINK_UNCONFIRMED_CONFIDENCE_CAP * 100d;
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
                    + "引擎局限断因补偿剩余进度×" + ENGINE_LIMIT_GAP_CREDIT + "（仅 Web 入口）; "
                    + "sink 命中非 PROVEN 封顶 " + SINK_UNCONFIRMED_CONFIDENCE_CAP
                    + "，未确认同封顶（全部链否定时 " + NEGATIVE_VERDICT_CONFIDENCE_CAP + "）; "
                    + "sink 确认且 PROVEN => 1.0");
            return map;
        }
    }

    /**
     * 单链口径可信度：与 {@link #decompose} 同一公式，但只作用于一条链——
     * 入口基础分取该链自身分类（不做跨链保守取低），传播进度/断因补偿均为单链值。
     * sink 确认且 verdict=PROVEN 直接 1.0；sink 命中但被拖成 CANDIDATE 封顶 0.9
     * （100% 只留给权威确认）。供逐路径展示（路径卡片置信度徽章）。
     */
    public static Double resolveChainConfidence(ChainTrace trace) {
        if (trace == null) {
            return null;
        }
        if (trace.isSinkConfirmed()) {
            return Double.valueOf(trace.getVerdict() == com.codeaudit.code_audit_backend.analysis.FindingVerdict.PROVEN
                    ? 1.0d : SINK_UNCONFIRMED_CONFIDENCE_CAP);
        }
        Double chainBase = entryBasePercent(trace);
        double base = chainBase != null ? chainBase.doubleValue()
                : (trace.isEntryAssumed() ? ASSUMED_ENTRY_BASE_PERCENT : WEB_ENTRY_BASE_PERCENT);
        double fraction = propagationFraction(trace);
        double gapCredit = (1d - fraction) * gapCreditFactor(trace);
        double percent = Math.min(100d, base + (100d - base) * Math.min(1d, fraction + gapCredit));
        double capPercent = isNegativeVerdict(trace.getVerdict())
                ? NEGATIVE_VERDICT_CONFIDENCE_CAP * 100d
                : SINK_UNCONFIRMED_CONFIDENCE_CAP * 100d;
        return Double.valueOf(Math.round(Math.min(percent, capPercent)) / 100.0d);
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
     * 中断链剩余进度的断因补偿（占剩余部分的比例）：引擎局限类断因
     * （{@link TaintBindingCause#isEngineLimit()}，证据缺失≠真实不可达）给
     * {@link #ENGINE_LIMIT_GAP_CREDIT}；净化截断是安全证据，补偿 0；
     * 未记录断因维持 legacy 口径，补偿 0。贯通链/单方法链无剩余进度，恒为 0。
     *
     * <p>口径（2026-09-05 确认）：补偿仅对 Web 入口生效——非 Web 入口
     * （RPC/MQ/定时任务/ASSUMED 回退/UNKNOWN）"看不见污点"更接近真实不可达，
     * 不享受 0.5 兜底补偿，避免 hop 0 即断的内部任务链拿到虚高分。
     * 未知断因名（旧数据/未来枚举）按引擎局限宽容处理，与既有口径一致。</p>
     */
    private static double gapCreditFactor(ChainTrace trace) {
        if (trace.isFullyPropagated() || trace.getTotalHops() <= 0 || trace.getBindingCauses().isEmpty()) {
            return 0d;
        }
        if (!isWebEntry(trace)) {
            return 0d;
        }
        boolean engineLimitCause = false;
        for (String cause : trace.getBindingCauses()) {
            if (TaintBindingCause.SANITIZER.name().equals(cause)) {
                return 0d;
            }
            TaintBindingCause parsed = parseCause(cause);
            if (parsed == null || parsed.isEngineLimit()) {
                engineLimitCause = true;
            }
        }
        return engineLimitCause ? ENGINE_LIMIT_GAP_CREDIT : 0d;
    }

    /** 宽容解析断因名：无法识别的名称返回 null（由调用方按引擎局限处理，兼容旧数据）。 */
    private static TaintBindingCause parseCause(String cause) {
        try {
            return TaintBindingCause.valueOf(cause);
        } catch (IllegalArgumentException unknown) {
            return null;
        }
    }

    /**
     * Web 入口判定：taxonomy 分类为 WEB_REQUEST / FILE_UPLOAD（HTTP 外部输入入口）；
     * 无分类的 legacy 轨迹回退两档口径（非 ASSUMED 即 Web）。
     */
    private static boolean isWebEntry(ChainTrace trace) {
        String kind = trace.getSourceKind();
        if (kind != null && !kind.isEmpty()) {
            return "WEB_REQUEST".equals(kind) || "FILE_UPLOAD".equals(kind);
        }
        return !trace.isEntryAssumed();
    }

    /**
     * 按 vulnKey 聚合的链路统计；线程安全由 {@link TaintTrackingReport} 的 compute 合并保证。
     */
    public static final class ChainTraceSummary {

        /** 每漏洞最多保留的链快照数；超出部分仍计入统计量，但不再保留明细。 */
        static final int MAX_CHAIN_SNAPSHOTS = 10;

        private int totalChains;
        private int completedChains;
        private int sinkConfirmedChains;
        /** sink 确认且 verdict=PROVEN 的链数：仅这类链把聚合分数钉在 1.0（权威坐实）。 */
        private int sinkConfirmedProvenChains;
        /** 否定性判定（NOT_REACHABLE/SANITIZED）的链数：全部链均否定时聚合可信度按低档封顶。 */
        private int negativeVerdictChains;
        private double propagatedFractionSum;
        private double gapCreditFractionSum;
        private boolean entryAssumed;
        private Double minEntryBasePercent;
        /** Phase A：绑定失败原因 → 出现该原因的链数（供扫描级断因分布）。 */
        private final java.util.Map<String, Integer> bindingCauseCounts = new java.util.LinkedHashMap<String, Integer>();
        /** 全链源 API 证据并集（sourceRequired 规则的落库闸门匹配用）。 */
        private final java.util.Set<String> sourceApiEvidence = new java.util.LinkedHashSet<String>();
        /** 逐链明细快照（有界，按记录顺序），供逐路径展示与落库。 */
        private final java.util.List<ChainSnapshot> chainSnapshots = new java.util.ArrayList<ChainSnapshot>();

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
                if (trace.getVerdict() == com.codeaudit.code_audit_backend.analysis.FindingVerdict.PROVEN) {
                    target.sinkConfirmedProvenChains++;
                }
            }
            if (isNegativeVerdict(trace.getVerdict())) {
                target.negativeVerdictChains++;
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
            // 源 API 证据并集：sourceRequired 规则闸门按「任一链命中规则源语义」放行
            if (trace.getSourceApiEvidence() != null && !trace.getSourceApiEvidence().isEmpty()) {
                target.sourceApiEvidence.addAll(trace.getSourceApiEvidence());
            }
            // 逐链快照：recordTrace 在链收尾（finally）时调用，verdict/断点等字段已最终化
            if (target.chainSnapshots.size() < MAX_CHAIN_SNAPSHOTS) {
                target.chainSnapshots.add(ChainSnapshot.from(trace, fraction));
            }
            return target;
        }

        /** 全链源 API 证据并集（不可变，空集表示未识别到任何源 API）。 */
        public java.util.Set<String> getSourceApiEvidence() {
            return java.util.Collections.unmodifiableSet(sourceApiEvidence);
        }

        /** 逐链明细快照（不可变视图，最多 {@link #MAX_CHAIN_SNAPSHOTS} 条）。 */
        public java.util.List<ChainSnapshot> getChainSnapshots() {
            return java.util.Collections.unmodifiableList(chainSnapshots);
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

        /** sink 确认且 verdict=PROVEN 的链数（聚合分数钉 1.0 的唯一来源）。 */
        public int getSinkConfirmedProvenChains() {
            return sinkConfirmedProvenChains;
        }

        /** 否定性判定（NOT_REACHABLE/SANITIZED）的链数。 */
        public int getNegativeVerdictChains() {
            return negativeVerdictChains;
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

    /**
     * 单条链的不可变明细快照：recordTrace 收尾时从 {@link ChainTrace} 拷贝，
     * 供逐路径展示与 evidence_json 落库（finding.chains）。
     */
    public static final class ChainSnapshot {

        private final java.util.List<String> nodes;
        private final String verdict;
        private final boolean fullyPropagated;
        private final boolean sinkConfirmed;
        private final boolean entryAssumed;
        private final String sourceKind;
        /** TODO-138：链首 Web 源细档类别（SourceType 名称，空列表不落 JSON）。 */
        private final java.util.List<String> sourceCategories;
        /** 全链源 API 证据并集（空集不落 JSON）。 */
        private final java.util.Set<String> sourceApiEvidence;
        private final int totalHops;
        private final int propagatedHops;
        private final Integer brokenHopIndex;
        private final double propagatedFraction;
        private final java.util.List<String> bindingCauses;
        /** 单链口径可信度（0..1），见 {@link TaintConfidencePolicy#resolveChainConfidence}。 */
        private final Double confidence;

        private ChainSnapshot(ChainTrace trace, double propagatedFraction) {
            this.nodes = trace.getChainNodes();
            this.verdict = trace.getVerdict() != null ? trace.getVerdict().name() : null;
            this.fullyPropagated = trace.isFullyPropagated();
            this.sinkConfirmed = trace.isSinkConfirmed();
            this.entryAssumed = trace.isEntryAssumed();
            this.sourceKind = trace.getSourceKind();
            this.sourceCategories = trace.getSourceCategories() == null
                    ? java.util.Collections.<String>emptyList()
                    : java.util.Collections.unmodifiableList(
                            new java.util.ArrayList<String>(trace.getSourceCategories()));
            this.sourceApiEvidence = trace.getSourceApiEvidence() == null
                    ? java.util.Collections.<String>emptySet()
                    : java.util.Collections.unmodifiableSet(
                            new java.util.LinkedHashSet<String>(trace.getSourceApiEvidence()));
            this.totalHops = trace.getTotalHops();
            this.propagatedHops = trace.getPropagatedHops();
            this.brokenHopIndex = trace.getBrokenHopIndex();
            this.propagatedFraction = propagatedFraction;
            this.bindingCauses = trace.getBindingCauses();
            this.confidence = resolveChainConfidence(trace);
        }

        static ChainSnapshot from(ChainTrace trace, double propagatedFraction) {
            return new ChainSnapshot(trace, propagatedFraction);
        }

        /** 序列化为 evidence_json finding.chains 的元素结构。 */
        public java.util.Map<String, Object> toMap() {
            java.util.Map<String, Object> map = new java.util.LinkedHashMap<String, Object>();
            map.put("nodes", nodes);
            map.put("verdict", verdict);
            map.put("fullyPropagated", fullyPropagated);
            map.put("sinkConfirmed", sinkConfirmed);
            map.put("entryAssumed", entryAssumed);
            if (sourceKind != null) {
                map.put("sourceKind", sourceKind);
            }
            if (sourceCategories != null && !sourceCategories.isEmpty()) {
                map.put("sourceCategories", sourceCategories);
            }
            if (sourceApiEvidence != null && !sourceApiEvidence.isEmpty()) {
                map.put("sourceApiEvidence", sourceApiEvidence);
            }
            map.put("totalHops", totalHops);
            map.put("propagatedHops", propagatedHops);
            if (brokenHopIndex != null) {
                map.put("brokenHopIndex", brokenHopIndex);
            }
            map.put("propagatedFraction", propagatedFraction);
            if (confidence != null) {
                map.put("confidence", confidence);
            }
            if (!bindingCauses.isEmpty()) {
                map.put("bindingCauses", bindingCauses);
            }
            return map;
        }
    }
}
