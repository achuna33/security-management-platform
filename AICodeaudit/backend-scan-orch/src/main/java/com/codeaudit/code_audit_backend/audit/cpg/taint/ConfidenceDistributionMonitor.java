package com.codeaudit.code_audit_backend.audit.cpg.taint;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 评分分布监控（校准体系 P3）：按规则统计 confidence 分布。
 *
 * <p>长期 100% 占比过高的规则说明短路条件太松（贯通确认被轻易触发），
 * 达到样本量阈值后输出 WARN 级告警行，供校准回归对照。</p>
 *
 * <p>线程安全：记录侧由并行落库循环调用。</p>
 */
public final class ConfidenceDistributionMonitor {

    /** 触发告警所需的最小样本数（带分数的 finding 条数）。 */
    public static final int DEFAULT_MIN_SAMPLES = 10;

    /** 满分（1.0）占比超过该值即告警。 */
    public static final double DEFAULT_FULL_SCORE_ALERT_RATIO = 0.9d;

    private final int minSamples;
    private final double fullScoreAlertRatio;
    private final Map<String, RuleDistribution> byRule = new ConcurrentHashMap<String, RuleDistribution>();

    public ConfidenceDistributionMonitor() {
        this(DEFAULT_MIN_SAMPLES, DEFAULT_FULL_SCORE_ALERT_RATIO);
    }

    public ConfidenceDistributionMonitor(int minSamples, double fullScoreAlertRatio) {
        this.minSamples = Math.max(1, minSamples);
        this.fullScoreAlertRatio = fullScoreAlertRatio;
    }

    /** 记录一条 finding 的可信度；ruleCode 为空时归入 "(unknown)"，confidence 为 null 计为 unscored。 */
    public void record(String ruleCode, Double confidence) {
        String key = ruleCode == null || ruleCode.trim().isEmpty() ? "(unknown)" : ruleCode.trim();
        RuleDistribution dist = byRule.computeIfAbsent(key, k -> new RuleDistribution());
        synchronized (dist) {
            dist.total++;
            if (confidence == null) {
                dist.unscored++;
                return;
            }
            double score = confidence.doubleValue();
            dist.scored++;
            if (score >= 1.0d) {
                dist.fullScore++;
            } else if (score >= 0.8d) {
                dist.high++;
            } else if (score >= 0.5d) {
                dist.mid++;
            } else {
                dist.low++;
            }
        }
    }

    /** 各规则分布快照（按规则名排序），供日志与测试断言。 */
    public List<RuleDistributionView> snapshot() {
        List<RuleDistributionView> views = new ArrayList<RuleDistributionView>();
        for (Map.Entry<String, RuleDistribution> entry : byRule.entrySet()) {
            RuleDistribution dist = entry.getValue();
            synchronized (dist) {
                views.add(new RuleDistributionView(entry.getKey(), dist.total, dist.scored,
                        dist.unscored, dist.fullScore, dist.high, dist.mid, dist.low));
            }
        }
        views.sort((a, b) -> a.ruleCode.compareTo(b.ruleCode));
        return views;
    }

    /** 生成监控日志行：每规则一行分布；满分占比过高的规则追加 ALERT 行。 */
    public List<String> buildReportLines() {
        return buildReportLines(null);
    }

    /**
     * Non-Java engines use a higher sample floor and INFO instead of ALERT.
     */
    public List<String> buildReportLines(String engine) {
        boolean javaLike = engine == null
                || engine.contains("INTERNAL");
        int sampleFloor = javaLike ? minSamples : Math.max(50, minSamples);
        List<String> lines = new ArrayList<String>();
        for (RuleDistributionView view : snapshot()) {
            lines.add(String.format(
                    "[置信度分布] engine=%s rule=%s total=%d scored=%d unscored=%d | 1.0=%d >=0.8=%d >=0.5=%d <0.5=%d",
                    engine == null ? "INTERNAL_FAST" : engine,
                    view.ruleCode, view.total, view.scored, view.unscored,
                    view.fullScore, view.high, view.mid, view.low));
            if (view.scored >= sampleFloor
                    && view.fullScoreRatio() > fullScoreAlertRatio) {
                String level = javaLike ? "ALERT" : "INFO";
                lines.add(String.format(
                        "[置信度分布][%s] rule=%s 满分占比 %.0f%%（%d/%d）超过阈值 %.0f%%，贯通确认短路条件可能太松",
                        level, view.ruleCode, view.fullScoreRatio() * 100d, view.fullScore, view.scored,
                        fullScoreAlertRatio * 100d));
            }
        }
        return lines;
    }

    /** 单规则分布快照（不可变）。 */
    public static final class RuleDistributionView {
        public final String ruleCode;
        public final int total;
        public final int scored;
        public final int unscored;
        public final int fullScore;
        public final int high;
        public final int mid;
        public final int low;

        RuleDistributionView(String ruleCode, int total, int scored, int unscored,
                             int fullScore, int high, int mid, int low) {
            this.ruleCode = ruleCode;
            this.total = total;
            this.scored = scored;
            this.unscored = unscored;
            this.fullScore = fullScore;
            this.high = high;
            this.mid = mid;
            this.low = low;
        }

        public double fullScoreRatio() {
            return scored <= 0 ? 0d : ((double) fullScore) / ((double) scored);
        }
    }

    private static final class RuleDistribution {
        private int total;
        private int scored;
        private int unscored;
        private int fullScore;
        private int high;
        private int mid;
        private int low;
    }
}
