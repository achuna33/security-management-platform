package com.codeaudit.code_audit_backend.analysis.benchmark;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * S8/TODO-076：基准指标核（G5 的计算部分，与跑批执行解耦）。
 * 四组指标：召回（总体+规则外类别）、误报率、链路超集合规率、成本——
 * 双模式（GATEKEEPER vs PLAN+ROAM）同口径计算，负结果也如实落档。
 */
public final class BenchmarkMetrics {

    @Data
    public static class SeedResult {
        private String seedId;
        private String category; // taint / business-logic / semantic-crypto / config-combo
        /** 规则外类别：SAST 规则不覆盖、检验「范围倒置增量」的核心口径。 */
        private boolean beyondSastRules;
        private boolean found;
        private boolean truePositive;
        private Boolean vulnerable;
        private String disposition = "NOT_EXECUTED";
    }

    @Data
    public static class ModeRun {
        private String mode; // GATEKEEPER / PLAN_ROAM
        private List<SeedResult> seedResults = new ArrayList<SeedResult>();
        private long tokensIn;
        private long tokensOut;
        private int supersetChecks;
        private int supersetPassed;
        /** 总发现数（含新发现）与误报数（对照标准答案判假）。 */
        private int totalFindings;
        private int falsePositives;
        private Integer truePositiveFindings;
        private int unresolvedFindings;
        private String evaluationMode = "UNSPECIFIED";
        private Map<String, String> fingerprints = new LinkedHashMap<String, String>();
    }

    @Data
    public static class Summary {
        private String mode;
        private int metricsVersion = 2;
        private Double overallRecall;
        /** SAST 规则外类别召回（G5 核心数字）。 */
        private Double beyondRuleRecall;
        private Double falsePositiveRate;
        private Double precision;
        private Double findingAdjudicationRate;
        private Double safeSampleAlertRate;
        private Double safeSampleAdjudicationRate;
        private Double supersetComplianceRate;
        private long tokens;
        /** 边际成本：每单位召回增量的 token（对比模式间公平性，见方案 §7）。 */
        private Double tokensPerRecall;
        private int truePositiveCases;
        private int falseNegativeCases;
        private int falsePositiveCases;
        private int trueNegativeCases;
        private int unresolvedSafeCases;
        private int unlabeledCases;
        private int positiveCases;
        private int safeCases;
        private Map<String, Integer> dispositions = new LinkedHashMap<String, Integer>();
        private String evaluationMode;
        private Map<String, String> fingerprints = new LinkedHashMap<String, String>();
    }

    private BenchmarkMetrics() {
    }

    public static Summary summarize(ModeRun run) {
        Summary summary = new Summary();
        if (run == null) {
            return summary;
        }
        summary.setMode(run.getMode());
        summary.setEvaluationMode(run.getEvaluationMode());
        if (run.getFingerprints() != null) {
            summary.getFingerprints().putAll(run.getFingerprints());
        }
        int found = 0;
        int beyondTotal = 0;
        int beyondFound = 0;
        for (SeedResult seed : run.getSeedResults() == null
                ? new ArrayList<SeedResult>() : run.getSeedResults()) {
            if (seed == null) {
                summary.setUnlabeledCases(summary.getUnlabeledCases() + 1);
                continue;
            }
            String disposition = seed.getDisposition() == null ? "NOT_EXECUTED" : seed.getDisposition();
            summary.getDispositions().put(disposition,
                    summary.getDispositions().getOrDefault(disposition, 0) + 1);
            if (seed.getVulnerable() == null) {
                summary.setUnlabeledCases(summary.getUnlabeledCases() + 1);
            } else if (seed.getVulnerable()) {
                summary.setPositiveCases(summary.getPositiveCases() + 1);
                boolean matched = seed.isFound() && seed.isTruePositive();
                if (matched) {
                    found++;
                }
                if (seed.isBeyondSastRules()) {
                    beyondTotal++;
                    if (matched) {
                        beyondFound++;
                    }
                }
            } else {
                summary.setSafeCases(summary.getSafeCases() + 1);
                if (seed.isFound()) {
                    summary.setFalsePositiveCases(summary.getFalsePositiveCases() + 1);
                } else if ("COMPLETED".equals(disposition)) {
                    summary.setTrueNegativeCases(summary.getTrueNegativeCases() + 1);
                } else {
                    summary.setUnresolvedSafeCases(summary.getUnresolvedSafeCases() + 1);
                }
            }
        }
        summary.setTruePositiveCases(found);
        summary.setFalseNegativeCases(summary.getPositiveCases() - found);
        summary.setOverallRecall(ratio(found, summary.getPositiveCases()));
        summary.setBeyondRuleRecall(ratio(beyondFound, beyondTotal));
        summary.setFalsePositiveRate(ratio(summary.getFalsePositiveCases(),
                summary.getFalsePositiveCases() + summary.getTrueNegativeCases()));
        summary.setSafeSampleAlertRate(ratio(summary.getFalsePositiveCases(), summary.getSafeCases()));
        summary.setSafeSampleAdjudicationRate(ratio(
                summary.getFalsePositiveCases() + summary.getTrueNegativeCases(), summary.getSafeCases()));
        int truePositiveFindings = run.getTruePositiveFindings() == null ? 0 : run.getTruePositiveFindings();
        if (run.getFalsePositives() < 0 || truePositiveFindings < 0 || run.getUnresolvedFindings() < 0
                || run.getTotalFindings() < run.getFalsePositives() + truePositiveFindings + run.getUnresolvedFindings()) {
            throw new IllegalArgumentException("invalid finding counts");
        }
        summary.setPrecision(run.getTruePositiveFindings() == null ? null
                : ratio(truePositiveFindings, truePositiveFindings + run.getFalsePositives()));
        summary.setFindingAdjudicationRate(run.getTruePositiveFindings() == null ? null
                : ratio(truePositiveFindings + run.getFalsePositives(), run.getTotalFindings()));
        summary.setSupersetComplianceRate(ratio(run.getSupersetPassed(), run.getSupersetChecks()));
        long tokens = run.getTokensIn() + run.getTokensOut();
        summary.setTokens(Long.valueOf(tokens));
        summary.setTokensPerRecall(summary.getOverallRecall() == null || summary.getOverallRecall() <= 0
                ? null : tokens / summary.getOverallRecall());
        return summary;
    }

    private static Double ratio(int numerator, int denominator) {
        return denominator == 0 ? null : (double) numerator / denominator;
    }

    /** 召回增量（G5 结论数字：PLAN_ROAM − GATEKEEPER，可为负——负结果也落档）。 */
    public static Double recallDelta(Summary planRoam, Summary gatekeeper) {
        return planRoam.getOverallRecall() == null || gatekeeper.getOverallRecall() == null
                ? null : planRoam.getOverallRecall() - gatekeeper.getOverallRecall();
    }

    public static Double beyondRuleRecallDelta(Summary planRoam, Summary gatekeeper) {
        return planRoam.getBeyondRuleRecall() == null || gatekeeper.getBeyondRuleRecall() == null
                ? null : planRoam.getBeyondRuleRecall() - gatekeeper.getBeyondRuleRecall();
    }
}
