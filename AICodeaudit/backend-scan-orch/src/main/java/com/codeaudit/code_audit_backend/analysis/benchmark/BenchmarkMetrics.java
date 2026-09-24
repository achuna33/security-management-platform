package com.codeaudit.code_audit_backend.analysis.benchmark;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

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
    }

    @Data
    public static class Summary {
        private String mode;
        private double overallRecall;
        /** SAST 规则外类别召回（G5 核心数字）。 */
        private double beyondRuleRecall;
        private double falsePositiveRate;
        private double supersetComplianceRate;
        private long tokens;
        /** 边际成本：每单位召回增量的 token（对比模式间公平性，见方案 §7）。 */
        private double tokensPerRecall;
    }

    private BenchmarkMetrics() {
    }

    public static Summary summarize(ModeRun run) {
        Summary summary = new Summary();
        if (run == null || run.getSeedResults().isEmpty()) {
            // 空跑：无种子 → 无召回可谈；无检查 → 无违例（合规率空真为 1）
            summary.setSupersetComplianceRate(1.0);
            return summary;
        }
        summary.setMode(run.getMode());
        int total = 0;
        int found = 0;
        int beyondTotal = 0;
        int beyondFound = 0;
        for (SeedResult seed : run.getSeedResults()) {
            total++;
            if (seed.isFound()) {
                found++;
            }
            if (seed.isBeyondSastRules()) {
                beyondTotal++;
                if (seed.isFound()) {
                    beyondFound++;
                }
            }
        }
        summary.setOverallRecall(total == 0 ? 0 : (double) found / total);
        summary.setBeyondRuleRecall(beyondTotal == 0 ? 0 : (double) beyondFound / beyondTotal);
        summary.setFalsePositiveRate(run.getTotalFindings() == 0 ? 0
                : (double) run.getFalsePositives() / run.getTotalFindings());
        summary.setSupersetComplianceRate(run.getSupersetChecks() == 0 ? 1
                : (double) run.getSupersetPassed() / run.getSupersetChecks());
        long tokens = run.getTokensIn() + run.getTokensOut();
        summary.setTokens(Long.valueOf(tokens));
        summary.setTokensPerRecall(summary.getOverallRecall() <= 0 ? 0
                : tokens / summary.getOverallRecall());
        return summary;
    }

    /** 召回增量（G5 结论数字：PLAN_ROAM − GATEKEEPER，可为负——负结果也落档）。 */
    public static double recallDelta(Summary planRoam, Summary gatekeeper) {
        return planRoam.getOverallRecall() - gatekeeper.getOverallRecall();
    }

    public static double beyondRuleRecallDelta(Summary planRoam, Summary gatekeeper) {
        return planRoam.getBeyondRuleRecall() - gatekeeper.getBeyondRuleRecall();
    }
}
