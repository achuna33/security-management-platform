package com.codeaudit.code_audit_backend.dto;

import lombok.Builder;
import lombok.Data;

import java.util.List;

/**
 * 管理视角聚合（GET /api/dashboard/governance）响应——台账口径，不是漏洞快照行的毛数。
 *
 * <p>口径：</p>
 * <ul>
 * <li>未关闭（{@code open *}）：处理状态 ∈ {待处理 open, 已确认 confirmed, 疑似已修复 fixed_candidate}；</li>
 * <li>{@code criticalOpen / highOpen}：未关闭且严重程度为 CRITICAL / HIGH；</li>
 * <li>{@code overdue}：有截止日期且早于今天、状态 ∈ {open, confirmed}；{@code dueWithin7Days}：今天起 7 天内（含今天与第 7 天）到期、同上两个状态；</li>
 * <li>{@code pendingReverify}：状态 fixed_candidate（待复核修复）；{@code riskAccepted}：状态 risk_accepted；</li>
 * <li>{@code newSincePrevious}：各项目最近一次成功正式扫描「较上一次同引擎扫描新增」条数之和；取不到按 0，{@code diffAvailable} 标明是否全部取到；</li>
 * <li>{@code incompleteScans}：最近一次成功扫描不完整（{@code completeness} 不是 COMPLETE，或带截断 / 超时 / 解析失败类告警）的系统数。</li>
 * </ul>
 */
@Data
@Builder
public class GovernanceDashboardDTO {

    private Totals totals;
    /** 按风险从高到低：严重未关闭 → 高危未关闭 → 逾期 → 7 日内到期 → systemId。 */
    private List<SystemRow> systems;
    /** 按业务线汇总，排序同 {@link #systems}。 */
    private List<BusinessLineRow> businessLines;

    @Data
    @Builder
    public static class Totals {
        int systems;
        int projects;
        /** 未关闭条数。 */
        int open;
        int criticalOpen;
        int highOpen;
        int overdue;
        int dueWithin7Days;
        int newSincePrevious;
        /** 各项目「较上次新增」是否都取到了；有项目取不到时为 false（此时 newSincePrevious 偏小）。 */
        boolean diffAvailable;
        int incompleteScans;
        int pendingReverify;
        int riskAccepted;

        /* ───────── 处置进度增量（TODO-240 结果体验 v2）；取不到为 null，不补 0 ───────── */

        /** 首次人工结论时延中位数（小时）：范围内各台账首次出现 → 第一条人工结论；无样本为 null。 */
        Double firstConclusionMedianHours;
        /** 待通报：已确认且本项目能通报到漏洞运营、通报状态不是 synced 的条数。 */
        Integer pendingNotify;
        /** 待复测：已确认、发起过复测，之后还没有完成的正式扫描的条数。 */
        Integer pendingRetest;
        /** AI 结论与人工结论的一致率（范围内各项目的样本相加后判阈值；rate 在样本 < 30 时为 null）。 */
        AiAgreement aiAgreement;
    }

    /** 一致率分桶（TODO-240）：samples / agree 跨项目相加；rate = samples ≥ 30 时 agree/samples，否则 null。 */
    @Data
    @Builder
    public static class AiAgreement {
        int samples;
        int agree;
        Double rate;
    }

    @Data
    @Builder
    public static class DiffSummary {
        int added;
        int fixed;
        int regressed;
        /** 这一组项目的版本对比是否都算出来了；算不出的按 0 计入。 */
        boolean diffAvailable;
        /** 是否至少有一个项目有可比的上一次扫描；首次扫描没有基线，新增按 0 计。 */
        boolean baselineAvailable;
    }

    @Data
    @Builder
    public static class SystemRow {
        Long systemId;
        String systemName;
        Long businessLineId;
        String businessLineName;
        int projectCount;
        /** 未关闭条数（待处理 + 已确认 + 疑似已修复）。 */
        int open;
        int confirmed;
        int criticalOpen;
        int highOpen;
        int overdue;
        int dueWithin7Days;
        int pendingReverify;
        int riskAccepted;
        /** 系统内各项目最近一次成功扫描中最晚的完成时间（yyyy-MM-dd'T'HH:mm:ss）；从未扫描为 null。 */
        String lastScanAt;
        /** 对应 {@link #lastScanAt} 的扫描任务；从未扫描为 null。 */
        Long lastScanTaskId;
        /** 系统内每个项目的最近一次成功扫描都完整才为 true；从未扫描为 false（看 lastScanAt 区分）。 */
        boolean lastScanComplete;
        /** 最近一次成功扫描未完成的类别（系统内各项目去重）；完整或从未扫描为空列表。 */
        List<String> incompleteReasons;
        DiffSummary diffFromPrevious;
    }

    @Data
    @Builder
    public static class BusinessLineRow {
        Long businessLineId;
        String businessLineName;
        int systemCount;
        int criticalOpen;
        int highOpen;
        int overdue;
        int dueWithin7Days;
    }
}
