package com.codeaudit.code_audit_backend.finding;

import lombok.Builder;
import lombok.Getter;

import java.util.List;

/**
 * 台账列表的查询参数（GET /api/projects/{projectId}/findings 的完整入参，结果体验重做）。
 * 既有 kind/status/severity/page/size 语义不变；其余全是增量可选项，null/空 = 不过滤。
 */
@Getter
@Builder
public class FindingListQuery {

    /** size 上限：前端每批 500 条渐进加载，接口允许到 500。 */
    public static final int MAX_PAGE_SIZE = 500;

    /** light：响应行不带 aiAuditResult（其余字段照常）。 */
    public static final String VIEW_LIGHT = "light";

    private final Long projectId;
    private final String kind;
    private final String status;
    private final String severity;
    private final int page;
    private final int size;
    /** light = 轻量行；null = 完整行（带 aiAuditResult）。 */
    private final String view;
    /** 只返回在该任务出现记录里的台账（= 本次扫描检出；历史任务回退到快照行关联的台账）。 */
    private final Long seenInTaskId;
    /** 只返回这些台账行（处置后局部刷新）；忽略分页语义，行数仍受 size 约束。 */
    private final List<Long> ids;
    /** vulnerable / not_vulnerable / unaudited，按「下一步」同一套 AI 结论分类过滤。 */
    private final String aiConclusion;
    private final Long assigneeUserId;
    /** true = dueDate 早于今天 且 status 为 open / confirmed；false / null = 不过滤。 */
    private final Boolean overdue;
    /** vulnNo 或 title 不区分大小写包含。 */
    private final String keyword;
    /** 按「下一步」服务端过滤（超过 3000 条走服务端分页时用）。 */
    private final String nextStep;
    /** severity / firstSeen / lastSeen / dueDate；null = lastSeen。 */
    private final String orderBy;
}
