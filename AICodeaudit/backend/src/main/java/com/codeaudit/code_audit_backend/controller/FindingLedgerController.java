package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.finding.FindingLedgerCrossProjectService;
import com.codeaudit.code_audit_backend.finding.FindingTriageService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * 跨项目台账（结果体验 v2 TODO-240，设计稿 §6.1）：全局「扫描漏洞」页的数据源。
 * 权限口径与 {@code GET /api/vulnerabilities} 一致——登录即可读，不新增权限键。
 * 行结构与单项目列表同形（{@code ProjectFindingDTO} 经行增强 + 复测派生），逐行另带
 * projectName / systemName / notifyApplicable / aiAuditEnabled（各项目不同，不能放响应层）。
 */
@RestController
@RequestMapping("/api/finding-ledger")
@RequiredArgsConstructor
public class FindingLedgerController {

    private final FindingLedgerCrossProjectService ledgerService;

    /**
     * 跨项目台账列表。page 从 0 起；size 默认 20、上限 500；view=light 不带 aiAuditResult；
     * severity / status 均支持单值与逗号分隔多值（severity(s) / status(es) 同时给时合并）；
     * nextStep 接受全部 10 个分组；orderBy 缺省 severity（严重程度升序、最近出现降序，同单项目 light 视图）。
     */
    @GetMapping
    public ResponseEntity<?> listFindings(
            @RequestParam(required = false) Integer page,
            @RequestParam(required = false) Integer size,
            @RequestParam(required = false) String view,
            @RequestParam(required = false) String kind,
            @RequestParam(required = false) String severity,
            @RequestParam(required = false) String severities,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) String statuses,
            @RequestParam(required = false) String aiConclusion,
            @RequestParam(required = false) Long assigneeUserId,
            @RequestParam(required = false) Boolean overdue,
            @RequestParam(required = false) String keyword,
            @RequestParam(required = false) String nextStep,
            @RequestParam(required = false) String orderBy,
            @RequestParam(required = false) List<Long> projectIds,
            @RequestParam(required = false) Long businessLineId,
            @RequestParam(required = false) Long systemId) {
        FindingLedgerCrossProjectService.CrossProjectQuery query = query(page, size, view, kind,
                severity, severities, status, statuses, aiConclusion, assigneeUserId, overdue,
                keyword, nextStep, orderBy, projectIds, businessLineId, systemId);
        try {
            return ResponseEntity.ok(ledgerService.listFindings(query));
        } catch (FindingTriageService.FindingTriageException ex) {
            return FindingErrorResponses.of(ex.getStatus(), ex.getMessage());
        }
    }

    /** 跨项目下一步计数：同筛选参数（除 nextStep / page / size）；groups 恒为 10 键零填充。 */
    @GetMapping("/next-step-counts")
    public ResponseEntity<Map<String, Object>> nextStepCounts(
            @RequestParam(required = false) String kind,
            @RequestParam(required = false) String severity,
            @RequestParam(required = false) String severities,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) String statuses,
            @RequestParam(required = false) String aiConclusion,
            @RequestParam(required = false) Long assigneeUserId,
            @RequestParam(required = false) Boolean overdue,
            @RequestParam(required = false) String keyword,
            @RequestParam(required = false) List<Long> projectIds,
            @RequestParam(required = false) Long businessLineId,
            @RequestParam(required = false) Long systemId) {
        // 计数范围与列表同口径：页码 / 条数 / nextStep 不参与（每组都有计数，不需要再按 nextStep 过滤）
        FindingLedgerCrossProjectService.CrossProjectQuery query = query(null, null, null, kind,
                severity, severities, status, statuses, aiConclusion, assigneeUserId, overdue,
                keyword, null, null, projectIds, businessLineId, systemId);
        try {
            return ResponseEntity.ok(ledgerService.nextStepCounts(query));
        } catch (FindingTriageService.FindingTriageException ex) {
            return FindingErrorResponses.of(ex.getStatus(), ex.getMessage());
        }
    }

    private static FindingLedgerCrossProjectService.CrossProjectQuery query(
            Integer page, Integer size, String view, String kind,
            String severity, String severities, String status, String statuses,
            String aiConclusion, Long assigneeUserId, Boolean overdue, String keyword,
            String nextStep, String orderBy, List<Long> projectIds,
            Long businessLineId, Long systemId) {
        FindingLedgerCrossProjectService.CrossProjectQuery query =
                new FindingLedgerCrossProjectService.CrossProjectQuery();
        query.setPage(page != null ? page : 0);
        query.setSize(size != null ? size : 20);
        query.setView(view);
        query.setKind(kind);
        query.setSeverity(severity);
        query.setSeverities(severities);
        query.setStatus(status);
        query.setStatuses(statuses);
        query.setAiConclusion(aiConclusion);
        query.setAssigneeUserId(assigneeUserId);
        query.setOverdue(overdue);
        query.setKeyword(keyword);
        query.setNextStep(nextStep);
        query.setOrderBy(orderBy);
        query.setProjectIds(projectIds);
        query.setBusinessLineId(businessLineId);
        query.setSystemId(systemId);
        return query;
    }
}
