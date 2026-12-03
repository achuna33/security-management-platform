package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.dto.AddFindingCommentRequest;
import com.codeaudit.code_audit_backend.dto.AssignFindingRequest;
import com.codeaudit.code_audit_backend.dto.AssignableUserDTO;
import com.codeaudit.code_audit_backend.dto.BatchUpdateFindingResult;
import com.codeaudit.code_audit_backend.dto.BatchUpdateFindingStatusRequest;
import com.codeaudit.code_audit_backend.dto.FindingActivityLogDTO;
import com.codeaudit.code_audit_backend.dto.FindingAiDissentRequest;
import com.codeaudit.code_audit_backend.dto.FindingCommentDTO;
import com.codeaudit.code_audit_backend.dto.FindingRetestRequest;
import com.codeaudit.code_audit_backend.dto.OpsMetricsResponse;
import com.codeaudit.code_audit_backend.dto.ProjectFindingDTO;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.RejectAutoCloseRequest;
import com.codeaudit.code_audit_backend.dto.RetireEngineFindingsRequest;
import com.codeaudit.code_audit_backend.dto.UpdateFindingSeverityRequest;
import com.codeaudit.code_audit_backend.dto.UpdateFindingStatusRequest;
import com.codeaudit.code_audit_backend.finding.AiCalibrationService;
import com.codeaudit.code_audit_backend.finding.EngineRetireResult;
import com.codeaudit.code_audit_backend.finding.FindingBackfillService;
import com.codeaudit.code_audit_backend.finding.FindingDiffService;
import com.codeaudit.code_audit_backend.finding.FindingFollowUpFacts;
import com.codeaudit.code_audit_backend.finding.FindingLedgerQueryService;
import com.codeaudit.code_audit_backend.finding.FindingListQuery;
import com.codeaudit.code_audit_backend.finding.FindingMergeResult;
import com.codeaudit.code_audit_backend.finding.FindingMergeService;
import com.codeaudit.code_audit_backend.finding.FindingProgressService;
import com.codeaudit.code_audit_backend.finding.FindingQueryService;
import com.codeaudit.code_audit_backend.finding.FindingRowEnhancer;
import com.codeaudit.code_audit_backend.finding.FindingTriageService;
import com.codeaudit.code_audit_backend.finding.OpsMetricsService;
import com.codeaudit.code_audit_backend.finding.RetestSummaryService;
import com.codeaudit.code_audit_backend.dto.BatchRetestRequest;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/projects/{projectId}")
@RequiredArgsConstructor
public class ProjectFindingController {

    /**
     * 处置写接口的服务端权限：ROLE_SUPER_ADMIN 或 perm:vulnerability:update_status
     * （见 FindingAuthorization；开关 finding.server-authorization-enabled 关闭时恒放行）。
     * 读接口——列表、详情、流水、评论列表、聚合、可指派用户——保持登录即可读。
     */
    private static final String CAN_UPDATE = "@findingAuthz.canUpdate()";

    private final OpsMetricsService opsMetricsService;
    private final FindingDiffService findingDiffService;
    private final FindingQueryService findingQueryService;
    private final FindingTriageService findingTriageService;
    private final FindingBackfillService findingBackfillService;
    private final FindingMergeService findingMergeService;
    private final ProjectConfigService projectConfigService;
    private final FindingLedgerQueryService ledgerQueryService;
    private final FindingRowEnhancer rowEnhancer;
    /** 处置进度（TODO-240：ops-metrics 的 progress 增量字段）。 */
    private final FindingProgressService progressService;
    /** 复测结论单（TODO-240 只读聚合）。 */
    private final RetestSummaryService retestSummaryService;
    /** AI 校准（TODO-240 只读聚合）。 */
    private final AiCalibrationService aiCalibrationService;
    /** 「确认之后」的两站事实（TODO-240：单条响应补齐复测派生字段）。 */
    private final FindingFollowUpFacts followUpFacts;

    @GetMapping("/ops-metrics")
    public ResponseEntity<OpsMetricsResponse> getOpsMetrics(
            @PathVariable Long projectId,
            @RequestParam(required = false) Long taskId,
            @RequestParam(required = false) String engine) {
        OpsMetricsResponse metrics = opsMetricsService.getProjectMetrics(
                projectId, taskId, resolveEngine(projectId, engine));
        // 处置进度（TODO-240）：overdue 沿用同一响应里的 sla.overdue，口径只有一份
        metrics.setProgress(progressService.progress(projectId,
                metrics.getSla() != null ? metrics.getSla().getOverdue() : null));
        return ResponseEntity.ok(metrics);
    }

    /**
     * 台账列表。既有 kind/status/severity/page/size 行为不变；其余为增量可选参数（结果体验重做）：
     * view=light 不带 aiAuditResult、seenInTaskId（本次扫描检出，含历史任务回退）、ids、aiConclusion、
     * assigneeUserId、overdue、keyword、nextStep、orderBy；size 上限 500。
     */
    @GetMapping("/findings")
    public ResponseEntity<?> listFindings(
            @PathVariable Long projectId,
            @RequestParam(required = false) String kind,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) String severity,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size,
            @RequestParam(required = false) String view,
            @RequestParam(required = false) Long seenInTaskId,
            @RequestParam(required = false) List<Long> ids,
            @RequestParam(required = false) String aiConclusion,
            @RequestParam(required = false) Long assigneeUserId,
            @RequestParam(required = false) Boolean overdue,
            @RequestParam(required = false) String keyword,
            @RequestParam(required = false) String nextStep,
            @RequestParam(required = false) String orderBy) {
        FindingListQuery query = FindingListQuery.builder()
                .projectId(projectId)
                .kind(kind)
                .status(status)
                .severity(severity)
                .page(page)
                .size(size)
                .view(view)
                .seenInTaskId(seenInTaskId)
                .ids(ids)
                .aiConclusion(aiConclusion)
                .assigneeUserId(assigneeUserId)
                .overdue(overdue)
                .keyword(keyword)
                .nextStep(nextStep)
                .orderBy(orderBy)
                .build();
        try {
            return ResponseEntity.ok(ledgerQueryService.listFindings(query));
        } catch (FindingTriageService.FindingTriageException ex) {
            return FindingErrorResponses.of(ex.getStatus(), ex.getMessage());
        }
    }

    /** 下一步计数：scope 缺省——给了 taskId 按 task（本次扫描检出 ∪ 待复核），否则按 all。 */
    @GetMapping("/findings/next-step-counts")
    public ResponseEntity<Map<String, Object>> nextStepCounts(
            @PathVariable Long projectId,
            @RequestParam(required = false) Long taskId,
            @RequestParam(required = false) String scope) {
        return ResponseEntity.ok(ledgerQueryService.nextStepCounts(projectId, taskId, scope));
    }

    /** 修复点聚合：key = 漏洞类型码|落点文件，按组内条数降序；范围同下一步计数。 */
    @GetMapping("/findings/fix-clusters")
    public ResponseEntity<List<Map<String, Object>>> fixClusters(
            @PathVariable Long projectId,
            @RequestParam(required = false) Long taskId,
            @RequestParam(required = false) String scope) {
        return ResponseEntity.ok(ledgerQueryService.fixClusters(projectId, taskId, scope));
    }

    /** 可被指派的用户：启用状态即可，只回 id 与用户名；任何登录用户可读。 */
    @GetMapping("/assignable-users")
    public ResponseEntity<List<AssignableUserDTO>> assignableUsers(@PathVariable Long projectId) {
        return ResponseEntity.ok(ledgerQueryService.listAssignableUsers());
    }

    /** view=light：不带 aiAuditResult，按严重程度升序、再按最近缺席时间降序；不带 view 保持既有行为。 */
    @GetMapping("/findings/pending-auto-close")
    public ResponseEntity<List<ProjectFindingDTO>> listPendingAutoClose(
            @PathVariable Long projectId,
            @RequestParam(required = false) String view) {
        return ResponseEntity.ok(ledgerQueryService.listPendingAutoClose(projectId, view));
    }

    @GetMapping("/findings/diff")
    public ResponseEntity<?> getFindingDiff(
            @PathVariable Long projectId,
            @RequestParam Long baseTaskId,
            @RequestParam Long targetTaskId) {
        try {
            return ResponseEntity.ok(findingDiffService.diff(projectId, baseTaskId, targetTaskId));
        } catch (FindingDiffService.FindingDiffException ex) {
            // 出错时带 JSON 体（此前只有状态码）：前端按 message 显示原因，状态码仍用 400/404/409
            return FindingErrorResponses.of(ex.getStatus(), ex.getMessage());
        }
    }

    @PostMapping("/findings/backfill")
    public ResponseEntity<FindingMergeResult> backfillFindings(
            @PathVariable Long projectId,
            @RequestParam(required = false) Long taskId) {
        return ResponseEntity.ok(findingBackfillService.backfillProject(projectId, taskId));
    }

    /**
     * 处置已下线引擎遗留的台账发现（引擎切换历史数据清理）：
     * 把指定引擎的 open/confirmed SAST 台账转为 fixed_candidate（resolution=engine_switch）。
     * 用于项目引擎切换发生在该机制上线之前的存量回补。
     */
    @PostMapping("/findings/retire-engine")
    public ResponseEntity<Map<String, Object>> retireEngineFindings(
            @PathVariable Long projectId,
            @RequestBody RetireEngineFindingsRequest request) {
        String retiredEngine = request != null ? request.getEngine() : null;
        if (!StringUtils.hasText(retiredEngine)) {
            Map<String, Object> error = new HashMap<String, Object>();
            error.put("error", "必须指定要处置的引擎（engine）");
            return ResponseEntity.badRequest().body(error);
        }
        String normalized = AnalysisEngineCodes.normalize(retiredEngine);
        String currentEngine = resolveEngine(projectId, null);
        if (normalized.equals(currentEngine)) {
            Map<String, Object> error = new HashMap<String, Object>();
            error.put("error", "引擎 " + normalized + " 仍是项目当前引擎，拒绝处置");
            return ResponseEntity.badRequest().body(error);
        }
        EngineRetireResult result = findingMergeService.retireEngineFindings(
                projectId, normalized, currentEngine, "manual-retire");
        Map<String, Object> body = new HashMap<String, Object>();
        body.put("projectId", result.getProjectId());
        body.put("retiredEngine", result.getRetiredEngine());
        body.put("nextEngine", result.getNextEngine());
        body.put("retired", result.getRetired());
        return ResponseEntity.ok(body);
    }

    @GetMapping("/findings/{findingId}")
    public ResponseEntity<?> getFinding(
            @PathVariable Long projectId,
            @PathVariable Long findingId) {
        try {
            return ResponseEntity.ok(enriched(findingQueryService.getFinding(projectId, findingId)));
        } catch (FindingTriageService.FindingTriageException ex) {
            // 台账不存在 / 不属于该项目：此前落到兜底处理变成 500，这里按真实状态码带原因返回
            return FindingErrorResponses.of(ex.getStatus(), ex.getMessage());
        }
    }

    @PatchMapping("/findings/{findingId}/status")
    @PreAuthorize(CAN_UPDATE)
    public ResponseEntity<?> updateFindingStatus(
            @PathVariable Long projectId,
            @PathVariable Long findingId,
            @RequestBody UpdateFindingStatusRequest request,
            Authentication authentication) {
        try {
            return ResponseEntity.ok(enriched(findingTriageService.updateFindingStatus(
                    projectId, findingId, request, resolveOperator(authentication))));
        } catch (FindingTriageService.FindingTriageException ex) {
            return FindingErrorResponses.of(ex.getStatus(), ex.getMessage());
        }
    }

    @PatchMapping("/findings/{findingId}/severity")
    @PreAuthorize(CAN_UPDATE)
    public ResponseEntity<?> updateFindingSeverity(
            @PathVariable Long projectId,
            @PathVariable Long findingId,
            @RequestBody UpdateFindingSeverityRequest request,
            Authentication authentication) {
        try {
            return ResponseEntity.ok(enriched(findingTriageService.updateFindingSeverity(
                    projectId, findingId, request, resolveOperator(authentication))));
        } catch (FindingTriageService.FindingTriageException ex) {
            return FindingErrorResponses.of(ex.getStatus(), ex.getMessage());
        }
    }

    @PatchMapping("/findings/{findingId}/assign")
    @PreAuthorize(CAN_UPDATE)
    public ResponseEntity<?> assignFinding(
            @PathVariable Long projectId,
            @PathVariable Long findingId,
            @RequestBody AssignFindingRequest request,
            Authentication authentication) {
        try {
            return ResponseEntity.ok(enriched(findingTriageService.assign(
                    projectId, findingId, request, resolveOperator(authentication))));
        } catch (FindingTriageService.FindingTriageException ex) {
            return FindingErrorResponses.of(ex.getStatus(), ex.getMessage());
        }
    }

    @PostMapping("/findings/{findingId}/comments")
    @PreAuthorize(CAN_UPDATE)
    public ResponseEntity<?> addComment(
            @PathVariable Long projectId,
            @PathVariable Long findingId,
            @RequestBody AddFindingCommentRequest request,
            Authentication authentication) {
        try {
            return ResponseEntity.ok(findingTriageService.addComment(
                    projectId, findingId, request, resolveOperator(authentication), null));
        } catch (FindingTriageService.FindingTriageException ex) {
            return FindingErrorResponses.of(ex.getStatus(), ex.getMessage());
        }
    }

    @GetMapping("/findings/{findingId}/activity")
    public ResponseEntity<List<FindingActivityLogDTO>> listActivity(
            @PathVariable Long projectId,
            @PathVariable Long findingId) {
        return ResponseEntity.ok(findingQueryService.listActivity(projectId, findingId));
    }

    @GetMapping("/findings/{findingId}/comments")
    public ResponseEntity<List<FindingCommentDTO>> listComments(
            @PathVariable Long projectId,
            @PathVariable Long findingId) {
        return ResponseEntity.ok(findingQueryService.listComments(projectId, findingId));
    }

    @PostMapping("/findings/batch-status")
    @PreAuthorize(CAN_UPDATE)
    public ResponseEntity<?> batchUpdateStatus(
            @PathVariable Long projectId,
            @RequestBody BatchUpdateFindingStatusRequest request,
            Authentication authentication) {
        try {
            return ResponseEntity.ok(findingTriageService.batchUpdateStatus(
                    projectId, request, resolveOperator(authentication)));
        } catch (FindingTriageService.FindingTriageException ex) {
            return FindingErrorResponses.of(ex.getStatus(), ex.getMessage());
        }
    }

    /**
     * 批量提交复测（TODO-240，上限 200）：对每条调用既有 requestRetest 语义——只记流水、不改状态；
     * 非已确认（confirmed）的计失败。响应与 batch-status 同形（updated / failed / failedIds）。
     */
    @PostMapping("/findings/batch-retest")
    @PreAuthorize(CAN_UPDATE)
    public ResponseEntity<?> batchRequestRetest(
            @PathVariable Long projectId,
            @RequestBody BatchRetestRequest request,
            Authentication authentication) {
        try {
            return ResponseEntity.ok(findingTriageService.batchRequestRetest(
                    projectId,
                    request != null ? request.getFindingIds() : null,
                    request != null ? request.getRemark() : null,
                    resolveOperator(authentication)));
        } catch (FindingTriageService.FindingTriageException ex) {
            return FindingErrorResponses.of(ex.getStatus(), ex.getMessage());
        }
    }

    /**
     * 复测结论单（TODO-240 只读聚合，设计稿 §6.2）：把一次成功正式扫描当成「复测」，回答名单里的
     * 每一条「这次有没有再检出」。三态固定「未再检出 / 再次检出 / 无法判定」，之和恒等于名单数；
     * 不给 taskId 时取项目最近一次成功的正式扫描。不写任何状态、不发事件。
     */
    @GetMapping("/retests/summary")
    public ResponseEntity<?> retestSummary(
            @PathVariable Long projectId,
            @RequestParam(required = false) Long taskId) {
        try {
            return ResponseEntity.ok(retestSummaryService.summary(projectId, taskId));
        } catch (RetestSummaryService.RetestSummaryException ex) {
            return FindingErrorResponses.of(ex.getStatus(), ex.getMessage());
        }
    }

    /**
     * AI 校准（TODO-240 只读聚合，设计稿 §6.3）：AI 结论与人工结论的一致比例。
     * 只统计「AI 结论早于人工处置」的样本；样本不足 30 条时 rate 为 null（前端显示「样本不足」）。
     */
    @GetMapping("/ai-calibration")
    public ResponseEntity<Map<String, Object>> aiCalibration(
            @PathVariable Long projectId,
            @RequestParam(required = false) Integer windowDays) {
        return ResponseEntity.ok(aiCalibrationService.calibration(projectId, windowDays));
    }

    @PostMapping("/findings/{findingId}/accept-ai-suggestion")
    @PreAuthorize(CAN_UPDATE)
    public ResponseEntity<?> acceptAiSuggestion(
            @PathVariable Long projectId,
            @PathVariable Long findingId,
            Authentication authentication) {
        try {
            return ResponseEntity.ok(enriched(findingTriageService.acceptAiSuggestion(
                    projectId, findingId, resolveOperator(authentication))));
        } catch (FindingTriageService.FindingTriageException ex) {
            return FindingErrorResponses.of(ex.getStatus(), ex.getMessage());
        }
    }

    @PostMapping("/findings/{findingId}/confirm-auto-close")
    @PreAuthorize(CAN_UPDATE)
    public ResponseEntity<?> confirmAutoClose(
            @PathVariable Long projectId,
            @PathVariable Long findingId,
            Authentication authentication) {
        try {
            return ResponseEntity.ok(enriched(findingTriageService.confirmAutoClose(
                    projectId, findingId, resolveOperator(authentication))));
        } catch (FindingTriageService.FindingTriageException ex) {
            return FindingErrorResponses.of(ex.getStatus(), ex.getMessage());
        }
    }

    @PostMapping("/findings/{findingId}/reject-auto-close")
    @PreAuthorize(CAN_UPDATE)
    public ResponseEntity<?> rejectAutoClose(
            @PathVariable Long projectId,
            @PathVariable Long findingId,
            @RequestBody(required = false) RejectAutoCloseRequest request,
            Authentication authentication) {
        try {
            return ResponseEntity.ok(enriched(findingTriageService.rejectAutoClose(
                    projectId, findingId, resolveOperator(authentication),
                    request != null ? request.getReason() : null)));
        } catch (FindingTriageService.FindingTriageException ex) {
            return FindingErrorResponses.of(ex.getStatus(), ex.getMessage());
        }
    }

    /** 不认同 AI：只记流水（action=ai_dissent），不改状态；理由必填（≤500 字）。 */
    @PostMapping("/findings/{findingId}/ai-dissent")
    @PreAuthorize(CAN_UPDATE)
    public ResponseEntity<?> dissentAi(
            @PathVariable Long projectId,
            @PathVariable Long findingId,
            @RequestBody FindingAiDissentRequest request,
            Authentication authentication) {
        try {
            return ResponseEntity.ok(findingTriageService.dissentAi(
                    projectId, findingId, request != null ? request.getReason() : null,
                    resolveOperator(authentication)));
        } catch (FindingTriageService.FindingTriageException ex) {
            return FindingErrorResponses.of(ex.getStatus(), ex.getMessage());
        }
    }

    /** 提交复测：只记流水（action=retest_request），不改状态；备注可选。 */
    @PostMapping("/findings/{findingId}/retest-request")
    @PreAuthorize(CAN_UPDATE)
    public ResponseEntity<?> requestRetest(
            @PathVariable Long projectId,
            @PathVariable Long findingId,
            @RequestBody(required = false) FindingRetestRequest request,
            Authentication authentication) {
        try {
            return ResponseEntity.ok(findingTriageService.requestRetest(
                    projectId, findingId, request != null ? request.getRemark() : null,
                    resolveOperator(authentication)));
        } catch (FindingTriageService.FindingTriageException ex) {
            return FindingErrorResponses.of(ex.getStatus(), ex.getMessage());
        }
    }

    /**
     * 单条台账响应补齐轻量增强字段（代表快照行、引擎判定、负责人用户名等）：就地处置后前端用
     * 接口返回的行整行替换列表里的那一行，返回的行必须与列表行同样齐全，否则这一行的
     * 「下一步」会因为缺引擎判定而重新归组。TODO-240 起另补复测派生（retestRequestedAt /
     * retestPending）——列表行带了这两个字段，单条响应缺了会同样导致重新归组。
     */
    private ProjectFindingDTO enriched(ProjectFindingDTO dto) {
        if (dto != null) {
            rowEnhancer.enrich(Collections.singletonList(dto));
            followUpFacts.applyRetestFacts(Collections.singletonList(dto));
        }
        return dto;
    }

    private String resolveOperator(Authentication authentication) {
        return authentication != null ? authentication.getName() : "api";
    }

    private String resolveEngine(Long projectId, String engine) {
        if (engine != null && !engine.trim().isEmpty()) {
            return AnalysisEngineCodes.normalize(engine);
        }
        ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
        return config != null
                ? AnalysisEngineCodes.normalize(config.getEngine())
                : AnalysisEngineCodes.INTERNAL;
    }
}
