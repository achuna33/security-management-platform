package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.common.error.ErrorResponses;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolDeepAuditService;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolJobService;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolSettingsService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * 入口巡检轨道端点（TODO-191 PR-B）——与 hit-defects 批量审计端点族同形：
 * 发起/状态/列表/取消/入口清单。SSE 进度流走既有批表轮询与会话通道（P4 体验集成再补流式）。
 */
@RestController
@RequestMapping("/api/ai-audit/entry-patrol")
@RequiredArgsConstructor
@Slf4j
public class EntryPatrolController {

    private final EntryPatrolJobService entryPatrolJobService;
    private final EntryPatrolDeepAuditService entryPatrolDeepAuditService;
    private final EntryPatrolSettingsService entryPatrolSettingsService;

    /** TODO-212/PR-C C4（TODO-215）：覆盖矩阵供数（可选注入——scan-orch 设施缺席时端点降级空）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.scan.inventory.EntryInventoryService entryInventoryService;

    @org.springframework.beans.factory.annotation.Autowired
    private com.codeaudit.code_audit_backend.audit.ai.evidence.AuditPatrolJobV2ViewService v2Views;

    /**
     * 采信 / 驳回的处置逻辑。字段注入而不进构造器：既有测试直接 new 本控制器
     * （EntryPatrolStartControllerTest 等），构造器签名保持不变。
     */
    @org.springframework.beans.factory.annotation.Autowired
    private com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolTriageService entryPatrolTriageService;

    /**
     * TODO-212/PR-C C4（TODO-215）：拦截器覆盖矩阵查询——调试与前端呈现两用。
     * 返回 {rows, summary:{total,covered,excluded,unknown}}；矩阵随扫描覆盖式重建。
     */
    @GetMapping("/coverage")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN','ROLE_AUDITOR')")
    public ResponseEntity<?> coverage(@RequestParam Long projectId) {
        if (entryInventoryService == null) {
            return ResponseEntity.ok(java.util.Collections.singletonMap("rows",
                    java.util.Collections.emptyList()));
        }
        List<Map<String, Object>> rows = entryInventoryService.loadCoverage(projectId);
        java.util.Map<String, Object> summary = new java.util.LinkedHashMap<String, Object>();
        int covered = 0;
        int excluded = 0;
        int unknown = 0;
        java.util.Set<String> coveredEntries = new java.util.HashSet<String>();
        for (Map<String, Object> row : rows) {
            String coverage = String.valueOf(row.get("coverage"));
            if ("COVERED".equals(coverage)) {
                covered++;
                coveredEntries.add(String.valueOf(row.get("entry_logical_id")));
            } else if ("EXCLUDED".equals(coverage)) {
                excluded++;
            } else {
                unknown++;
            }
        }
        summary.put("coveredEntries", coveredEntries.size());
        summary.put("excludedEntries", excluded);
        summary.put("unknownEntries", unknown);
        summary.put("rows", rows.size());
        java.util.Map<String, Object> body = new java.util.LinkedHashMap<String, Object>();
        body.put("rows", rows);
        body.put("summary", summary);
        return ResponseEntity.ok(body);
    }

    /** 巡检系统设置（2026-11-07 设计）：Token 熔断阈值，空/0 = 不限量，仅管理员可改。 */
    @GetMapping("/settings")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<?> getSettings() {
        return ResponseEntity.ok(entryPatrolSettingsService.getSettings());
    }

    /** 保存巡检 Token 预算（每任务）：null/0 = 不限量；对新创建的巡检任务生效（创建时快照）。 */
    @PutMapping("/settings")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<?> updateSettings(@RequestBody Map<String, Long> body) {
        Long tokenBudget = body != null ? body.get("tokenBudgetPerJob") : null;
        try {
            return ResponseEntity.ok(entryPatrolSettingsService.updateTokenBudgetPerJob(tokenBudget));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(ErrorResponses.of(
                    com.codeaudit.common.error.ErrorCode.BAD_REQUEST, e.getMessage()));
        }
    }

    /** 两段式深审（鉴权 fail-open 专项）：手动触发第一段 confirmed/review 权限类行的根因级复核。 */
    @PostMapping("/deep-audit")
    public ResponseEntity<?> triggerDeepAudit(@RequestParam Long projectId) {
        try {
            return ResponseEntity.ok(entryPatrolDeepAuditService.triggerAsync(projectId));
        } catch (Exception e) {
            log.error("发起深审失败 projectId={}: {}", projectId, e.getMessage(), e);
            return ResponseEntity.badRequest().body(ErrorResponses.of(
                    com.codeaudit.common.error.ErrorCode.BAD_REQUEST, "发起深审失败: " + e.getMessage()));
        }
    }

    /** 深审结果查询：统计 + 逐行深审结论（trigger_params/bypass_path/poc_request）。 */
    @GetMapping("/deep-audit")
    public ResponseEntity<?> deepAuditResults(@RequestParam Long projectId) {
        try {
            return ResponseEntity.ok(entryPatrolDeepAuditService.deepResults(projectId));
        } catch (Exception e) {
            log.error("深审结果查询失败 projectId={}: {}", projectId, e.getMessage(), e);
            return ResponseEntity.badRequest().body(ErrorResponses.of(
                    com.codeaudit.common.error.ErrorCode.BAD_REQUEST, "深审结果查询失败: " + e.getMessage()));
        }
    }

    /**
     * 手动发起入口巡检。{@code attachIfActive=true}（AI 审计工作台「发起批量审计」的并行巡检使用）：
     * 项目已有进行中批次时不新建，返回该批次并置 {@code attached=true}（与批量审计发起的防重同款）；
     * 不带该参数保持原语义：总是新建。
     */
    @PostMapping("/jobs")
    public ResponseEntity<?> startJob(@RequestParam Long projectId,
                                      @RequestParam(required = false) Integer concurrency,
                                      @RequestParam(required = false) Integer priorityFloor,
                                      @RequestParam(required = false) Integer maxEntries,
                                      @RequestParam(required = false, defaultValue = "false") boolean full,
                                      @RequestParam(required = false, defaultValue = "false") boolean attachIfActive) {
        try {
            // full=true：全量重巡（TODO-229 / W5——忽略增量跳过，已终态且指纹未变的入口也重审）
            EntryPatrolJobService.PatrolJobStartResult result = attachIfActive
                    ? entryPatrolJobService.createAndStartOrAttach(projectId, concurrency, priorityFloor, maxEntries, full)
                    : full
                    ? entryPatrolJobService.createAndStart(projectId, concurrency, priorityFloor, maxEntries, true)
                    : entryPatrolJobService.createAndStart(projectId, concurrency, priorityFloor, maxEntries);
            Map<String, Object> body = new java.util.HashMap<String, Object>();
            body.put("jobId", result.getJobId());
            body.put("chatSessionId", result.getChatSessionId() != null ? result.getChatSessionId() : "");
            body.put("attached", result.isAttached());
            return ResponseEntity.ok(body);
        } catch (Exception e) {
            log.error("发起入口巡检失败 projectId={}: {}", projectId, e.getMessage(), e);
            return ResponseEntity.badRequest().body(ErrorResponses.of(
                    com.codeaudit.common.error.ErrorCode.BAD_REQUEST, "发起入口巡检失败: " + e.getMessage()));
        }
    }

    @GetMapping("/jobs/{jobId}")
    public ResponseEntity<?> getJob(@PathVariable Long jobId) {
        try {
            return ResponseEntity.ok(entryPatrolJobService.getJobStatus(jobId));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(404).body(ErrorResponses.of(
                    com.codeaudit.common.error.ErrorCode.NOT_FOUND, e.getMessage()));
        }
    }

    @GetMapping("/jobs")
    public ResponseEntity<List<Map<String, Object>>> listJobs(@RequestParam Long projectId,
                                                              @RequestParam(defaultValue = "3") int limit) {
        return ResponseEntity.ok(entryPatrolJobService.recentJobs(projectId, limit));
    }

    /** 巡检队列活性（全局口径，无 projectId）：运维监控任务页 KPI 消费。 */
    @GetMapping("/queue-metrics")
    public ResponseEntity<Map<String, Object>> queueMetrics() {
        return ResponseEntity.ok(entryPatrolJobService.queueMetrics());
    }

    /**
     * TODO-228 / W4-2（INV-P9）：续跑因供应商配额耗尽暂停的批次——新建作业接续，原批次已有终态结论
     * 的入口不重审。错误体带稳定原因码：JOB_NOT_FOUND（404）/ JOB_NOT_PAUSABLE、JOB_ALREADY_RESUMED（409）。
     */
    @PostMapping("/jobs/{jobId}/resume")
    public ResponseEntity<Map<String, Object>> resume(@PathVariable Long jobId) {
        Map<String, Object> body = new java.util.HashMap<String, Object>();
        try {
            EntryPatrolJobService.PatrolJobStartResult result = entryPatrolJobService.resume(jobId);
            body.put("jobId", result.getJobId());
            body.put("chatSessionId", result.getChatSessionId() != null ? result.getChatSessionId() : "");
            body.put("resumedFromJobId", jobId);
            return ResponseEntity.ok(body);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(404).body(reasonBody("JOB_NOT_FOUND", e.getMessage()));
        } catch (IllegalStateException e) {
            String message = e.getMessage() != null ? e.getMessage() : "JOB_NOT_PAUSABLE";
            String reasonCode = message.split(":", 2)[0].trim();
            return ResponseEntity.status(409).body(reasonBody(reasonCode, message));
        }
    }

    /**
     * 采信某条巡检结果的 Agent 论证：结论按「存在漏洞」落处置（已确认）。
     * 有关联台账时走台账处置并写流水（备注「入口巡检：采信 Agent 论证」，操作人取当前登录用户），
     * 只有快照行时更新快照行状态。返回 {findingId, snapshotId, status}；findingId 为 null 表示没有台账。
     * 状态码：结果不存在 404；结论不是 confirmed / review 时 409（响应体写明原因）；权限不足 403。
     *
     * <p>权限：与台账处置写端点同一权限键。待合并到 findingAuthz 开关
     * （{@code @findingAuthz.canUpdate()} + {@code finding.server-authorization-enabled}，台账域提供），
     * 合并前先在这里做方法级校验。</p>
     */
    @PostMapping("/results/{resultId}/adopt")
    @PreAuthorize("@findingAuthz.canUpdate()")
    public ResponseEntity<?> adoptResult(@PathVariable Long resultId) {
        try {
            return ResponseEntity.ok(entryPatrolTriageService.adopt(resultId, currentUser()));
        } catch (com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolTriageService.EntryPatrolTriageException e) {
            return triageFailure(e);
        } catch (Exception e) {
            log.error("采信巡检论证失败 resultId={}：{}", resultId, e.getMessage(), e);
            return ResponseEntity.status(com.codeaudit.common.error.ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(com.codeaudit.common.error.ErrorResponses.toHttpBody(
                            com.codeaudit.common.error.ErrorCode.INTERNAL_ERROR, "采信失败: " + e.getMessage(), null));
        }
    }

    /**
     * 驳回某条巡检结果的 Agent 论证：结论按「不是漏洞」落处置（误报），请求体 {reason} 必填（≤500 字）。
     * 有关联台账时走台账处置并写流水（备注「入口巡检：驳回，原因：…」），只有快照行时更新快照行状态。
     * 返回 {findingId, snapshotId, status}。状态码：原因缺失或超长 400；结果不存在 404；
     * 结论不是 confirmed / review 时 409（响应体写明原因）；权限不足 403。权限同 {@link #adoptResult}。
     */
    @PostMapping("/results/{resultId}/reject")
    @PreAuthorize("@findingAuthz.canUpdate()")
    public ResponseEntity<?> rejectResult(@PathVariable Long resultId,
                                          @RequestBody(required = false) Map<String, String> body) {
        try {
            String reason = body == null ? null : body.get("reason");
            return ResponseEntity.ok(entryPatrolTriageService.reject(resultId, reason, currentUser()));
        } catch (com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolTriageService.EntryPatrolTriageException e) {
            return triageFailure(e);
        } catch (Exception e) {
            log.error("驳回巡检论证失败 resultId={}：{}", resultId, e.getMessage(), e);
            return ResponseEntity.status(com.codeaudit.common.error.ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(com.codeaudit.common.error.ErrorResponses.toHttpBody(
                            com.codeaudit.common.error.ErrorCode.INTERNAL_ERROR, "驳回失败: " + e.getMessage(), null));
        }
    }

    /** 处置失败按状态码落成响应体：409 沿用本控制器的 {code, message}（稳定原因码 + 原因），其余走统一错误体。 */
    private static ResponseEntity<Map<String, Object>> triageFailure(
            com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolTriageService.EntryPatrolTriageException e) {
        if (e.getStatus() == 409) {
            return ResponseEntity.status(409).body(reasonBody(e.getCode(), e.getMessage()));
        }
        com.codeaudit.common.error.ErrorCode code;
        if (e.getStatus() == 404) {
            code = com.codeaudit.common.error.ErrorCode.NOT_FOUND;
        } else if (e.getStatus() == 403) {
            code = com.codeaudit.common.error.ErrorCode.FORBIDDEN;
        } else if (e.getStatus() == 400) {
            code = com.codeaudit.common.error.ErrorCode.BAD_REQUEST;
        } else {
            code = com.codeaudit.common.error.ErrorCode.INTERNAL_ERROR;
        }
        return ResponseEntity.status(e.getStatus())
                .body(com.codeaudit.common.error.ErrorResponses.toHttpBody(code, e.getMessage(), null));
    }

    private static String currentUser() {
        org.springframework.security.core.Authentication authentication =
                org.springframework.security.core.context.SecurityContextHolder.getContext().getAuthentication();
        return authentication == null ? null : authentication.getName();
    }

    private static Map<String, Object> reasonBody(String code, String message) {
        Map<String, Object> body = new java.util.HashMap<String, Object>();
        body.put("code", code);
        body.put("message", message);
        return body;
    }

    @PostMapping("/jobs/{jobId}/cancel")
    public ResponseEntity<?> cancel(@PathVariable Long jobId) {
        boolean ok = entryPatrolJobService.requestCancel(jobId);
        if (!ok) {
            return ResponseEntity.status(404).body(ErrorResponses.of(
                    com.codeaudit.common.error.ErrorCode.NOT_FOUND, "job not found: " + jobId));
        }
        Map<String, Object> body = new java.util.HashMap<String, Object>();
        body.put("cancelled", true);
        return ResponseEntity.ok(body);
    }

    @GetMapping("/entries")
    public ResponseEntity<List<com.codeaudit.code_audit_backend.scan.inventory.EntryRecord>> entries(
            @RequestParam Long projectId) {
        return ResponseEntity.ok(entryPatrolJobService.listEntries(projectId));
    }

    /** PR-H1：批次逐入口结果全集（覆盖视图：漏斗/入口表/论证卡/同形态聚类数据源）。 */
    @GetMapping("/jobs/{jobId}/results")
    public ResponseEntity<?> jobResults(@PathVariable Long jobId,
                                       @RequestParam(defaultValue = "v1") String view,
                                       @RequestParam(defaultValue = "0") int page,
                                       @RequestParam(defaultValue = "20") int size) {
        if ("v2".equals(view)) return ResponseEntity.ok(v2Views.results(jobId, page, size));
        if (!"v1".equals(view)) throw new org.springframework.web.server.ResponseStatusException(
                org.springframework.http.HttpStatus.BAD_REQUEST, "UNSUPPORTED_VIEW_VERSION");
        try {
            return ResponseEntity.ok(enrichWithDispositionStatus(entryPatrolJobService.getJobResults(jobId)));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(404).body(ErrorResponses.of(
                    com.codeaudit.common.error.ErrorCode.NOT_FOUND, e.getMessage()));
        }
    }

    /**
     * 评审 P0-2：v1 结果行补 dispositionStatus（关联快照的当前处置状态）。
     * 字段注入的 triage 服务在单元测试环境可能为 null——降级为不补充，保持既有测试兼容。
     */
    @SuppressWarnings("unchecked")
    private Object enrichWithDispositionStatus(Object body) {
        if (entryPatrolTriageService == null || !(body instanceof Map)) {
            return body;
        }
        Object results = ((Map<String, Object>) body).get("results");
        if (results instanceof List) {
            entryPatrolTriageService.enrichDispositionStatus((List<Map<String, Object>>) results);
        }
        return body;
    }

    /** PR-H1：项目最新批次结果（覆盖视图无 jobId 直达时的兜底）。 */
    @GetMapping("/results")
    public ResponseEntity<?> latestResults(@RequestParam Long projectId,
                                           @RequestParam(required = false) String file,
                                           @RequestParam(required = false) String method) {
        // 跨页反查：file+method 前缀匹配逻辑键取单行（扫描漏洞页 LLM 行论证卡）
        if (file != null && !file.trim().isEmpty() && method != null && !method.trim().isEmpty()) {
            Map<String, Object> row = entryPatrolJobService.findResult(projectId, file, method);
            return row != null ? ResponseEntity.ok(row)
                    : ResponseEntity.status(404).body(ErrorResponses.of(
                            com.codeaudit.common.error.ErrorCode.NOT_FOUND,
                            "无巡检结果: " + file + "#" + method));
        }
        return ResponseEntity.ok(enrichWithDispositionStatus(entryPatrolJobService.getLatestResults(projectId)));
    }
}
