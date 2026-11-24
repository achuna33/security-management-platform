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

    @PostMapping("/jobs")
    public ResponseEntity<?> startJob(@RequestParam Long projectId,
                                      @RequestParam(required = false) Integer concurrency,
                                      @RequestParam(required = false) Integer priorityFloor,
                                      @RequestParam(required = false) Integer maxEntries,
                                      @RequestParam(required = false, defaultValue = "false") boolean full) {
        try {
            // full=true：全量重巡（TODO-229 / W5——忽略增量跳过，已终态且指纹未变的入口也重审）
            EntryPatrolJobService.PatrolJobStartResult result = full
                    ? entryPatrolJobService.createAndStart(projectId, concurrency, priorityFloor, maxEntries, true)
                    : entryPatrolJobService.createAndStart(projectId, concurrency, priorityFloor, maxEntries);
            Map<String, Object> body = new java.util.HashMap<String, Object>();
            body.put("jobId", result.getJobId());
            body.put("chatSessionId", result.getChatSessionId() != null ? result.getChatSessionId() : "");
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
            return ResponseEntity.ok(entryPatrolJobService.getJobResults(jobId));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(404).body(ErrorResponses.of(
                    com.codeaudit.common.error.ErrorCode.NOT_FOUND, e.getMessage()));
        }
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
        return ResponseEntity.ok(entryPatrolJobService.getLatestResults(projectId));
    }
}
