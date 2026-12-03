package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.finding.FindingLifecycleReconcileService;
import com.codeaudit.code_audit_backend.finding.FindingLifecycleReconcileService.ReconcileReport;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 漏洞台账存量巡检与纠正接口（TODO-235）。
 *
 * <p>列出「最新正式扫描仍在报出、台账却停在疑似已修复」的条目。缺省只预演：不带
 * {@code dryRun=false} 只返回报告，不写库。权限：{@code /api/system/**} 在 URL 层只要求登录，
 * 本接口可能改库，靠方法级注解限定超级管理员。</p>
 */
@RestController
@RequestMapping("/api/system/findings")
@RequiredArgsConstructor
@Slf4j
public class FindingLifecycleReconcileController {

    static final String AUDIT_EVENT = "FINDING_LIFECYCLE_RECONCILE";

    private final FindingLifecycleReconcileService reconcileService;
    private final AiAuditLogService aiAuditLogService;

    @PostMapping("/lifecycle-reconcile")
    @PreAuthorize("hasAuthority('ROLE_SUPER_ADMIN')")
    public ResponseEntity<ReconcileReport> reconcile(@RequestParam Long projectId,
                                                     @RequestParam(defaultValue = "true") boolean dryRun) {
        ReconcileReport report = reconcileService.reconcile(projectId, dryRun);
        recordAudit(projectId, report);
        return ResponseEntity.ok(report);
    }

    /** 审计留痕：改库的管理操作必须能追到谁、对哪个项目、预演还是实做、结果如何。失败不阻断接口。 */
    private void recordAudit(Long projectId, ReconcileReport report) {
        try {
            AiAuditLogRecord record = AiAuditLogRecord.of(AUDIT_EVENT, "STATUS_SUCCESS")
                    .operator(LogUtils.resolveUsername())
                    .projectId(projectId)
                    .detail("dryRun", Boolean.valueOf(report.isDryRun()))
                    .detail("latestTaskId", report.getLatestTaskId())
                    .detail("pendingCandidates", Integer.valueOf(report.getPendingCandidates()))
                    .detail("suspicious", Integer.valueOf(report.getSuspicious().size()))
                    .detail("withdrawn", Integer.valueOf(report.getWithdrawn()));
            aiAuditLogService.record(record);
        } catch (Exception e) {
            log.warn("[LifecycleReconcile] 审计日志记录失败（不阻断）projectId={} reason={}",
                    projectId, e.getMessage());
        }
    }
}
