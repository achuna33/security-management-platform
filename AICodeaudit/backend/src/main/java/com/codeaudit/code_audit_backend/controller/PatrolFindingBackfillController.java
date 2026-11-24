package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.audit.patrol.PatrolFindingBackfillService;
import com.codeaudit.code_audit_backend.audit.patrol.PatrolFindingBackfillService.BackfillReport;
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
 * 孤儿巡检台账回填管理接口（TODO-226 / W0-4）。
 *
 * <p>缺省只预演：不带 {@code dryRun=false} 只返回将重建/未解析的清单，不写库。
 * 权限：{@code /api/system/**} 在 URL 层只要求登录，本接口改库，靠方法级注解限定超级管理员。</p>
 */
@RestController
@RequestMapping("/api/system/findings")
@RequiredArgsConstructor
@Slf4j
public class PatrolFindingBackfillController {

    static final String AUDIT_EVENT = "PATROL_LEDGER_BACKFILL";

    private final PatrolFindingBackfillService backfillService;
    private final AiAuditLogService aiAuditLogService;

    @PostMapping("/patrol-backfill")
    @PreAuthorize("hasAuthority('ROLE_SUPER_ADMIN')")
    public ResponseEntity<BackfillReport> backfill(@RequestParam Long projectId,
                                                   @RequestParam(defaultValue = "true") boolean dryRun) {
        BackfillReport report = backfillService.backfill(projectId, dryRun);
        recordAudit(projectId, report);
        return ResponseEntity.ok(report);
    }

    /** 审计留痕：改库的管理操作必须能追到谁、对哪个项目、预演还是实做、结果如何。失败不阻断接口。 */
    private void recordAudit(Long projectId, BackfillReport report) {
        try {
            AiAuditLogRecord record = AiAuditLogRecord.of(AUDIT_EVENT, "STATUS_SUCCESS")
                    .operator(LogUtils.resolveUsername())
                    .projectId(projectId)
                    .detail("dryRun", Boolean.valueOf(report.isDryRun()))
                    .detail("ledgerRows", Integer.valueOf(report.getLedgerRows()))
                    .detail("orphans", Integer.valueOf(report.getOrphans()))
                    .detail("created", Integer.valueOf(report.getCreated().size()))
                    .detail("unresolved", Integer.valueOf(report.getUnresolved().size()));
            aiAuditLogService.record(record);
        } catch (Exception e) {
            log.warn("[PatrolBackfill] 审计日志记录失败（不阻断）projectId={} reason={}", projectId, e.getMessage());
        }
    }
}
