package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.audit.ai.DerivedEntryRepairService;
import com.codeaudit.code_audit_backend.audit.ai.DerivedEntryRepairService.RepairReport;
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
 * 派生链路入口一致性存量修复接口（AVUL-SAST-00022004 复发形态整改 W3）。
 *
 * <p>清点并修复两类错位存量：①入口锚不一致/代表缺失的派生路径行（重置回 pending，
 * 重审各自拿自己的 POC）；②聚合内嵌他行路径的克隆聚合漏洞行（清空回未审）。
 * 缺省只预演：不带 {@code dryRun=false} 只出清单不写库。权限：{@code /api/system/**}
 * 在 URL 层只要求登录，本接口写库，靠方法级注解限定超级管理员。</p>
 */
@RestController
@RequestMapping("/api/system/audit-paths")
@RequiredArgsConstructor
@Slf4j
public class DerivedEntryRepairController {

    static final String AUDIT_EVENT = "DERIVED_ENTRY_REPAIR";

    private final DerivedEntryRepairService repairService;
    private final AiAuditLogService aiAuditLogService;

    @PostMapping("/derived-entry-repair")
    @PreAuthorize("hasAuthority('ROLE_SUPER_ADMIN')")
    public ResponseEntity<RepairReport> derivedEntryRepair(
            @RequestParam Long projectId,
            @RequestParam(defaultValue = "true") boolean dryRun) {
        RepairReport report = repairService.repair(projectId, dryRun);
        recordAudit(projectId, report);
        return ResponseEntity.ok(report);
    }

    /** 审计留痕：改库的管理操作必须能追到谁、对哪个项目、预演还是实做、结果如何。失败不阻断接口。 */
    private void recordAudit(Long projectId, RepairReport report) {
        try {
            AiAuditLogRecord record = AiAuditLogRecord.of(AUDIT_EVENT, "STATUS_SUCCESS")
                    .operator(LogUtils.resolveUsername())
                    .projectId(projectId)
                    .detail("dryRun", Boolean.valueOf(report.isDryRun()))
                    .detail("scannedDerivedPaths", Integer.valueOf(report.getScannedDerivedPaths()))
                    .detail("scannedVulnRows", Integer.valueOf(report.getScannedVulnRows()))
                    .detail("entryMismatchPaths", Integer.valueOf(report.getEntryMismatchPaths().size()))
                    .detail("orphanDerivedPaths", Integer.valueOf(report.getOrphanDerivedPaths().size()))
                    .detail("cloneAggregates", Integer.valueOf(report.getCloneAggregates().size()))
                    .detail("resetPaths", Integer.valueOf(report.getResetPaths()))
                    .detail("clearedAggregates", Integer.valueOf(report.getClearedAggregates()))
                    .detail("truncated", Boolean.valueOf(report.isTruncated()));
            aiAuditLogService.record(record);
        } catch (Exception e) {
            log.warn("[DerivedEntryRepair] 审计日志记录失败（不阻断）projectId={} reason={}",
                    projectId, e.getMessage());
        }
    }
}
