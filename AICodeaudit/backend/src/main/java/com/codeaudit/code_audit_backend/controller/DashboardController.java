package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.DashboardStatsDTO;
import com.codeaudit.code_audit_backend.dto.GovernanceDashboardDTO;
import com.codeaudit.code_audit_backend.service.DashboardService;
import com.codeaudit.code_audit_backend.service.governance.GovernanceDashboardService;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@Slf4j
@RestController
@RequestMapping("/api/dashboard")
@RequiredArgsConstructor
public class DashboardController {

    private final DashboardService dashboardService;
    private final GovernanceDashboardService governanceDashboardService;

    /**
     * 平台毛数：{@code vulnerabilities} 表全表口径。行为与字段保持不变（CI 与既有页面在用）；
     * 管理视角请用下面的 {@code /governance}（台账口径）。
     */
    @GetMapping("/stats")
    public ResponseEntity<DashboardStatsDTO> getDashboardStats() {
        DashboardStatsDTO stats = dashboardService.getDashboardStats();
        return ResponseEntity.ok(stats);
    }

    /**
     * 管理视角聚合（台账口径）：高危未关闭、逾期、7 日内到期、较上次新增、扫描不完整的系统数。
     * 两个参数都可省：都不给 = 全部；给了按业务线 / 系统过滤。数据权限与 /stats 一致（登录可读）。
     */
    @GetMapping("/governance")
    public ResponseEntity<?> getGovernance(
            @RequestParam(required = false) Long businessLineId,
            @RequestParam(required = false) Long systemId) {
        try {
            return ResponseEntity.ok(governanceDashboardService.get(businessLineId, systemId));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.NOT_FOUND.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.NOT_FOUND, e.getMessage(), null));
        } catch (Exception e) {
            log.error("管理视角聚合加载失败 businessLineId={} systemId={}", businessLineId, systemId, e);
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, "加载管理视角数据失败: " + e.getMessage(), null));
        }
    }
}
