package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.service.ChainFusionDiagnosticsService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * 链融合诊断端点（TODO-153/PR-E，G5）：排障不靠猜——mode/链覆盖/判定覆盖/落库分支计数/
 * 对拍事件聚合一站可查。
 * <p>
 * 鉴权：方法级 {@code @PreAuthorize}（项目已启用 @EnableGlobalMethodSecurity(prePostEnabled)，
 * 与近期限权整改口径一致——不照抄无注解的 AuditChainViewController 风格）。
 */
@RestController
@RequestMapping("/api/ai-audit/chain-fusion")
@RequiredArgsConstructor
public class ChainFusionDiagnosticsController {

    private final ChainFusionDiagnosticsService diagnosticsService;

    /** 链融合诊断（projectId 可空=全局口径；无数据返回零值不抛）。 */
    @GetMapping("/diagnostics")
    @PreAuthorize("hasAnyRole('ADMIN','SUPER_ADMIN')")
    public ResponseEntity<Map<String, Object>> diagnostics(
            @RequestParam(value = "projectId", required = false) Long projectId) {
        return ResponseEntity.ok(diagnosticsService.diagnostics(projectId));
    }
}
