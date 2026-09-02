package com.audit.controller;

import com.audit.service.AuthorizationDiagnosticsService;
import com.audit.util.ActionPermissions;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/authorization/diagnostics")
@PreAuthorize(ActionPermissions.CAN_MANAGE_ROLES)
public class AuthorizationDiagnosticsController {
    private final AuthorizationDiagnosticsService diagnosticsService;

    public AuthorizationDiagnosticsController(AuthorizationDiagnosticsService diagnosticsService) {
        this.diagnosticsService = diagnosticsService;
    }

    @GetMapping
    public ResponseEntity<Map<String, Object>> diagnose(
            @RequestParam Long userId,
            @RequestParam(required = false) String permissionCode,
            @RequestParam(required = false) Long vulnerabilityId) {
        return ResponseEntity.ok(diagnosticsService.diagnose(userId, permissionCode, vulnerabilityId));
    }
}
