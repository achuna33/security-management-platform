package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.AiConfigOverviewResponseDTO;
import com.codeaudit.code_audit_backend.service.aiconfig.AiConfigOverviewService;
import com.codeaudit.code_audit_backend.utils.ClientIpUtils;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.servlet.http.HttpServletRequest;

/**
 * Read-only aggregation of AI-audit settings. No create/edit/test-connection.
 */
@RestController
@RequestMapping("/api/system/ai-config")
@RequiredArgsConstructor
public class AiConfigOverviewController {

    private final AiConfigOverviewService overviewService;

    @GetMapping("/overview")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<AiConfigOverviewResponseDTO> overview(HttpServletRequest request) {
        return ResponseEntity.ok(overviewService.getOverview(ClientIpUtils.resolveClientIp(request)));
    }
}
