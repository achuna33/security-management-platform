package com.codeaudit.code_audit_backend.integration.vulnops;

import com.codeaudit.code_audit_backend.dto.VulnOpsIntegrationSettingsDTO;
import com.codeaudit.code_audit_backend.dto.VulnOpsIntegrationSettingsUpdateDTO;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/system/vuln-ops")
@RequiredArgsConstructor
public class VulnOpsIntegrationSettingsController {

    private final VulnOpsIntegrationSettingsService settingsService;

    @GetMapping("/settings")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<VulnOpsIntegrationSettingsDTO> getSettings() {
        return ResponseEntity.ok(settingsService.getSettings());
    }

    @PutMapping("/settings")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<?> updateSettings(@RequestBody VulnOpsIntegrationSettingsUpdateDTO update) {
        try {
            return ResponseEntity.ok(settingsService.updateSettings(update));
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, ex.getMessage(), null));
        }
    }

    @PostMapping("/settings/test")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<Map<String, Object>> testConnection() {
        return ResponseEntity.ok(settingsService.testConnection());
    }
}
