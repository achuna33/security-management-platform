package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.NexusConnectionTestRequest;
import com.codeaudit.code_audit_backend.dto.NexusConnectionTestResult;
import com.codeaudit.code_audit_backend.dto.ScaSettingsDTO;
import com.codeaudit.code_audit_backend.dto.ScaSettingsUpdateDTO;
import com.codeaudit.code_audit_backend.service.ScaSettingsService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/system/sca")
@RequiredArgsConstructor
public class ScaSettingsController {

    private final ScaSettingsService scaSettingsService;

    @GetMapping("/settings")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<ScaSettingsDTO> getSettings() {
        return ResponseEntity.ok(scaSettingsService.getSettings());
    }

    @GetMapping("/settings/defaults")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<ScaSettingsDTO> getRecommendedDefaults() {
        return ResponseEntity.ok(scaSettingsService.getRecommendedDefaults());
    }

    @PostMapping("/settings/reset")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<ScaSettingsDTO> resetToDefaults() {
        return ResponseEntity.ok(scaSettingsService.resetToRecommendedDefaults());
    }

    @PutMapping("/settings")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<?> updateSettings(@RequestBody ScaSettingsUpdateDTO update) {
        try {
            return ResponseEntity.ok(scaSettingsService.updateSettings(update));
        } catch (IllegalArgumentException ex) {
            Map<String, Object> body = new HashMap<String, Object>();
            body.put("error", ex.getMessage());
            return ResponseEntity.badRequest().body(body);
        }
    }

    @PostMapping("/nexus/test")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<NexusConnectionTestResult> testNexus(@RequestBody NexusConnectionTestRequest request) {
        return ResponseEntity.ok(scaSettingsService.testNexusConnection(request));
    }
}
