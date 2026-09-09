package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.CallGraphSettingsDTO;
import com.codeaudit.code_audit_backend.dto.CallGraphSettingsUpdateDTO;
import com.codeaudit.code_audit_backend.service.CallGraphSettingsService;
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

@RestController
@RequestMapping("/api/system/sast")
@RequiredArgsConstructor
public class SastSettingsController {

    private final CallGraphSettingsService callGraphSettingsService;

    @GetMapping("/settings")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<CallGraphSettingsDTO> getSettings() {
        return ResponseEntity.ok(callGraphSettingsService.getSettings());
    }

    @GetMapping("/settings/defaults")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<CallGraphSettingsDTO> getRecommendedDefaults() {
        return ResponseEntity.ok(callGraphSettingsService.getRecommendedDefaults());
    }

    @PostMapping("/settings/reset")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<CallGraphSettingsDTO> resetToDefaults() {
        return ResponseEntity.ok(callGraphSettingsService.resetToRecommendedDefaults());
    }

    @PutMapping("/settings")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<?> updateSettings(@RequestBody CallGraphSettingsUpdateDTO update) {
        try {
            return ResponseEntity.ok(callGraphSettingsService.updateSettings(update));
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, ex.getMessage(), null));
        }
    }
}
