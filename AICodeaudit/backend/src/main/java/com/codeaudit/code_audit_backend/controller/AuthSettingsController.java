package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.AuthSettingsDTO;
import com.codeaudit.code_audit_backend.dto.AuthSettingsUpdateDTO;
import com.codeaudit.code_audit_backend.service.AuthSettingsService;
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
@RequestMapping("/api/system/auth")
@RequiredArgsConstructor
public class AuthSettingsController {

    private final AuthSettingsService authSettingsService;

    @GetMapping("/settings")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<AuthSettingsDTO> getSettings() {
        return ResponseEntity.ok(authSettingsService.getSettings());
    }

    @PutMapping("/settings")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<?> updateSettings(@RequestBody AuthSettingsUpdateDTO update) {
        try {
            Integer minutes = update != null ? update.getTokenExpirationMinutes() : null;
            return ResponseEntity.ok(authSettingsService.updateTokenExpirationMinutes(minutes));
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, ex.getMessage(), null));
        }
    }

    @PostMapping("/settings/reset")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<AuthSettingsDTO> resetToDefault() {
        return ResponseEntity.ok(authSettingsService.resetToDefault());
    }
}
