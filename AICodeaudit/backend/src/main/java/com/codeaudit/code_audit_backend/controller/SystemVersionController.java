package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.SystemVersionDTO;
import com.codeaudit.code_audit_backend.service.SystemVersionService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 「关于」页的版本信息。与 /api/license/current 同页，口径一致：登录即可读。
 */
@RestController
@RequestMapping("/api/system/version")
@RequiredArgsConstructor
public class SystemVersionController {

    private final SystemVersionService systemVersionService;

    @GetMapping
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<SystemVersionDTO> version() {
        return ResponseEntity.ok(systemVersionService.resolve());
    }
}
