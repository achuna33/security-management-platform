package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.LicenseStatusDTO;
import com.codeaudit.code_audit_backend.license.LicenseBootstrapRateLimiter;
import com.codeaudit.code_audit_backend.license.LicenseService;
import com.codeaudit.code_audit_backend.license.LicenseVerifyResult;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import javax.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/license")
public class LicenseController {

    private final LicenseService licenseService;
    private final LicenseBootstrapRateLimiter rateLimiter;

    public LicenseController(LicenseService licenseService,
                             LicenseBootstrapRateLimiter rateLimiter) {
        this.licenseService = licenseService;
        this.rateLimiter = rateLimiter;
    }

    @GetMapping("/status")
    public ResponseEntity<LicenseStatusDTO> status() {
        return ResponseEntity.ok(licenseService.getStatus());
    }

    @GetMapping("/current")
    public ResponseEntity<LicenseStatusDTO> current() {
        if (!licenseService.isCurrentlyValid()) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body(licenseService.getStatus());
        }
        return ResponseEntity.ok(licenseService.getStatus());
    }

    @PostMapping("/upload")
    public ResponseEntity<?> upload(@RequestParam("file") MultipartFile file,
                                    HttpServletRequest request) {
        boolean bootstrapMode = !licenseService.isCurrentlyValid();
        if (!bootstrapMode && !isSuperAdmin()) {
            return forbidden("需要超级管理员权限");
        }
        if (bootstrapMode) {
            String clientKey = request.getRemoteAddr() != null ? request.getRemoteAddr() : "unknown";
            if (!rateLimiter.tryAcquire(clientKey)) {
                return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).body(errorBody("RATE_LIMITED", "上传过于频繁"));
            }
        }

        try {
            String raw = new String(file.getBytes(), StandardCharsets.UTF_8);
            String uploadedBy = bootstrapMode ? "bootstrap" : currentUsername();
            LicenseVerifyResult result = licenseService.installLicense(raw, uploadedBy);
            if (!result.isValid()) {
                Map<String, Object> body = errorBody(
                        result.getReason() != null ? result.getReason().name() : "INVALID",
                        result.getMessage());
                return ResponseEntity.badRequest().body(body);
            }
            Map<String, Object> ok = new HashMap<String, Object>();
            ok.put("success", true);
            ok.put("status", licenseService.getStatus());
            return ResponseEntity.ok(ok);
        } catch (Exception e) {
            return ResponseEntity.badRequest().body(errorBody("MALFORMED", e.getMessage()));
        }
    }

    @DeleteMapping("/current")
    public ResponseEntity<?> revoke() {
        if (!isSuperAdmin()) {
            return forbidden("需要超级管理员权限");
        }
        licenseService.revokeCurrent();
        return ResponseEntity.ok(licenseService.getStatus());
    }

    private boolean isSuperAdmin() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || auth.getAuthorities() == null) {
            return false;
        }
        for (GrantedAuthority a : auth.getAuthorities()) {
            if ("ROLE_SUPER_ADMIN".equals(a.getAuthority())) {
                return true;
            }
        }
        return false;
    }

    private String currentUsername() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return auth != null ? auth.getName() : "unknown";
    }

    private ResponseEntity<Map<String, Object>> forbidden(String message) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(errorBody("FORBIDDEN", message));
    }

    private Map<String, Object> errorBody(String error, String message) {
        Map<String, Object> body = new HashMap<String, Object>();
        body.put("error", error);
        body.put("message", message);
        return body;
    }
}
