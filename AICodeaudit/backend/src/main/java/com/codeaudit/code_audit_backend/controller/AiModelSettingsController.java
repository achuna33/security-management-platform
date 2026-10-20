package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;

import com.codeaudit.code_audit_backend.dto.AiModelSettingsDTO;
import com.codeaudit.code_audit_backend.dto.AiModelSettingsUpdateDTO;
import com.codeaudit.code_audit_backend.service.AiModelSettingsService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * 系统设置 - AI 模型配置（API Key / Endpoint 双写共享键，NativeAgent 直连）。
 * Dify Console 相关端点已下线。
 */
@RestController
@RequestMapping("/api/system/ai-model")
@RequiredArgsConstructor
public class AiModelSettingsController {

    private final AiModelSettingsService settingsService;

    @GetMapping("/settings")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<AiModelSettingsDTO> getSettings() {
        return ResponseEntity.ok(settingsService.getSettings());
    }

    @PutMapping("/settings")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<?> updateSettings(@RequestBody AiModelSettingsUpdateDTO update) {
        try {
            return ResponseEntity.ok(settingsService.updateSettings(update));
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.badRequest().body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, ex.getMessage(), null));
        }
    }

    @PostMapping("/settings/test")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<Map<String, Object>> testConnection() {
        return ResponseEntity.ok(settingsService.testConnection());
    }

    @GetMapping("/models")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<List<Map<String, String>>> listModels(
            @RequestParam(defaultValue = "llm") String type) {
        return ResponseEntity.ok(settingsService.listAvailableModels(type));
    }
}
