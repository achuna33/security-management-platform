package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.SecurityAgentModelSettingsDTO;
import com.codeaudit.code_audit_backend.dto.SecurityAgentModelSettingsUpdateDTO;
import com.codeaudit.code_audit_backend.dto.SecurityAgentReviewerConfigStatusDTO;
import com.codeaudit.code_audit_backend.service.SecurityAgentModelSettingsService;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/system/security-agent-model")
@RequiredArgsConstructor
@PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:system:security-agent-model:manage')")
public class SecurityAgentModelSettingsController {

    private final SecurityAgentModelSettingsService settingsService;

    @GetMapping("/settings")
    public ResponseEntity<SecurityAgentModelSettingsDTO> getSettings() {
        return ResponseEntity.ok(settingsService.getSettings());
    }

    @PutMapping("/settings")
    public ResponseEntity<SecurityAgentModelSettingsDTO> updateSettings(
            @RequestBody SecurityAgentModelSettingsUpdateDTO update) {
        SecurityAgentModelSettingsDTO result = settingsService.updateSettings(update);
        LogUtils.logAudit(
                "SECURITY_AGENT_MODEL_CONFIG_UPDATE",
                "provider=" + result.getProvider()
                        + " model=" + result.getModelName()
                        + " enabled=" + result.isModelEnabled()
                        + " apiKeyUpdated=" + StringUtils.hasText(update.getApiKey())
                        + " apiKeyCleared=" + Boolean.TRUE.equals(update.getClearApiKey()));
        return ResponseEntity.ok(result);
    }

    @PostMapping("/settings/test")
    public ResponseEntity<Map<String, Object>> test(
            @RequestBody(required = false) SecurityAgentModelSettingsUpdateDTO update) {
        Map<String, Object> result = settingsService.test(update);
        LogUtils.logAudit(
                "SECURITY_AGENT_MODEL_CONNECTION_TEST",
                "success=" + Boolean.TRUE.equals(result.get("success")));
        return ResponseEntity.ok(result);
    }

    @PostMapping("/settings/sync")
    public ResponseEntity<SecurityAgentReviewerConfigStatusDTO> sync() {
        SecurityAgentReviewerConfigStatusDTO result = settingsService.sync();
        LogUtils.logAudit("SECURITY_AGENT_MODEL_CONFIG_SYNC", "state=" + result.getState());
        return ResponseEntity.ok(result);
    }

    @GetMapping("/models")
    public ResponseEntity<List<Map<String, String>>> models() {
        return ResponseEntity.ok(settingsService.listModels());
    }
}
