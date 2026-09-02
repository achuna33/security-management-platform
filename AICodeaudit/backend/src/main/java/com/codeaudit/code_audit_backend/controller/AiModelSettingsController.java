package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.AiModelSettingsDTO;
import com.codeaudit.code_audit_backend.dto.AiModelSettingsUpdateDTO;
import com.codeaudit.code_audit_backend.service.AiModelSettingsService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 系统设置 - AI 模型配置（API Key / Endpoint → 同步到 Dify → 拉取可用模型）。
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

    @GetMapping("/settings/console-password")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<Map<String, Object>> getConsolePassword() {
        return ResponseEntity.ok(settingsService.getConsolePasswordForDisplay());
    }

    @PutMapping("/settings")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<?> updateSettings(@RequestBody AiModelSettingsUpdateDTO update) {
        try {
            return ResponseEntity.ok(settingsService.updateSettings(update));
        } catch (IllegalArgumentException ex) {
            Map<String, Object> body = new HashMap<>();
            body.put("error", ex.getMessage());
            body.put("success", false);
            return ResponseEntity.badRequest().body(body);
        }
    }

    @PostMapping("/settings/test")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<Map<String, Object>> testConnection() {
        return ResponseEntity.ok(settingsService.testConnection());
    }

    @PostMapping("/settings/sync-provider")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<Map<String, Object>> syncProvider() {
        return ResponseEntity.ok(settingsService.syncProviderCredentialsToDify());
    }

    @GetMapping("/models")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<List<Map<String, String>>> listModels(
            @RequestParam(defaultValue = "llm") String type) {
        return ResponseEntity.ok(settingsService.listAvailableModels(type));
    }

    @GetMapping("/providers")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<List<Map<String, Object>>> listProviders() {
        return ResponseEntity.ok(settingsService.listProviders());
    }

    @GetMapping("/plugins")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<Map<String, Object>> listPlugins() {
        return ResponseEntity.ok(settingsService.listPlugins());
    }

    @GetMapping("/plugins/tasks")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<Map<String, Object>> listPluginTasks() {
        return ResponseEntity.ok(settingsService.listPluginTasks());
    }

    @PostMapping("/plugins/marketplace")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<?> installMarketplacePlugins(@RequestBody Map<String, Object> body) {
        try {
            Object value = body == null ? null : body.get("pluginUniqueIdentifiers");
            if (!(value instanceof List)) {
                value = body == null ? null : body.get("plugin_unique_identifiers");
            }
            @SuppressWarnings("unchecked")
            List<String> identifiers = value instanceof List ? (List<String>) value : null;
            return ResponseEntity.ok(settingsService.installMarketplacePlugins(identifiers));
        } catch (IllegalArgumentException ex) {
            Map<String, Object> result = new HashMap<>();
            result.put("success", false);
            result.put("error", ex.getMessage());
            return ResponseEntity.badRequest().body(result);
        }
    }

    @PostMapping("/plugins/github")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<?> installGithubPlugin(@RequestBody Map<String, Object> body) {
        try {
            return ResponseEntity.ok(settingsService.installGithubPlugin(body));
        } catch (IllegalArgumentException ex) {
            Map<String, Object> result = new HashMap<>();
            result.put("success", false);
            result.put("error", ex.getMessage());
            return ResponseEntity.badRequest().body(result);
        }
    }

    @PostMapping(value = "/plugins/local", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<?> installLocalPluginPackage(@RequestParam("pkg") MultipartFile pkg) {
        try {
            return ResponseEntity.ok(settingsService.installLocalPluginPackage(pkg));
        } catch (IllegalArgumentException ex) {
            Map<String, Object> result = new HashMap<>();
            result.put("success", false);
            result.put("error", ex.getMessage());
            return ResponseEntity.badRequest().body(result);
        }
    }
}
