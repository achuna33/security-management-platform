package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.AiProviderEntryDTO;
import com.codeaudit.code_audit_backend.dto.AiProviderEntryUpsertDTO;
import com.codeaudit.code_audit_backend.dto.AiProviderTestDraftDTO;
import com.codeaudit.code_audit_backend.dto.AiPurposeBindingDTO;
import com.codeaudit.code_audit_backend.dto.AiPurposeBindingUpsertDTO;
import com.codeaudit.code_audit_backend.service.aiprovider.AiProviderRegistryService;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 模型注册表 + 用途绑定 API（§3.3）：ADMIN/SUPER_ADMIN 专属；
 * 密钥默认仅回显脱敏摘要，明文查看仅 SUPER_ADMIN 且审计留痕，测试连接服务端发起。
 */
@RestController
@RequestMapping("/api/system/ai-providers")
@RequiredArgsConstructor
@PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
public class AiProviderRegistryController {

    private final AiProviderRegistryService registryService;

    // -------------------- 条目 --------------------

    @GetMapping
    public ResponseEntity<List<AiProviderEntryDTO>> listEntries() {
        return ResponseEntity.ok(registryService.listEntries());
    }

    @PostMapping
    public ResponseEntity<AiProviderEntryDTO> createEntry(@RequestBody AiProviderEntryUpsertDTO upsert) {
        return ResponseEntity.ok(registryService.createEntry(upsert));
    }

    @PutMapping("/{id}")
    public ResponseEntity<AiProviderEntryDTO> updateEntry(
            @PathVariable Long id, @RequestBody AiProviderEntryUpsertDTO upsert) {
        return ResponseEntity.ok(registryService.updateEntry(id, upsert));
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Map<String, Object>> deleteEntry(@PathVariable Long id) {
        registryService.deleteEntry(id);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("success", true);
        return ResponseEntity.ok(result);
    }

    @PostMapping("/{id}/test")
    public ResponseEntity<Map<String, Object>> testEntry(
            @PathVariable Long id,
            @RequestParam(required = false) String model) {
        return ResponseEntity.ok(registryService.testEntry(id, model));
    }

    /** 明文查看已存密钥：仅 SUPER_ADMIN，每次查看写审计日志（AI_PROVIDER_KEY_REVEAL）。 */
    @GetMapping("/{id}/key")
    @PreAuthorize("hasAuthority('ROLE_SUPER_ADMIN')")
    public ResponseEntity<Map<String, Object>> revealApiKey(@PathVariable Long id) {
        return ResponseEntity.ok(registryService.revealApiKey(id));
    }

    /** 配置草稿试连：不落库，供新建/编辑弹窗内「测试连接」使用。 */
    @PostMapping("/test-draft")
    public ResponseEntity<Map<String, Object>> testDraft(@RequestBody AiProviderTestDraftDTO draft) {
        return ResponseEntity.ok(registryService.testDraft(draft));
    }

    /** 配置草稿拉取模型列表：不落库，供弹窗内「获取列表」填充模型下拉。 */
    @PostMapping("/draft-models")
    public ResponseEntity<Map<String, Object>> listDraftModels(@RequestBody AiProviderTestDraftDTO draft) {
        return ResponseEntity.ok(registryService.listDraftModels(draft));
    }

    /** 按已存条目拉取模型列表：供「AI 配置总览」用途绑定弹窗填充模型下拉。 */
    @GetMapping("/{id}/models")
    public ResponseEntity<Map<String, Object>> listEntryModels(@PathVariable Long id) {
        return ResponseEntity.ok(registryService.listEntryModels(id));
    }

    // -------------------- 用途绑定 --------------------

    @GetMapping("/purpose-bindings")
    public ResponseEntity<List<AiPurposeBindingDTO>> listBindings() {
        return ResponseEntity.ok(registryService.listBindings());
    }

    @PutMapping("/purpose-bindings/{purpose}")
    public ResponseEntity<AiPurposeBindingDTO> updateBinding(
            @PathVariable String purpose, @RequestBody AiPurposeBindingUpsertDTO upsert) {
        AiPurposeBindingDTO result = registryService.updateBinding(purpose, upsert);
        LogUtils.logAudit("AI_PURPOSE_BINDING_API_UPDATE",
                "purpose=" + purpose + " entryId=" + result.getEntryId() + " model=" + result.getModelName());
        return ResponseEntity.ok(result);
    }

    @DeleteMapping("/purpose-bindings/{purpose}")
    public ResponseEntity<AiPurposeBindingDTO> clearBinding(@PathVariable String purpose) {
        return ResponseEntity.ok(registryService.clearBinding(purpose));
    }
}
