package com.codeaudit.code_audit_backend.integration.vulnops;

import com.codeaudit.code_audit_backend.integration.vulnops.dto.SystemMappingDto;
import com.codeaudit.code_audit_backend.integration.vulnops.dto.SystemMappingSuggestionDto;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/integrations/vuln-ops/system-mappings")
public class SystemMappingController {

    private final VulnOpsSystemSyncService syncService;

    public SystemMappingController(VulnOpsSystemSyncService syncService) {
        this.syncService = syncService;
    }

    @GetMapping("/status")
    public ResponseEntity<Map<String, Object>> status() {
        Map<String, Object> body = new HashMap<>();
        body.put("configured", syncService.isConfigured());
        return ResponseEntity.ok(body);
    }

    @GetMapping
    public ResponseEntity<Map<String, Object>> listMappings(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        PageRequest pageable = PageRequest.of(page, size, Sort.by("id").ascending());
        Page<SystemMappingDto> result = syncService.listMappings(pageable);

        Map<String, Object> body = new HashMap<>();
        body.put("content", result.getContent());
        body.put("totalElements", result.getTotalElements());
        body.put("totalPages", result.getTotalPages());
        body.put("currentPage", result.getNumber());
        body.put("size", result.getSize());
        return ResponseEntity.ok(body);
    }

    @GetMapping("/suggestions")
    public ResponseEntity<List<SystemMappingSuggestionDto>> previewSuggestions() {
        return ResponseEntity.ok(syncService.previewSuggestions());
    }

    @GetMapping("/by-sast-system/{sastSystemId}")
    public ResponseEntity<?> getBySastSystem(@PathVariable Long sastSystemId) {
        return syncService.getMappingBySastSystemId(sastSystemId)
                .<ResponseEntity<?>>map(ResponseEntity::ok)
                .orElse(ResponseEntity.notFound().build());
    }

    @PostMapping("/{sastSystemId}/sync")
    public ResponseEntity<?> syncOne(@PathVariable Long sastSystemId) {
        try {
            return ResponseEntity.ok(syncService.syncSystem(sastSystemId));
        } catch (IllegalStateException ex) {
            return ResponseEntity.status(ErrorCode.BAD_GATEWAY.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_GATEWAY, ex.getMessage(), null));
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, ex.getMessage(), null));
        }
    }

    @PostMapping("/sync-all")
    public ResponseEntity<?> syncAll() {
        try {
            return ResponseEntity.ok(syncService.syncAll());
        } catch (IllegalStateException ex) {
            return ResponseEntity.status(ErrorCode.BAD_GATEWAY.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_GATEWAY, ex.getMessage(), null));
        }
    }

    @PostMapping("/{sastSystemId}/confirm")
    public ResponseEntity<?> confirmMapping(
            @PathVariable Long sastSystemId,
            @RequestBody ConfirmMappingRequest request) {
        try {
            SystemMappingDto result = syncService.confirmMapping(
                    sastSystemId,
                    request.getVulnOpsSystemId(),
                    request.isSyncNow());
            return ResponseEntity.ok(result);
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, ex.getMessage(), null));
        } catch (IllegalStateException ex) {
            return ResponseEntity.status(ErrorCode.BAD_GATEWAY.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_GATEWAY, ex.getMessage(), null));
        }
    }

    @PatchMapping("/{sastSystemId}/sync-enabled")
    public ResponseEntity<?> updateSyncEnabled(
            @PathVariable Long sastSystemId,
            @RequestBody SyncEnabledRequest request) {
        try {
            return ResponseEntity.ok(syncService.updateSyncEnabled(sastSystemId, request.isSyncEnabled()));
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, ex.getMessage(), null));
        }
    }

    public static class ConfirmMappingRequest {
        private Long vulnOpsSystemId;
        private boolean syncNow = true;

        public Long getVulnOpsSystemId() {
            return vulnOpsSystemId;
        }

        public void setVulnOpsSystemId(Long vulnOpsSystemId) {
            this.vulnOpsSystemId = vulnOpsSystemId;
        }

        public boolean isSyncNow() {
            return syncNow;
        }

        public void setSyncNow(boolean syncNow) {
            this.syncNow = syncNow;
        }
    }

    public static class SyncEnabledRequest {
        private boolean syncEnabled = true;

        public boolean isSyncEnabled() {
            return syncEnabled;
        }

        public void setSyncEnabled(boolean syncEnabled) {
            this.syncEnabled = syncEnabled;
        }
    }
}
