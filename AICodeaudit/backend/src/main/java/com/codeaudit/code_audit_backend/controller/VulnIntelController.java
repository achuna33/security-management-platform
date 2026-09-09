package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.VulnIntelStatusDTO;
import com.codeaudit.code_audit_backend.dto.VulnIntelSyncRunDTO;
import com.codeaudit.code_audit_backend.dto.VulnIntelSyncSettingsDTO;
import com.codeaudit.code_audit_backend.dto.VulnIntelSyncSettingsUpdateDTO;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelAdminService;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelSyncRun;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelSyncService;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelSyncSettingsService;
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
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/vuln-intel")
@RequiredArgsConstructor
public class VulnIntelController {

    private final VulnIntelAdminService adminService;
    private final VulnIntelSyncService syncService;
    private final VulnIntelSyncSettingsService syncSettingsService;

    @GetMapping("/status")
    public ResponseEntity<VulnIntelStatusDTO> status() {
        return ResponseEntity.ok(adminService.getStatus());
    }

    @GetMapping("/sync-settings")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<VulnIntelSyncSettingsDTO> syncSettings() {
        return ResponseEntity.ok(syncSettingsService.getSettings());
    }

    @PutMapping("/sync-settings")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<?> updateSyncSettings(@RequestBody VulnIntelSyncSettingsUpdateDTO update) {
        try {
            return ResponseEntity.ok(syncSettingsService.updateSettings(update));
        } catch (IllegalArgumentException ex) {
            return badRequest(ex.getMessage());
        }
    }

    @PostMapping("/sync")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<?> startSync(
            @RequestParam(value = "ecosystem", defaultValue = "all") String ecosystem,
            @RequestParam(value = "force", defaultValue = "false") boolean force) {
        try {
            VulnIntelSyncRun run = syncService.startSyncAsync(ecosystem, force);
            String message = force
                    ? "漏洞库强制全量同步已在后台启动"
                    : "漏洞库同步已在后台启动（远端未变化时将自动跳过下载）";
            return accepted(run, message + "，可离开本页；顶部进度条会显示拉取状态");
        } catch (IllegalStateException ex) {
            return conflict(ex.getMessage());
        } catch (IllegalArgumentException ex) {
            return badRequest(ex.getMessage());
        }
    }

    @PostMapping("/import")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<?> importZip(
            @RequestParam("file") MultipartFile file,
            @RequestParam(value = "ecosystem", defaultValue = "Maven") String ecosystem,
            @RequestParam(value = "replaceExisting", defaultValue = "true") boolean replaceExisting) {
        try {
            VulnIntelSyncRun run = syncService.startImportAsync(file, ecosystem, replaceExisting);
            return accepted(run, "离线 OSV 包导入已启动，请通过 /api/vuln-intel/status 查看进度");
        } catch (IllegalStateException ex) {
            return conflict(ex.getMessage());
        } catch (IllegalArgumentException ex) {
            return badRequest(ex.getMessage());
        }
    }

    @PostMapping("/import-batch")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<?> importBatch(
            @RequestParam("files") List<MultipartFile> files,
            @RequestParam("ecosystems") List<String> ecosystems,
            @RequestParam(value = "replaceExisting", defaultValue = "true") boolean replaceExisting) {
        try {
            VulnIntelSyncRun run = syncService.startBatchImportAsync(files, ecosystems, replaceExisting);
            return accepted(run, "批量离线导入已启动（共 " + files.size() + " 个生态），可在顶部进度条查看状态");
        } catch (IllegalStateException ex) {
            return conflict(ex.getMessage());
        } catch (IllegalArgumentException ex) {
            return badRequest(ex.getMessage());
        }
    }

    @PostMapping("/enrich-nvd")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<?> enrichNvd() {
        try {
            VulnIntelSyncRun run = syncService.startNvdEnrichAsync();
            return accepted(run, "NVD 元数据 enrichment 已启动（无 API Key 时速率受限，请耐心等待）");
        } catch (IllegalStateException ex) {
            return conflict(ex.getMessage());
        }
    }

    @GetMapping("/sync/latest")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<VulnIntelSyncRunDTO> latestRun(
            @RequestParam(value = "ecosystem", required = false) String ecosystem) {
        VulnIntelSyncRunDTO dto = adminService.getLatestRun(ecosystem);
        if (dto == null) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok(dto);
    }

    @GetMapping("/sync/history")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<Map<String, Object>> syncHistory(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        return ResponseEntity.ok(adminService.listSyncHistory(page, size));
    }

    private ResponseEntity<Map<String, Object>> accepted(VulnIntelSyncRun run, String message) {
        Map<String, Object> body = new HashMap<String, Object>();
        body.put("runId", run.getId());
        body.put("operation", run.getOperation());
        body.put("ecosystem", run.getEcosystem());
        body.put("status", run.getStatus());
        body.put("message", message);
        return ResponseEntity.accepted().body(body);
    }

    private ResponseEntity<Map<String, Object>> conflict(String error) {
        return ResponseEntity.status(ErrorCode.CONFLICT.getHttpStatus())
                .body(ErrorResponses.toHttpBody(ErrorCode.CONFLICT, error, null));
    }

    private ResponseEntity<Map<String, Object>> badRequest(String error) {
        return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, error, null));
    }
}
