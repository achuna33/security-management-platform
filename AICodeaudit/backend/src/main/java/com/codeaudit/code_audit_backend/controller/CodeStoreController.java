package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.audit.ai.codestore.ArtifactContentImporter;
import com.codeaudit.code_audit_backend.audit.ai.codestore.ContentBlobStoreFactory;
import com.codeaudit.code_audit_backend.audit.ai.codestore.SupplementSourceRouter;
import com.codeaudit.code_audit_backend.entity.CodeStoreImportState;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.CodeStoreImportStateRepository;
import com.codeaudit.code_audit_backend.repository.CodeStoreMethodBlockRepository;
import com.codeaudit.code_audit_backend.repository.CodeStoreSourceFileRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResultMaps;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 补码内容库手动运维入口(docs/supplement-code-store-design.md §4.2/§8)。
 * import: 对项目当前归档执行(幂等)导入;status: 查看导入状态;
 * purge: 清空项目内容库(索引 + blob,均可重建)。
 */
@Slf4j
@RestController
@RequestMapping("/api/ai-audit/code-store")
@RequiredArgsConstructor
public class CodeStoreController {

    private final ArtifactContentImporter importer;
    private final ContentBlobStoreFactory blobStoreFactory;
    private final SupplementSourceRouter supplementSourceRouter;
    private final com.codeaudit.code_audit_backend.service.AiAuditLogService aiAuditLogService;
    private final ProjectConfigService projectConfigService;
    private final ProjectRepository projectRepository;
    private final CodeStoreImportStateRepository importStateRepository;
    private final CodeStoreSourceFileRepository sourceFileRepository;
    private final CodeStoreMethodBlockRepository methodBlockRepository;

    @PostMapping("/import")
    public ResponseEntity<Map<String, Object>> importStore(@RequestParam Long projectId) {
        Map<String, Object> result = new LinkedHashMap<>();
        String err = validateProject(projectId, result);
        if (err != null) {
            ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, err);
            return ResponseEntity.badRequest().body(result);
        }
        String fileUuid = resolveFileUuid(projectId, result);
        if (fileUuid == null) {
            return ResponseEntity.badRequest().body(result);
        }
        ArtifactContentImporter.ImportResult imported = importer.importProject(projectId, fileUuid);
        result.put("projectId", projectId);
        result.put("fileUuid", fileUuid);
        result.put("skipped", imported.isSkipped());
        result.put("status", imported.getStatus());
        result.put("blobBackend", imported.getBlobBackend());
        result.put("entryCount", imported.getEntryCount());
        result.put("blockCount", imported.getBlockCount());
        result.put("bytesTotal", imported.getBytesTotal());
        result.put("message", imported.getMessage());
        result.put("success", !CodeStoreImportState.STATUS_FAILED.equals(imported.getStatus()));
        recordImportLog(projectId, imported);
        return ResponseEntity.ok(result);
    }

    /**
     * TODO-128 L1：正文层生效配置 + 实时连通性（免 projectId，设置页/运维直查）。
     * probe 由 describe() 现场探测（3s 超时），失败不影响配置展示。
     */
    @GetMapping("/blob-status")
    public ResponseEntity<Map<String, Object>> blobStatus() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("blobStore", blobStoreFactory.describe());
        result.put("success", true);
        return ResponseEntity.ok(result);
    }

    /** §5.4:手动导入记 CODE_STORE_IMPORT 审计事件(旁路触发在 scan-orch,仅日志)。 */
    private void recordImportLog(Long projectId, ArtifactContentImporter.ImportResult imported) {
        try {
            aiAuditLogService.record(AiAuditLogRecord.of(
                            AiAuditLogEventType.CODE_STORE_IMPORT,
                            CodeStoreImportState.STATUS_FAILED.equals(imported.getStatus())
                                    ? AiAuditLogEventType.STATUS_FAILED
                                    : AiAuditLogEventType.STATUS_SUCCESS)
                    .operator(LogUtils.resolveUsername())
                    .detail("projectId", projectId)
                    .detail("status", imported.getStatus())
                    .detail("skipped", imported.isSkipped())
                    .detail("blocks", imported.getBlockCount()));
        } catch (Exception e) {
            log.warn("记录 CODE_STORE_IMPORT 审计事件失败 projectId={}: {}", projectId, e.getMessage());
        }
    }

    @GetMapping("/status")
    public ResponseEntity<Map<String, Object>> status(@RequestParam Long projectId) {        Map<String, Object> result = new LinkedHashMap<>();
        String err = validateProject(projectId, result);
        if (err != null) {
            ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, err);
            return ResponseEntity.badRequest().body(result);
        }
        result.put("projectId", projectId);
        result.put("currentFileUuid", resolveFileUuid(projectId, new LinkedHashMap<>()));
        CodeStoreImportState state = importStateRepository.findById(projectId).orElse(null);
        if (state == null) {
            result.put("imported", false);
            result.put("success", true);
            return ResponseEntity.ok(result);
        }
        result.put("imported", true);
        result.put("fileUuid", state.getFileUuid());
        result.put("status", state.getStatus());
        result.put("blobBackend", state.getBlobBackend());
        result.put("entryCount", state.getEntryCount());
        result.put("blockCount", state.getBlockCount());
        result.put("bytesTotal", state.getBytesTotal());
        result.put("errorMessage", state.getErrorMessage());
        result.put("updatedAt", state.getUpdatedAt());
        SupplementSourceRouter.CodeStoreCounters counters = supplementSourceRouter.counters();
        Map<String, Object> countersMap = new LinkedHashMap<>();
        countersMap.put("lookups", counters.lookups);
        countersMap.put("hits", counters.hits);
        countersMap.put("misses", counters.misses);
        countersMap.put("ambiguous", counters.ambiguous);
        countersMap.put("blobErrors", counters.blobErrors);
        countersMap.put("notReady", counters.notReady);
        result.put("queryCounters", countersMap);
        result.put("blobStore", blobStoreFactory.describe());
        result.put("success", true);
        return ResponseEntity.ok(result);
    }

    @PostMapping("/purge")
    public ResponseEntity<Map<String, Object>> purge(@RequestParam Long projectId) {
        Map<String, Object> result = new LinkedHashMap<>();
        String err = validateProject(projectId, result);
        if (err != null) {
            ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, err);
            return ResponseEntity.badRequest().body(result);
        }
        sourceFileRepository.deleteByProjectId(projectId);
        methodBlockRepository.deleteByProjectId(projectId);
        importStateRepository.deleteById(projectId);
        blobStoreFactory.active().deleteProject(projectId);
        result.put("projectId", projectId);
        result.put("purged", true);
        result.put("success", true);
        result.put("message", "内容库已清空(索引+blob),可通过 import 重建");
        return ResponseEntity.ok(result);
    }

    /**
     * 孤儿 blob mark-sweep(§13):列出该项目全部内容键,删除索引不再引用的孤儿。
     * 仅 READY 状态可执行(避免清掉导入中的对象);派生物,误删可 reimport 重建。
     */
    @PostMapping("/gc")
    public ResponseEntity<Map<String, Object>> gc(@RequestParam Long projectId) {
        Map<String, Object> result = new LinkedHashMap<>();
        String err = validateProject(projectId, result);
        if (err != null) {
            ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, err);
            return ResponseEntity.badRequest().body(result);
        }
        CodeStoreImportState state = importStateRepository.findById(projectId).orElse(null);
        if (state == null || !CodeStoreImportState.STATUS_READY.equals(state.getStatus())) {
            ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST,
                    "仅 READY 状态可执行 GC(当前: " + (state == null ? "无导入记录" : state.getStatus()) + ")");
            return ResponseEntity.badRequest().body(result);
        }
        java.util.Set<String> referenced = new java.util.LinkedHashSet<>();
        for (com.codeaudit.code_audit_backend.entity.CodeStoreSourceFile file
                : sourceFileRepository.findByProjectId(projectId)) {
            if (file.getContentKey() != null && !file.getContentKey().isEmpty()) {
                referenced.add(file.getContentKey());
            }
        }
        for (com.codeaudit.code_audit_backend.entity.CodeStoreMethodBlock block
                : methodBlockRepository.findByProjectIdAndFileUuid(projectId, state.getFileUuid())) {
            if (block.getContentKey() != null && !block.getContentKey().isEmpty()) {
                referenced.add(block.getContentKey());
            }
        }
        java.util.List<String> keys = blobStoreFactory.active().listKeys(projectId);
        int deleted = 0;
        for (String key : keys) {
            if (!referenced.contains(key)) {
                blobStoreFactory.active().deleteKey(projectId, key);
                deleted++;
            }
        }
        result.put("projectId", projectId);
        result.put("listedKeys", keys.size());
        result.put("referencedKeys", referenced.size());
        result.put("deletedOrphans", deleted);
        result.put("success", true);
        result.put("message", deleted == 0 ? "无孤儿对象" : "已清理 " + deleted + " 个孤儿对象");
        return ResponseEntity.ok(result);
    }

    private String validateProject(Long projectId, Map<String, Object> result) {
        if (projectId == null || projectId <= 0) {
            return "projectId 不能为空";
        }
        if (!projectRepository.existsById(projectId)) {
            return "项目不存在: " + projectId;
        }
        return null;
    }

    private String resolveFileUuid(Long projectId, Map<String, Object> result) {
        try {
            Object cfg = projectConfigService.getProjectConfigEntityByProjectId(projectId);
            if (cfg == null) {
                ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, "项目未配置归档(ProjectConfig 缺失)");
                return null;
            }
            String fileUuid = ((com.codeaudit.code_audit_backend.model.ProjectConfig) cfg).getFileUuid();
            if (fileUuid == null || fileUuid.trim().isEmpty()) {
                ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, "项目未上传归档(fileUuid 为空)");
                return null;
            }
            return fileUuid.trim();
        } catch (Exception e) {
            ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, "读取项目配置失败: " + e.getMessage());
            return null;
        }
    }
}
