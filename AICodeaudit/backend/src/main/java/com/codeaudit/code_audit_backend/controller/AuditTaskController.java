package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.AuditTaskProcessor;
import com.codeaudit.code_audit_backend.dto.AuditTaskDTO;
import com.codeaudit.code_audit_backend.scan.ScanArtifactIngestService;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanRuntimeMetrics;
import com.codeaudit.code_audit_backend.service.AuditTaskService;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import java.util.HashMap;
import java.util.Map;

import java.io.IOException;
import java.util.List;

@RestController
@RequestMapping("/api/audit-tasks")
@RequiredArgsConstructor
public class AuditTaskController {

    private final AuditTaskService auditTaskService;
    private final AuditTaskProcessor auditTaskProcessor;
    private final ScanArtifactIngestService scanArtifactIngestService;
    private final IncrementalScanRuntimeMetrics incrementalScanRuntimeMetrics;

    @GetMapping
    public ResponseEntity<List<AuditTaskDTO>> getAllAuditTasks(
            @RequestParam(required = false) Long projectId,
            @RequestParam(required = false) String revision) {
        List<AuditTaskDTO> tasks;
        if (projectId != null && revision != null && !revision.trim().isEmpty()) {
            tasks = auditTaskService.getAuditTasksByProjectIdAndRevision(projectId, revision.trim());
        } else if (projectId != null) {
            tasks = auditTaskService.getAuditTasksByProjectId(projectId);
        } else {
            tasks = auditTaskService.getAllAuditTasks();
        }
        return ResponseEntity.ok(tasks);
    }

    @GetMapping("/{id:[0-9]+}")
    public ResponseEntity<AuditTaskDTO> getAuditTaskById(@PathVariable Long id) {
        AuditTaskDTO task = auditTaskService.getAuditTaskById(id);
        return ResponseEntity.ok(task);
    }

    @GetMapping("/{id:[0-9]+}/progress")
    public ResponseEntity<Map<String, Object>> getTaskProgress(@PathVariable Long id) {
        return ResponseEntity.ok(auditTaskService.getTaskProgress(id));
    }

    @GetMapping("/metrics")
    public ResponseEntity<Map<String, Object>> getTaskMetrics() {
        Map<String, Object> metrics = new HashMap<>(auditTaskService.getTaskSystemMetrics());
        metrics.put("runtime", auditTaskProcessor.getRuntimeMetrics());
        metrics.put("incremental", incrementalScanRuntimeMetrics.snapshot());
        return ResponseEntity.ok(metrics);
    }

    @PostMapping
    public ResponseEntity<AuditTaskDTO> createAuditTask(@RequestBody AuditTaskDTO auditTaskDTO) {
        AuditTaskDTO createdTask = auditTaskService.createAuditTask(auditTaskDTO);
        LogUtils.logAudit("AUDIT_TASK_CREATE", "taskId=" + createdTask.getId()
                + " projectId=" + createdTask.getProjectId());
        return ResponseEntity.ok(createdTask);
    }

    @GetMapping("/clear")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:system:data:clear')")
    public ResponseEntity<Void> clearAllAuditTasks() {
        auditTaskService.deleteAllAuditTasks();
        LogUtils.logAudit("AUDIT_TASK_CLEAR_ALL", "all tasks cleared");
        return ResponseEntity.noContent().build();
    }

    @DeleteMapping("/{id:[0-9]+}")
    public ResponseEntity<Void> deleteAuditTask(@PathVariable Long id) {
        auditTaskService.deleteAuditTask(id);
        LogUtils.logAudit("AUDIT_TASK_DELETE", "taskId=" + id);
        return ResponseEntity.noContent().build();
    }

    @PatchMapping("/{id:[0-9]+}/start")
    public ResponseEntity<AuditTaskDTO> startAuditTask(@PathVariable Long id) {
        AuditTaskDTO startedTask = auditTaskService.startAuditTask(id);
        LogUtils.logAudit("AUDIT_TASK_START", "taskId=" + id);
        return ResponseEntity.ok(startedTask);
    }

    @PatchMapping("/{id:[0-9]+}/complete")
    public ResponseEntity<AuditTaskDTO> completeAuditTask(@PathVariable Long id, @RequestBody String resultSummary) {
        AuditTaskDTO completedTask = auditTaskService.completeAuditTask(id, resultSummary);
        return ResponseEntity.ok(completedTask);
    }

    @PatchMapping("/{id:[0-9]+}/fail")
    public ResponseEntity<AuditTaskDTO> failAuditTask(@PathVariable Long id, @RequestBody String errorMessage) {
        AuditTaskDTO failedTask = auditTaskService.failAuditTask(id, errorMessage);
        return ResponseEntity.ok(failedTask);
    }

    @PatchMapping("/{id:[0-9]+}/cancel")
    public ResponseEntity<AuditTaskDTO> cancelAuditTask(@PathVariable Long id) {
        return ResponseEntity.ok(auditTaskService.cancelAuditTask(id));
    }

    @PostMapping("/{id:[0-9]+}/retry")
    public ResponseEntity<AuditTaskDTO> retryAuditTask(@PathVariable Long id) {
        return ResponseEntity.ok(auditTaskService.retryAuditTask(id));
    }
    
    @PostMapping("/upload")
    public ResponseEntity<?> uploadAuditFile(@RequestParam("file") MultipartFile file,
                                                      @RequestParam("name") String name,
                                                      @RequestParam("scanType") String scanType,
                                                      @RequestParam("projectId") Long projectId,
                                                      @RequestParam(value = "revision", required = false) String revision,
                                                      @RequestParam(value = "engine", required = false) String engine,
                                                      @RequestParam(value = "overwrite", required = false) Boolean overwrite) {
        try {
            String effectiveRevision = (revision != null && !revision.trim().isEmpty())
                    ? revision.trim() : "latest";
            com.codeaudit.code_audit_backend.scan.ScanTaskCreateResult result =
                    scanArtifactIngestService.ingest(
                            file,
                            projectId,
                            effectiveRevision,
                            engine,
                            name,
                            3600,
                            overwrite != null ? overwrite : Boolean.FALSE,
                            null,
                            null,
                            false,
                            null,
                            null,
                            null,
                            null,
                            null,
                            null,
                            null);
            return ResponseEntity.status(result.isReplayed()
                    ? HttpStatus.OK : HttpStatus.ACCEPTED).body(result.getTask());
        } catch (Exception e) {
            Map<String, String> errorResponse = new HashMap<>();
            errorResponse.put("message", "文件上传失败: " + e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(errorResponse);
        }
    }

    @PostMapping("/{id}/execute")
    public ResponseEntity<AuditTaskDTO> executeAuditTask(@PathVariable Long id) {
        // 执行审计任务
        AuditTaskDTO task = auditTaskService.getAuditTaskById(id);
        
        // 启动异步审计任务处理
        auditTaskProcessor.processAuditTask(id);
        
        return ResponseEntity.ok(task);
    }
}
