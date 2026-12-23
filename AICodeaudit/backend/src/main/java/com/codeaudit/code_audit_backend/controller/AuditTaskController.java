package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.AuditTaskProcessor;
import com.codeaudit.code_audit_backend.audit.ScanTaskEventPublisher;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditConcurrencyGovernor;
import com.codeaudit.code_audit_backend.analysis.worker.WorkerLogStore;
import com.codeaudit.code_audit_backend.dto.AuditTaskDTO;
import com.codeaudit.code_audit_backend.dto.WorkerLogViewDTO;
import com.codeaudit.code_audit_backend.scan.ScanArtifactIngestService;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanRuntimeMetrics;
import com.codeaudit.code_audit_backend.service.AuditTaskService;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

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
    private final WorkerLogStore workerLogStore;
    private final AiAuditConcurrencyGovernor aiAuditConcurrencyGovernor;
    private final ScanTaskEventPublisher scanTaskEventPublisher;

    @GetMapping
    public ResponseEntity<?> getAllAuditTasks(
            @RequestParam(required = false) Long projectId,
            @RequestParam(required = false) String revision,
            // 分页模式（监控页 5s 轮询专用）：带 page 即走服务端分页，只回当前页；不带则旧全量口径
            @RequestParam(required = false) Integer page,
            @RequestParam(required = false, defaultValue = "10") Integer size,
            @RequestParam(required = false) String status) {
        if (page != null && projectId == null) {
            try {
                return ResponseEntity.ok(auditTaskService.getAuditTasksPage(page, size, status));
            } catch (IllegalArgumentException e) {
                Map<String, String> errorResponse = new HashMap<>();
                errorResponse.put("message", "不支持的状态筛选: " + e.getMessage());
                return ResponseEntity.badRequest().body(errorResponse);
            }
        }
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

    /**
     * 没有 worker 日志时的解释（TODO-241 / OPS-05）：按任务最近活动时间区分「已过保留期被清理」与
     * 「本来就没产生日志」，并说明哪些引擎会回传日志、保留期怎么调——此前统一一句「可能未接入，或已清理」，
     * 运维人员无从判断该查哪一头。
     */
    static String missingLogReason(AuditTask task, WorkerLogStore store) {
        if (task == null || store == null) {
            return "该任务无 worker 日志：引擎可能未接入日志回传，或日志已按保留期清理";
        }
        if (store.isBeyondRetention(task.getEndTime() != null ? task.getEndTime() : task.getLastHeartbeatAt())) {
            return "该任务的 worker 日志已超过保留期（" + store.getRetentionDays()
                    + " 天）并被清理。需要留存更久，请调大配置 app.worker-log.retention-days。";
        }
        // 部署复测时核对写日志的调用点：内置引擎不经过 worker；AI 巡检、各语言深度分析 worker、漏洞情报
        // 都会写（HTTP 拉取结果或通道失败原因）。早先写成「只有 AI 巡检 / JAVA_DEEP / NODE 会写」以偏概全，已更正。
        return "该任务没有留下 worker 日志（引擎：" + (task.getEngine() == null ? "未知" : task.getEngine())
                + "）。内置引擎（如 INTERNAL）不经过 worker，不产生 worker 日志；"
                + "经 worker 执行的引擎（AI 巡检、各语言深度分析 worker 等）才会写入。";
    }

    /**
     * 任务维度 worker 日志（通道契约读取端）。权限与任务查看一致（/api/audit-tasks/**
     * 认证即达），敏感内容读取写一行操作审计（安全设计 B1/读审计）。
     */
    @GetMapping("/{id:[0-9]+}/worker-logs")
    public ResponseEntity<WorkerLogViewDTO> getWorkerLogs(
            @PathVariable Long id,
            @RequestParam(defaultValue = "500") Integer tail) {
        AuditTask task = auditTaskService.getAuditTaskEntityById(id);
        Optional<WorkerLogStore.WorkerLogView> view =
                workerLogStore.read(WorkerLogStore.OWNER_TASK, String.valueOf(id), tail);
        WorkerLogViewDTO dto = view
                .map(v -> WorkerLogViewDTO.ok(id, v.getContent(), v.isTruncated(), v.getLineCount()))
                .orElseGet(() -> WorkerLogViewDTO.unavailable(id, missingLogReason(task, workerLogStore)));
        LogUtils.logAudit("AUDIT_TASK_WORKER_LOG_VIEW",
                "taskId=" + id + " available=" + dto.isAvailable() + " truncated=" + dto.isTruncated());
        return ResponseEntity.ok(dto);
    }

    @GetMapping("/metrics")
    public ResponseEntity<Map<String, Object>> getTaskMetrics() {
        Map<String, Object> metrics = new HashMap<>(auditTaskService.getTaskSystemMetrics());
        metrics.put("runtime", auditTaskProcessor.getRuntimeMetrics());
        metrics.put("incremental", incrementalScanRuntimeMetrics.snapshot());
        // 直构单测可空（@RequiredArgsConstructor 传 null）：快照缺席不拖垮 metrics 端点
        metrics.put("aiAuditConcurrency", aiAuditConcurrencyGovernor != null
                ? aiAuditConcurrencyGovernor.snapshot() : java.util.Collections.emptyMap());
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
        // 外部完成回调路径与 AuditTaskProcessor 的成功收尾对齐：补发扫描成功事件，
        // 否则经此路径完成的任务无法触发扫描后自动 AI 审计等监听逻辑。
        // 发布器自身吞异常，不影响完成主流程；进程内处理路径不会重复走这里。
        scanTaskEventPublisher.taskSucceeded(id, completedTask != null ? completedTask.getProjectId() : null,
                completedTask != null ? completedTask.getTriggerSource() : null);
        return ResponseEntity.ok(completedTask);
    }

    @PatchMapping("/{id:[0-9]+}/fail")
    public ResponseEntity<AuditTaskDTO> failAuditTask(@PathVariable Long id, @RequestBody String errorMessage) {
        AuditTaskDTO failedTask = auditTaskService.failAuditTask(id, errorMessage);
        return ResponseEntity.ok(failedTask);
    }

    @PatchMapping("/{id:[0-9]+}/cancel")
    public ResponseEntity<AuditTaskDTO> cancelAuditTask(@PathVariable Long id) {
        AuditTaskDTO cancelled = auditTaskService.cancelAuditTask(id);
        // 置标记后立即中断运行中的流水线线程（未在运行时无效果，标记由任务开始前检查兜底）
        auditTaskProcessor.requestInterrupt(id);
        return ResponseEntity.ok(cancelled);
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
        } catch (com.codeaudit.common.error.AppException appException) {
            // 业务异常（如平台上传上限 413）带自己的状态码与统一失败体，不能被下面的兜底压成 500
            throw appException;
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
