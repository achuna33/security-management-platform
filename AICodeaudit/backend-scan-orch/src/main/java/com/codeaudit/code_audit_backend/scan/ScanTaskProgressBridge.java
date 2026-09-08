package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.utils.ProgressManager;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

/**
 * 将 {@code audit_task} 进度桥接到 legacy 进度 API。
 * <p>
 * {@code codeql-progress} 仅读 task；{@code parse-progress} 优先 task，其次 legacy
 * {@link ProgressManager}（仅配合已废弃的 save-method-call-graph）。
 * </p>
 */
@Component
@RequiredArgsConstructor
public class ScanTaskProgressBridge {

    private static final String ENGINE_CODEQL = "CODEQL";

    private final AuditTaskRepository auditTaskRepository;

    public Optional<AuditTask> findActiveTask(Long projectId) {
        if (projectId == null) {
            return Optional.empty();
        }
        return auditTaskRepository.findTopByProjectIdAndStatusInOrderByIdDesc(
                projectId,
                Arrays.asList(AuditTask.TaskStatus.pending, AuditTask.TaskStatus.running)
        );
    }

    public Map<String, Object> buildParseProgressResponse(Long projectId) {
        Optional<AuditTask> active = findActiveTask(projectId);
        if (active.isPresent()) {
            AuditTask task = active.get();
            String stage = task.getProgressStage();
            if (ScanStage.PARSE_CALLGRAPH.name().equals(stage)
                    || ScanStage.PREPARE.name().equals(stage)
                    || ScanStage.QUEUED.name().equals(stage)) {
                return mapParseProgressFromTask(task);
            }
        }

        ProgressManager.ProgressInfo info = ProgressManager.getProgress(projectId);
        if (info == null) {
            Map<String, Object> idle = new HashMap<String, Object>();
            idle.put("status", "ok");
            idle.put("message", "未找到进度信息");
            idle.put("progress", 0);
            idle.put("completed", false);
            idle.put("jobStatus", "idle");
            return idle;
        }

        Map<String, Object> response = new HashMap<String, Object>();
        response.put("status", "ok");
        response.put("message", "获取进度成功（legacy ProgressManager）");
        response.put("progress", info.getProgress());
        response.put("totalFiles", info.getTotalFiles());
        response.put("processedFiles", info.getProcessedFiles());
        response.put("currentFile", info.getCurrentFile());
        response.put("completed", info.isCompleted());
        String jobStatus = info.getStatus();
        response.put("jobStatus", jobStatus != null ? jobStatus
                : (info.isCompleted() ? "completed" : "running"));
        response.put("jobMessage", info.getMessage());
        response.put("deprecated", true);
        if (active.isPresent()) {
            response.put("taskId", active.get().getId());
        }
        return response;
    }

    public Map<String, Object> buildCodeQlProgressResponse(Long projectId) {
        Optional<AuditTask> active = findActiveTask(projectId);
        if (active.isPresent()) {
            AuditTask task = active.get();
            if (ENGINE_CODEQL.equalsIgnoreCase(task.getEngine())) {
                return mapCodeQlProgressFromTask(task);
            }
        }

        Map<String, Object> idle = new HashMap<String, Object>();
        idle.put("success", true);
        idle.put("progress", 0);
        idle.put("status", "idle");
        idle.put("message", "未开始或请改用 GET /api/audit-tasks/{taskId}/progress");
        idle.put("isCompleted", false);
        idle.put("deprecated", true);
        return idle;
    }

    private Map<String, Object> mapParseProgressFromTask(AuditTask task) {
        int percent = task.getProgressPercent() != null ? task.getProgressPercent() : 0;
        String stage = task.getProgressStage();
        boolean completed = task.getStatus() == AuditTask.TaskStatus.success
                || ScanStage.COMPLETED.name().equals(stage);
        boolean failed = task.getStatus() == AuditTask.TaskStatus.failed
                || task.getStatus() == AuditTask.TaskStatus.timeout
                || ScanStage.FAILED.name().equals(stage);

        Map<String, Object> response = new HashMap<String, Object>();
        response.put("status", "ok");
        response.put("message", "获取进度成功");
        response.put("progress", percent);
        response.put("completed", completed || failed);
        response.put("jobStatus", failed ? "failed" : (completed ? "completed" : "running"));
        response.put("jobMessage", stage);
        response.put("taskId", task.getId());
        return response;
    }

    private Map<String, Object> mapCodeQlProgressFromTask(AuditTask task) {
        int percent = task.getProgressPercent() != null ? task.getProgressPercent() : 0;
        String stage = task.getProgressStage();
        boolean completed = task.getStatus() == AuditTask.TaskStatus.success
                || ScanStage.COMPLETED.name().equals(stage);
        boolean failed = task.getStatus() == AuditTask.TaskStatus.failed
                || task.getStatus() == AuditTask.TaskStatus.timeout;

        Map<String, Object> response = new HashMap<String, Object>();
        response.put("success", true);
        response.put("progress", percent);
        response.put("status", failed ? "failed" : (completed ? "completed" : "running"));
        response.put("message", stage != null ? stage : "CodeQL 扫描中");
        response.put("isCompleted", completed || failed);
        response.put("taskId", task.getId());
        return response;
    }
}
