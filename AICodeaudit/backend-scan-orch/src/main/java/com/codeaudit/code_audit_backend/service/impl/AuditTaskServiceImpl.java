package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.dto.AuditTaskDTO;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.AuditTaskStageEvent;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.AuditTaskListProjection;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.AuditTaskStageEventRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.scan.ResultSummaryJson;
import com.codeaudit.code_audit_backend.scan.ScanPipelineService;
import com.codeaudit.code_audit_backend.scan.StageOrdinals;
import com.codeaudit.code_audit_backend.service.AuditTaskService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.codeaudit.code_audit_backend.webhook.ScanTaskWebhookNotifier;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.MessageSanitizer;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import com.codeaudit.code_audit_backend.audit.AuditTaskProcessor;
import org.springframework.context.annotation.Lazy;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashMap;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

import java.time.LocalDateTime;
import java.util.List;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
@Slf4j
public class AuditTaskServiceImpl implements AuditTaskService {

    private final AuditTaskRepository auditTaskRepository;
    private final AuditTaskStageEventRepository stageEventRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final ProjectService projectService;
    private final ObjectMapper objectMapper;
    @Lazy
    private final AuditTaskProcessor auditTaskProcessor;
    @Lazy
    private final ScanPipelineService scanPipelineService;
    @Lazy
    private final ScanTaskWebhookNotifier scanTaskWebhookNotifier;

    @Override
    @Transactional(readOnly = true)
    public List<AuditTaskDTO> getAllAuditTasks() {
        return auditTaskRepository.findAllListRows().stream()
                .map(this::convertListRowToDTO)
                .collect(Collectors.toList());
    }

    @Override
    @Transactional(readOnly = true)
    public Map<String, Object> getAuditTasksPage(int page, int size, String statusFilter) {
        // size 钳 1..100：监控页轮询只拉当前页，防误传大值退化成全量
        org.springframework.data.domain.Pageable pageable = org.springframework.data.domain.PageRequest.of(
                Math.max(0, page), Math.min(Math.max(1, size), 100));
        AuditTask.TaskStatus status = resolveStatusFilter(statusFilter);
        org.springframework.data.domain.Page<AuditTaskListProjection> result = status == null
                ? auditTaskRepository.findAllListRowsPaged(pageable)
                : auditTaskRepository.findListRowsByStatusPaged(status, pageable);
        List<AuditTaskDTO> items = result.getContent().stream()
                .map(this::convertListRowToDTO)
                .collect(Collectors.toList());
        Map<String, Object> response = new LinkedHashMap<String, Object>();
        response.put("items", items);
        response.put("total", result.getTotalElements());
        response.put("page", result.getNumber());
        response.put("size", result.getSize());
        response.put("totalPages", result.getTotalPages());
        return response;
    }

    /** 状态筛选归一：null/空/"all" → 不过滤；"completed" 别名 → success；非法值抛 400 语义异常。 */
    private static AuditTask.TaskStatus resolveStatusFilter(String statusFilter) {
        if (statusFilter == null || statusFilter.trim().isEmpty() || "all".equalsIgnoreCase(statusFilter.trim())) {
            return null;
        }
        String normalized = statusFilter.trim().toLowerCase();
        if ("completed".equals(normalized)) {
            normalized = "success";
        }
        return AuditTask.TaskStatus.valueOf(normalized);
    }

    @Override
    @Transactional(readOnly = true)
    public List<AuditTaskDTO> getAuditTasksByProjectId(Long projectId) {
        return auditTaskRepository.findListRowsByProjectId(projectId).stream()
                .map(this::convertListRowToDTO)
                .collect(Collectors.toList());
    }

    @Override
    @Transactional(readOnly = true)
    public List<AuditTaskDTO> getAuditTasksByProjectIdAndRevision(Long projectId, String revision) {
        return auditTaskRepository.findListRowsByProjectIdAndRevision(projectId, revision).stream()
                .map(this::convertListRowToDTO)
                .collect(Collectors.toList());
    }

    @Override
    public AuditTaskDTO getAuditTaskById(Long id) {
        AuditTask task = getAuditTaskEntityById(id);
        return convertToDTO(task);
    }

    @Override
    public AuditTaskDTO createAuditTask(AuditTaskDTO auditTaskDTO) {
        if (shouldUseScanPipeline(auditTaskDTO)) {
            return scanPipelineService.createFromAuditTaskDto(auditTaskDTO);
        }

        String revision = normalizeRevision(auditTaskDTO.getRevision());
        String engine = normalizeEngine(auditTaskDTO.getEngine());
        String idempotencyKey = buildIdempotencyKey(auditTaskDTO.getProjectId(), revision, engine);

        Optional<AuditTask> existing = auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(idempotencyKey);
        if (existing.isPresent()) {
            return convertToDTO(existing.get());
        }

        boolean runningConflict = auditTaskRepository.existsByProjectIdAndRevisionAndEngineAndStatusIn(
                auditTaskDTO.getProjectId(),
                revision,
                engine,
                Arrays.asList(AuditTask.TaskStatus.pending, AuditTask.TaskStatus.running)
        );
        if (runningConflict) {
            throw new RuntimeException("同项目同版本同引擎已有执行中的任务");
        }

        Project project = projectService.getProjectEntityById(auditTaskDTO.getProjectId());
        AuditTask task = convertToEntity(auditTaskDTO, project);
        task.setRevision(revision);
        task.setBranchName(normalizeOptional(auditTaskDTO.getBranchName()));
        task.setParentRevision(normalizeOptional(auditTaskDTO.getParentRevision()));
        task.setParentTaskId(auditTaskDTO.getParentTaskId());
        task.setEngine(engine);
        task.setIdempotencyKey(idempotencyKey);
        if (auditTaskDTO.getFileUuid() != null) {
            task.setFileUuid(auditTaskDTO.getFileUuid());
        }
        if (auditTaskDTO.getArtifactSha256() != null) {
            task.setArtifactSha256(auditTaskDTO.getArtifactSha256());
        }
        if (auditTaskDTO.getArtifactSize() != null) {
            task.setArtifactSize(auditTaskDTO.getArtifactSize());
        }
        if (auditTaskDTO.getOverwriteScan() != null) {
            task.setOverwriteScan(auditTaskDTO.getOverwriteScan());
        }
        if (auditTaskDTO.getSkipCallGraph() != null) {
            task.setSkipCallGraph(auditTaskDTO.getSkipCallGraph());
        }
        task.setTriggerSource(auditTaskDTO.getTriggerSource());
        AuditTask savedTask = auditTaskRepository.save(task);

        auditTaskProcessor.processAuditTask(savedTask.getId());

        return convertToDTO(savedTask);
    }

    @Override
    public void deleteAuditTask(Long id) {
        vulnerabilityRepository.deleteByAuditTaskId(id);
        stageEventRepository.deleteByAuditTaskId(id);
        AuditTask task = getAuditTaskEntityById(id);
        auditTaskRepository.delete(task);
    }

    @Override
    public void deleteAllAuditTasks() {
        // 先删除所有漏洞（因为它们依赖于审计任务）
        vulnerabilityRepository.deleteAll();
        // 阶段事件随任务清理，不留孤儿
        stageEventRepository.deleteAll();
        // 然后删除所有审计任务
        auditTaskRepository.deleteAll();
    }

    @Override
    public AuditTask getAuditTaskEntityById(Long id) {
        return auditTaskRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("Audit task not found with id: " + id));
    }

    @Override
    public AuditTaskDTO startAuditTask(Long id) {
        AuditTask task = getAuditTaskEntityById(id);
        if (Boolean.TRUE.equals(task.getCancelRequested())) {
            task.setStatus(AuditTask.TaskStatus.cancelled);
            task.setEndTime(LocalDateTime.now());
            return convertToDTO(auditTaskRepository.save(task));
        }
        task.setStatus(AuditTask.TaskStatus.running);
        task.setStartTime(LocalDateTime.now());
        task.setProgressPercent(5);
        task.setProgressStage("INITIALIZING");
        // 执行活性心跳初始化：首条进度上报前多实例恢复判定不误判孤儿
        task.setLastHeartbeatAt(LocalDateTime.now());
        AuditTask updatedTask = auditTaskRepository.save(task);
        recordStageEvent(id, "INITIALIZING", 5, null, true);
        return convertToDTO(updatedTask);
    }

    @Override
    public AuditTaskDTO completeAuditTask(Long id, String resultSummary) {
        AuditTask task = getAuditTaskEntityById(id);
        // 终态守卫：先到先得——取消/超时已落终态后，迟到的正常完成不得覆写（不变量同 updateTaskProgress）
        if (isTerminalStatus(task.getStatus())) {
            log.info("丢弃迟到的完成写入 taskId={}：任务已终态 {}", id, task.getStatus());
            return convertToDTO(task);
        }
        task.setStatus(AuditTask.TaskStatus.success);
        task.setEndTime(LocalDateTime.now());
        task.setProgressPercent(100);
        task.setProgressStage("COMPLETED");
        String sanitized = ResultSummaryJson.sanitizeForStorage(resultSummary);
        if (resultSummary != null && sanitized != null && sanitized.length() != resultSummary.length()) {
            log.warn("result_summary sanitized taskId={} beforeChars={} afterChars={}",
                    id, resultSummary.length(), sanitized.length());
        } else if (sanitized != null) {
            log.info("result_summary stored taskId={} chars={}", id, sanitized.length());
        }
        task.setResultSummary(sanitized);
        task.setResultSummaryCard(ResultSummaryJson.toCardJson(sanitized));
        task.setErrorMessage(null);
        task.setErrorCode(null);
        AuditTask updatedTask = auditTaskRepository.save(task);
        recordStageEvent(id, "COMPLETED", 100, null, true);
        notifyTaskCompleted(updatedTask.getId());
        return convertToDTO(updatedTask);
    }

    @Override
    public AuditTaskDTO failAuditTask(Long id, String errorMessage) {
        return failAuditTask(id, ErrorCode.SCAN_ENGINE_FAILED.getCode(), errorMessage);
    }

    @Override
    public AuditTaskDTO failAuditTask(Long id, String errorCode, String errorMessage) {
        AuditTask task = getAuditTaskEntityById(id);
        // 终态守卫：先到先得——已取消/超时/已终态的任务不再被覆写为 failed
        if (isTerminalStatus(task.getStatus())) {
            log.info("丢弃迟到的失败写入 taskId={}：任务已终态 {}", id, task.getStatus());
            return convertToDTO(task);
        }
        String wire = errorCode != null && !errorCode.trim().isEmpty()
                ? errorCode.trim()
                : ErrorCode.SCAN_ENGINE_FAILED.getCode();
        ErrorCode known = ErrorCode.fromCodeOrNull(wire);
        String safeMessage = MessageSanitizer.sanitize(
                errorMessage,
                known != null ? known.getDefaultMessage() : ErrorCode.SCAN_ENGINE_FAILED.getDefaultMessage());
        task.setStatus(AuditTask.TaskStatus.failed);
        task.setEndTime(LocalDateTime.now());
        task.setProgressStage("FAILED");
        task.setErrorCode(wire);
        task.setErrorMessage(safeMessage);
        task.setProgressDetail(safeMessage);
        try {
            Map<String, String> errorMap = new HashMap<>();
            errorMap.put("error", safeMessage);
            errorMap.put("errorCode", wire);
            String resultSummary = objectMapper.writeValueAsString(errorMap);
            task.setResultSummary(resultSummary);
        } catch (JsonProcessingException e) {
            task.setResultSummary("{\"error\":\"Task failed\",\"errorCode\":\"" + wire + "\"}");
        }
        AuditTask updatedTask = auditTaskRepository.save(task);
        recordStageEvent(id, "FAILED", null, safeMessage, true);
        notifyTaskFailed(updatedTask.getId(), "failed");
        return convertToDTO(updatedTask);
    }

    @Override
    public AuditTaskDTO cancelAuditTask(Long id) {
        AuditTask task = getAuditTaskEntityById(id);
        task.setCancelRequested(true);
        if (task.getStatus() == AuditTask.TaskStatus.pending || task.getStatus() == AuditTask.TaskStatus.running) {
            task.setStatus(AuditTask.TaskStatus.cancelled);
            task.setEndTime(LocalDateTime.now());
            task.setProgressStage("CANCELLED");
        }
        AuditTask saved = auditTaskRepository.save(task);
        if (saved.getStatus() == AuditTask.TaskStatus.cancelled) {
            recordStageEvent(id, "CANCELLED", null, null, true);
            notifyTaskFailed(saved.getId(), "cancelled");
        }
        return convertToDTO(saved);
    }

    @Override
    public AuditTaskDTO retryAuditTask(Long id) {
        AuditTask task = getAuditTaskEntityById(id);
        if (task.getStatus() != AuditTask.TaskStatus.failed && task.getStatus() != AuditTask.TaskStatus.timeout) {
            throw new RuntimeException("仅失败或超时任务支持重试");
        }
        if (task.getRetryCount() >= task.getMaxRetries()) {
            throw new RuntimeException("任务已达到重试上限");
        }
        task.setRetryCount(task.getRetryCount() + 1);
        task.setStatus(AuditTask.TaskStatus.pending);
        task.setCancelRequested(false);
        task.setErrorMessage(null);
        task.setErrorCode(null);
        task.setProgressPercent(0);
        task.setProgressStage("RETRY_SCHEDULED");
        task.setStartTime(null);
        task.setEndTime(null);
        AuditTask saved = auditTaskRepository.save(task);
        recordStageEvent(id, "RETRY_SCHEDULED", 0, null, true);
        auditTaskProcessor.processAuditTask(saved.getId());
        return convertToDTO(saved);
    }

    @Override
    public Map<String, Object> getTaskProgress(Long id) {
        AuditTask task = getAuditTaskEntityById(id);
        Map<String, Object> progress = new HashMap<>();
        progress.put("taskId", task.getId());
        progress.put("status", task.getStatus().name());
        progress.put("progressPercent", task.getProgressPercent());
        progress.put("stage", task.getProgressStage());
        progress.put("engine", task.getEngine());
        progress.put("message", task.getProgressDetail());
        progress.put("retryCount", task.getRetryCount());
        progress.put("maxRetries", task.getMaxRetries());
        progress.put("errorMessage", task.getErrorMessage());
        progress.put("errorCode", task.getErrorCode());
        progress.put("stageEvents", stageEventRepository.findByAuditTaskIdOrderByIdAsc(id).stream()
                .map(event -> {
                    Map<String, Object> item = new HashMap<>();
                    item.put("stage", event.getStage());
                    item.put("ordinal", event.getStageOrdinal());
                    item.put("percent", event.getPercent());
                    item.put("detail", event.getDetail());
                    item.put("startedAt", event.getStartedAt());
                    item.put("endedAt", event.getEndedAt());
                    item.put("terminal", event.isTerminal());
                    return item;
                })
                .collect(Collectors.toList()));
        return progress;
    }

    @Override
    public Map<String, Object> getTaskSystemMetrics() {
        Map<String, Object> metrics = new HashMap<>();
        metrics.put("pendingCount", auditTaskRepository.countByStatus(AuditTask.TaskStatus.pending));
        metrics.put("runningCount", auditTaskRepository.countByStatus(AuditTask.TaskStatus.running));
        metrics.put("successCount", auditTaskRepository.countByStatus(AuditTask.TaskStatus.success));
        metrics.put("failedCount", auditTaskRepository.countByStatus(AuditTask.TaskStatus.failed));
        metrics.put("cancelledCount", auditTaskRepository.countByStatus(AuditTask.TaskStatus.cancelled));
        metrics.put("timeoutCount", auditTaskRepository.countByStatus(AuditTask.TaskStatus.timeout));
        metrics.put("totalCount", auditTaskRepository.count());
        putHeapMetrics(metrics);
        putResultSummarySizeMetrics(metrics);
        return metrics;
    }

    private void putHeapMetrics(Map<String, Object> metrics) {
        java.lang.management.MemoryUsage heap =
                java.lang.management.ManagementFactory.getMemoryMXBean().getHeapMemoryUsage();
        long used = heap.getUsed();
        long max = heap.getMax();
        metrics.put("heapUsedBytes", used);
        metrics.put("heapMaxBytes", max);
        double ratio = max > 0 ? (double) used / (double) max : 0d;
        metrics.put("heapUsedRatio", ratio);
        if (ratio >= 0.85d) {
            log.warn("heap pressure usedBytes={} maxBytes={} ratio={}", used, max, ratio);
        }
    }

    private void putResultSummarySizeMetrics(Map<String, Object> metrics) {
        try {
            java.util.List<Object[]> rows = auditTaskRepository.fetchResultSummarySizeStats();
            if (rows == null || rows.isEmpty() || rows.get(0) == null) {
                return;
            }
            Object[] row = rows.get(0);
            long summaryChars = toLong(row.length > 1 ? row[1] : null);
            long maxSummaryChars = toLong(row.length > 2 ? row[2] : null);
            metrics.put("resultSummaryChars", summaryChars);
            metrics.put("resultSummaryMaxChars", maxSummaryChars);
            if (maxSummaryChars > ResultSummaryJson.MAX_STORAGE_CHARS) {
                log.warn("result_summary oversized maxChars={} bound={}",
                        maxSummaryChars, ResultSummaryJson.MAX_STORAGE_CHARS);
            }
        } catch (Exception ex) {
            log.debug("result_summary size stats unavailable: {}", ex.getMessage());
        }
    }

    private static long toLong(Object value) {
        if (value instanceof Number) {
            return ((Number) value).longValue();
        }
        return 0L;
    }

    @Transactional
    public void updateTaskProgress(Long id, int progressPercent, String stage) {
        updateTaskProgress(id, progressPercent, stage, null);
    }

    @Transactional
    public void updateTaskProgress(Long id, int progressPercent, String stage, String detail) {
        int updated = auditTaskRepository.updateProgressById(id, progressPercent, stage, detail,
                java.util.EnumSet.of(AuditTask.TaskStatus.pending, AuditTask.TaskStatus.running));
        if (updated == 0) {
            if (!auditTaskRepository.existsById(id)) {
                throw new RuntimeException("Audit task not found with id: " + id);
            }
            // 终态守卫：超时/取消/失败后迟到的进度写直接丢弃，不回写终态（不变量：终态后 progress_* 三列不变）
            log.debug("丢弃迟到的进度更新 taskId={} stage={}: 任务已终态", id, stage);
            return;
        }
        recordStageEvent(id, stage, progressPercent, detail, false);
    }

    /**
     * 记录阶段事件（任务时间线）。任何失败只记日志，不影响主流程。
     *
     * 单调规则：单次尝试内阶段序号只前进（乱序丢弃）；终态事件总是允许；
     * 终态后的非终态写仅当 allowNewAttempt（startAuditTask/retry）时开启新尝试。
     */
    private void recordStageEvent(Long taskId, String stage, Integer percent, String detail, boolean allowNewAttempt) {
        try {
            AuditTaskStageEvent latest = stageEventRepository
                    .findTopByAuditTaskIdOrderByIdDesc(taskId).orElse(null);
            boolean terminal = StageOrdinals.isTerminal(stage);
            int ordinal = StageOrdinals.ordinalOf(stage);
            String safeDetail = detail == null ? "" : detail;
            if (safeDetail.length() > 512) {
                safeDetail = safeDetail.substring(0, 512);
            }
            LocalDateTime now = LocalDateTime.now();
            if (latest != null && latest.getStage().equals(stage)) {
                // 同阶段推进：仅刷新结束时间/进度/说明，行不重开
                latest.setEndedAt(now);
                if (percent != null) {
                    latest.setPercent(percent);
                }
                latest.setDetail(safeDetail);
                stageEventRepository.save(latest);
                return;
            }
            if (latest != null && !terminal) {
                if (latest.isTerminal()) {
                    if (!allowNewAttempt) {
                        return;
                    }
                } else if (ordinal >= 0 && latest.getStageOrdinal() >= 0
                        && ordinal < latest.getStageOrdinal()) {
                    // 单调守卫：并发阶段交错回退（如组件扫描后 SAST 回写）丢弃
                    return;
                }
            }
            AuditTaskStageEvent event = new AuditTaskStageEvent();
            event.setAuditTaskId(taskId);
            event.setStage(stage);
            event.setStageOrdinal(ordinal >= 0 ? ordinal : (latest != null ? latest.getStageOrdinal() : 0));
            event.setPercent(percent);
            event.setDetail(safeDetail);
            event.setStartedAt(now);
            event.setEndedAt(now);
            event.setTerminal(terminal);
            stageEventRepository.save(event);
        } catch (Exception ex) {
            log.warn("记录阶段事件失败 taskId={} stage={}: {}", taskId, stage, ex.getMessage());
        }
    }

    @Transactional(readOnly = true)
    public boolean isCancelRequested(Long id) {
        Boolean cancelRequested = auditTaskRepository.findCancelRequestedById(id);
        if (cancelRequested == null) {
            if (!auditTaskRepository.existsById(id)) {
                throw new RuntimeException("Audit task not found with id: " + id);
            }
            return false;
        }
        return Boolean.TRUE.equals(cancelRequested);
    }

    @Transactional
    public void markTaskTimeout(Long id, String timeoutMessage) {
        AuditTask task = getAuditTaskEntityById(id);
        // 终态守卫：先到先得——用户取消先落 cancelled 后，超时写不得覆写
        if (isTerminalStatus(task.getStatus())) {
            log.info("丢弃迟到的超时写入 taskId={}：任务已终态 {}", id, task.getStatus());
            return;
        }
        String safeMessage = MessageSanitizer.sanitize(
                timeoutMessage, ErrorCode.SCAN_ENGINE_FAILED.getDefaultMessage());
        task.setStatus(AuditTask.TaskStatus.timeout);
        task.setEndTime(LocalDateTime.now());
        task.setProgressStage("TIMEOUT");
        task.setErrorCode(ErrorCode.SCAN_ENGINE_FAILED.getCode());
        task.setErrorMessage(safeMessage);
        try {
            Map<String, String> errorMap = new HashMap<>();
            errorMap.put("error", safeMessage);
            errorMap.put("errorCode", ErrorCode.SCAN_ENGINE_FAILED.getCode());
            task.setResultSummary(objectMapper.writeValueAsString(errorMap));
        } catch (JsonProcessingException e) {
            task.setResultSummary("{\"error\":\"timeout\",\"errorCode\":\"SCAN_ENGINE_FAILED\"}");
        }
        auditTaskRepository.save(task);
        recordStageEvent(id, "TIMEOUT", null, safeMessage, true);
        notifyTaskFailed(id, "timeout");
    }

    /** 终态判定：success/failed/cancelled/timeout 之后不允许再被其他终态覆写（先到先得）。 */
    private static boolean isTerminalStatus(AuditTask.TaskStatus status) {
        return status == AuditTask.TaskStatus.success
                || status == AuditTask.TaskStatus.failed
                || status == AuditTask.TaskStatus.cancelled
                || status == AuditTask.TaskStatus.timeout;
    }

    private void notifyTaskCompleted(Long taskId) {
        try {
            scanTaskWebhookNotifier.onTaskCompleted(taskId);
        } catch (Exception ex) {
            log.warn("Webhook notify completed failed taskId={}: {}", taskId, ex.getMessage());
        }
    }

    private void notifyTaskFailed(Long taskId, String status) {
        try {
            scanTaskWebhookNotifier.onTaskFailed(taskId, status);
        } catch (Exception ex) {
            log.warn("Webhook notify failed taskId={}: {}", taskId, ex.getMessage());
        }
    }

    private AuditTaskDTO convertListRowToDTO(AuditTaskListProjection row) {
        AuditTaskDTO dto = new AuditTaskDTO();
        dto.setId(row.getId());
        dto.setProjectId(row.getProjectId());
        dto.setProjectName(row.getProjectName());
        dto.setName(row.getName());
        dto.setStartTime(row.getStartTime());
        dto.setEndTime(row.getEndTime());
        if (row.getStatus() != null) {
            dto.setStatus(row.getStatus().name());
        }
        if (row.getScanType() != null) {
            dto.setScanType(row.getScanType().name());
        }
        dto.setFilePath(row.getFilePath());
        dto.setRevision(row.getRevision());
        dto.setBranchName(row.getBranchName());
        dto.setParentRevision(row.getParentRevision());
        dto.setParentTaskId(row.getParentTaskId());
        dto.setEngine(row.getEngine());
        dto.setIdempotencyKey(row.getIdempotencyKey());
        dto.setProgressPercent(row.getProgressPercent());
        dto.setProgressStage(row.getProgressStage());
        dto.setProgressDetail(row.getProgressDetail());
        dto.setRetryCount(row.getRetryCount());
        dto.setMaxRetries(row.getMaxRetries());
        dto.setTimeoutSeconds(row.getTimeoutSeconds());
        dto.setCancelRequested(row.getCancelRequested());
        dto.setErrorMessage(row.getErrorMessage());
        dto.setErrorCode(row.getErrorCode());
        dto.setFileUuid(row.getFileUuid());
        dto.setArtifactSha256(row.getArtifactSha256());
        dto.setArtifactSize(row.getArtifactSize());
        dto.setOverwriteScan(row.getOverwriteScan());
        dto.setSkipCallGraph(row.getSkipCallGraph());
        dto.setTriggerSource(row.getTriggerSource());
        dto.setScopeFingerprint(row.getScopeFingerprint());
        dto.setTaskKind(row.getTaskKind() != null ? row.getTaskKind().name() : AuditTask.TaskKind.SCAN.name());
        if (row.getResultSummaryCard() != null && !row.getResultSummaryCard().isEmpty()) {
            dto.setResultSummary(ResultSummaryJson.toBoundedMap(objectMapper, row.getResultSummaryCard()));
        }
        return dto;
    }

    private AuditTaskDTO convertToDTO(AuditTask task) {
        AuditTaskDTO dto = new AuditTaskDTO();
        dto.setId(task.getId());
        dto.setProjectId(task.getProject().getId());
        dto.setProjectName(task.getProject().getName());
        dto.setName(task.getName());
        dto.setStartTime(task.getStartTime());
        dto.setEndTime(task.getEndTime());
        dto.setStatus(task.getStatus().name());
        dto.setScanType(task.getScanType().name());
        dto.setFilePath(task.getFilePath());
        dto.setRevision(task.getRevision());
        dto.setBranchName(task.getBranchName());
        dto.setParentRevision(task.getParentRevision());
        dto.setParentTaskId(task.getParentTaskId());
        dto.setEngine(task.getEngine());
        dto.setIdempotencyKey(task.getIdempotencyKey());
        dto.setProgressPercent(task.getProgressPercent());
        dto.setProgressStage(task.getProgressStage());
        dto.setProgressDetail(task.getProgressDetail());
        dto.setRetryCount(task.getRetryCount());
        dto.setMaxRetries(task.getMaxRetries());
        dto.setTimeoutSeconds(task.getTimeoutSeconds());
        dto.setCancelRequested(task.getCancelRequested());
        dto.setErrorMessage(task.getErrorMessage());
        dto.setErrorCode(task.getErrorCode());
        dto.setFileUuid(task.getFileUuid());
        dto.setArtifactSha256(task.getArtifactSha256());
        dto.setArtifactSize(task.getArtifactSize());
        dto.setOverwriteScan(task.getOverwriteScan());
        dto.setSkipCallGraph(task.getSkipCallGraph());
        dto.setTriggerSource(task.getTriggerSource());
        dto.setScopeFingerprint(task.getScopeFingerprint());
        dto.setTaskKind(task.getTaskKind() != null ? task.getTaskKind().name() : AuditTask.TaskKind.SCAN.name());
        
        if (task.getResultSummary() != null) {
            dto.setResultSummary(ResultSummaryJson.toBoundedMap(objectMapper, task.getResultSummary()));
        }
        
        return dto;
    }

    private AuditTask convertToEntity(AuditTaskDTO dto, Project project) {
        AuditTask task = new AuditTask();
        task.setProject(project);
        task.setName(dto.getName());
        // 将传入的scanType转换为大写，以匹配枚举常量
        task.setScanType(AuditTask.ScanType.valueOf(dto.getScanType().toUpperCase()));
        task.setFilePath(dto.getFilePath());
        task.setStatus(AuditTask.TaskStatus.pending);
        task.setProgressPercent(0);
        task.setProgressStage("PENDING");
        task.setRetryCount(0);
        task.setMaxRetries(dto.getMaxRetries() != null ? dto.getMaxRetries() : 2);
        task.setTimeoutSeconds(dto.getTimeoutSeconds() != null ? dto.getTimeoutSeconds() : 1800);
        task.setCancelRequested(false);
        task.setRevision(normalizeRevision(dto.getRevision()));
        task.setBranchName(normalizeOptional(dto.getBranchName()));
        task.setParentRevision(normalizeOptional(dto.getParentRevision()));
        task.setParentTaskId(dto.getParentTaskId());
        task.setEngine(normalizeEngine(dto.getEngine()));
        task.setFileUuid(dto.getFileUuid());
        task.setArtifactSha256(dto.getArtifactSha256());
        task.setArtifactSize(dto.getArtifactSize());
        task.setOverwriteScan(dto.getOverwriteScan() != null ? dto.getOverwriteScan() : true);
        task.setSkipCallGraph(dto.getSkipCallGraph() != null ? dto.getSkipCallGraph() : false);
        task.setTriggerSource(dto.getTriggerSource());
        task.setScopeFingerprint(dto.getScopeFingerprint());
        return task;
    }

    private String normalizeRevision(String revision) {
        if (revision == null || revision.trim().isEmpty()) {
            return "latest";
        }
        return revision.trim();
    }

    private String normalizeEngine(String engine) {
        return AnalysisEngineCodes.normalize(engine);
    }

    private String normalizeOptional(String value) {
        return value == null || value.trim().isEmpty() ? null : value.trim();
    }

    private String buildIdempotencyKey(Long projectId, String revision, String engine) {
        return projectId + ":" + revision + ":" + engine;
    }

    private boolean shouldUseScanPipeline(AuditTaskDTO dto) {
        if (dto.getProjectId() == null) {
            return false;
        }
        if (dto.getFilePath() != null && !dto.getFilePath().trim().isEmpty()) {
            return false;
        }
        String scanType = dto.getScanType();
        return scanType == null || "STATIC".equalsIgnoreCase(scanType);
    }
}
