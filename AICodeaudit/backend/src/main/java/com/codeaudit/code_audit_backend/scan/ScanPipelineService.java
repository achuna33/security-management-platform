package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.audit.AuditTaskProcessor;
import com.codeaudit.code_audit_backend.license.LicenseGuard;
import com.codeaudit.code_audit_backend.dto.AuditTaskDTO;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.ScanTaskCreateRequest;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptionsCodec;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.Arrays;

@Service
@RequiredArgsConstructor
public class ScanPipelineService {

    private static final String ENGINE_BUILTIN = "INTERNAL";
    private static final String ENGINE_CODEQL = "CODEQL";
    private static final String CONFIG_BUILTIN = "内置引擎";

    private final AuditTaskRepository auditTaskRepository;
    private final ProjectService projectService;
    private final ProjectConfigService projectConfigService;
    private final AuditTaskProcessor auditTaskProcessor;
    private final LicenseGuard licenseGuard;
    private final ScanOptionsCodec scanOptionsCodec;

    public AuditTaskDTO createScanTask(ScanTaskCreateRequest request) {
        return createScanTaskResult(request).getTask();
    }

    public ScanTaskCreateResult createScanTaskResult(ScanTaskCreateRequest request) {
        licenseGuard.requireValid();
        if (request.getProjectId() == null) {
            throw new IllegalArgumentException("projectId 不能为空");
        }

        boolean projectBusy = auditTaskRepository.existsByProjectIdAndStatusIn(
                request.getProjectId(),
                Arrays.asList(AuditTask.TaskStatus.pending, AuditTask.TaskStatus.running)
        );

        ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(request.getProjectId());
        String engine = resolveEngine(request.getEngine(), config);
        String revision = normalizeRevision(request.getRevision());
        boolean overwrite = request.getOverwrite() == null || Boolean.TRUE.equals(request.getOverwrite());
        boolean skipCallGraph = resolveSkipCallGraph(request.getSkipCallGraph(), engine);
        boolean force = Boolean.TRUE.equals(request.getForce());
        boolean bypassSuccessReplay = force || overwrite || isInteractiveRescan(request.getTriggerSource());

        String idempotencyKey = buildIdempotencyKey(request.getProjectId(), revision, engine);
        java.util.Optional<AuditTask> existing =
                auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(idempotencyKey);
        if (existing.isPresent()) {
            AuditTask task = existing.get();
            AuditTask.TaskStatus status = task.getStatus();
            if (status == AuditTask.TaskStatus.pending || status == AuditTask.TaskStatus.running) {
                if (bypassSuccessReplay) {
                    throw new IllegalStateException("该项目已有进行中的扫描任务，请等待完成后再重扫");
                }
                return ScanTaskCreateResult.replayed(toDto(task));
            }
            if (status == AuditTask.TaskStatus.success && !bypassSuccessReplay) {
                return ScanTaskCreateResult.replayed(toDto(task));
            }
            boolean terminalFailure = status == AuditTask.TaskStatus.failed
                    || status == AuditTask.TaskStatus.timeout
                    || status == AuditTask.TaskStatus.cancelled;
            if (terminalFailure && !force) {
                return ScanTaskCreateResult.replayed(toDto(task));
            }
        }

        if (projectBusy) {
            java.util.Optional<AuditTask> active = auditTaskRepository.findTopByProjectIdAndStatusInOrderByIdDesc(
                    request.getProjectId(),
                    Arrays.asList(AuditTask.TaskStatus.pending, AuditTask.TaskStatus.running)
            );
            if (active.isPresent()) {
                AuditTask running = active.get();
                if (idempotencyKey.equals(running.getIdempotencyKey())) {
                    return ScanTaskCreateResult.replayed(toDto(running));
                }
                throw new IllegalStateException("该项目已有进行中的扫描任务，请稍后再试");
            }
        }

        AuditTaskDTO dto = buildDto(request.getProjectId(), config, engine, revision, overwrite, skipCallGraph,
                request.getName(), request.getTimeoutSeconds(), request.getTriggerSource(),
                ScanOptionsCodec.fromRequest(request));
        return ScanTaskCreateResult.created(createAndEnqueue(dto, !force && !bypassSuccessReplay));
    }

    /** Web UI / 手动触发的扫描应执行新任务，而非复用历史 success 结果。 */
    private boolean isInteractiveRescan(String triggerSource) {
        if (!StringUtils.hasText(triggerSource)) {
            return false;
        }
        String source = triggerSource.trim().toLowerCase();
        return "web-ui".equals(source) || "auto-audit".equals(source);
    }

    /**
     * 仅做幂等查询，不创建任务。供 CI ingest 在上传制品前短路复用已有任务。
     */
    public ScanTaskCreateResult tryReplayExistingTask(ScanTaskCreateRequest request) {
        if (request.getProjectId() == null) {
            return null;
        }
        String engine = resolveEngine(request.getEngine(),
                projectConfigService.getProjectConfigByProjectId(request.getProjectId()));
        String revision = normalizeRevision(request.getRevision());
        boolean force = Boolean.TRUE.equals(request.getForce());
        String idempotencyKey = buildIdempotencyKey(request.getProjectId(), revision, engine);

        java.util.Optional<AuditTask> existing =
                auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(idempotencyKey);
        if (existing.isPresent()) {
            AuditTask task = existing.get();
            AuditTask.TaskStatus status = task.getStatus();
            if (status == AuditTask.TaskStatus.success
                    || status == AuditTask.TaskStatus.pending
                    || status == AuditTask.TaskStatus.running) {
                return ScanTaskCreateResult.replayed(toDto(task));
            }
            boolean terminalFailure = status == AuditTask.TaskStatus.failed
                    || status == AuditTask.TaskStatus.timeout
                    || status == AuditTask.TaskStatus.cancelled;
            if (terminalFailure && !force) {
                return ScanTaskCreateResult.replayed(toDto(task));
            }
        }

        boolean projectBusy = auditTaskRepository.existsByProjectIdAndStatusIn(
                request.getProjectId(),
                Arrays.asList(AuditTask.TaskStatus.pending, AuditTask.TaskStatus.running)
        );
        if (projectBusy) {
            java.util.Optional<AuditTask> active = auditTaskRepository.findTopByProjectIdAndStatusInOrderByIdDesc(
                    request.getProjectId(),
                    Arrays.asList(AuditTask.TaskStatus.pending, AuditTask.TaskStatus.running)
            );
            if (active.isPresent()) {
                AuditTask running = active.get();
                if (idempotencyKey.equals(running.getIdempotencyKey())) {
                    return ScanTaskCreateResult.replayed(toDto(running));
                }
                throw new IllegalStateException("该项目已有进行中的扫描任务，请稍后再试");
            }
        }
        return null;
    }

    /**
     * Web UI auto-audit 桥接：调用图已由前端单独解析，仅跑 SAST 阶段。
     */
    public AuditTaskDTO createAutoAuditTask(long projectId) {
        ScanTaskCreateRequest request = new ScanTaskCreateRequest();
        request.setProjectId(projectId);
        request.setRevision("latest");
        request.setOverwrite(false);
        request.setSkipCallGraph(true);
        request.setTriggerSource("auto-audit");
        request.setName("auto-audit-" + System.currentTimeMillis());

        boolean projectBusy = auditTaskRepository.existsByProjectIdAndStatusIn(
                projectId,
                Arrays.asList(AuditTask.TaskStatus.pending, AuditTask.TaskStatus.running)
        );
        if (projectBusy) {
            throw new IllegalStateException("该项目已有进行中的扫描任务，请稍后再试");
        }

        ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
        String engine = resolveEngine(null, config);
        AuditTaskDTO dto = buildDto(
                projectId, config, engine, "latest", false, true,
                request.getName(), null, "auto-audit");
        return createAndEnqueue(dto, false);
    }

    public AuditTaskDTO createFromAuditTaskDto(AuditTaskDTO auditTaskDTO) {
        if (auditTaskDTO.getProjectId() == null) {
            throw new IllegalArgumentException("projectId 不能为空");
        }

        boolean projectBusy = auditTaskRepository.existsByProjectIdAndStatusIn(
                auditTaskDTO.getProjectId(),
                Arrays.asList(AuditTask.TaskStatus.pending, AuditTask.TaskStatus.running)
        );
        if (projectBusy) {
            throw new IllegalStateException("该项目已有进行中的扫描任务，请稍后再试");
        }

        ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(auditTaskDTO.getProjectId());
        String engine = resolveEngine(auditTaskDTO.getEngine(), config);
        String revision = normalizeRevision(auditTaskDTO.getRevision());
        boolean overwrite = auditTaskDTO.getOverwriteScan() == null
                || Boolean.TRUE.equals(auditTaskDTO.getOverwriteScan());
        boolean skipCallGraph = auditTaskDTO.getSkipCallGraph() != null
                && Boolean.TRUE.equals(auditTaskDTO.getSkipCallGraph());
        if (auditTaskDTO.getSkipCallGraph() == null) {
            skipCallGraph = resolveSkipCallGraph(null, engine);
        }

        AuditTaskDTO dto = buildDto(
                auditTaskDTO.getProjectId(),
                config,
                engine,
                revision,
                overwrite,
                skipCallGraph,
                auditTaskDTO.getName(),
                auditTaskDTO.getTimeoutSeconds(),
                auditTaskDTO.getTriggerSource()
        );
        if (StringUtils.hasText(auditTaskDTO.getFileUuid())) {
            dto.setFileUuid(auditTaskDTO.getFileUuid());
        }

        String idempotencyKey = buildIdempotencyKey(dto.getProjectId(), revision, engine);
        boolean bypassSuccessReplay = Boolean.TRUE.equals(auditTaskDTO.getOverwriteScan())
                || isInteractiveRescan(auditTaskDTO.getTriggerSource());
        java.util.Optional<AuditTask> existing =
                auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(idempotencyKey);
        if (existing.isPresent()) {
            AuditTask task = existing.get();
            AuditTask.TaskStatus status = task.getStatus();
            if (status == AuditTask.TaskStatus.pending || status == AuditTask.TaskStatus.running) {
                return toDto(task);
            }
            if (status == AuditTask.TaskStatus.success && !bypassSuccessReplay) {
                return toDto(task);
            }
        }

        return createAndEnqueue(dto, !bypassSuccessReplay);
    }

    private AuditTaskDTO buildDto(
            Long projectId,
            ProjectConfigDTO config,
            String engine,
            String revision,
            boolean overwrite,
            boolean skipCallGraph,
            String name,
            Integer timeoutSeconds,
            String triggerSource) {
        return buildDto(projectId, config, engine, revision, overwrite, skipCallGraph,
                name, timeoutSeconds, triggerSource, null);
    }

    private AuditTaskDTO buildDto(
            Long projectId,
            ProjectConfigDTO config,
            String engine,
            String revision,
            boolean overwrite,
            boolean skipCallGraph,
            String name,
            Integer timeoutSeconds,
            String triggerSource,
            ScanOptions scanOptions) {
        AuditTaskDTO dto = new AuditTaskDTO();
        dto.setProjectId(projectId);
        dto.setName(StringUtils.hasText(name) ? name.trim() : "scan-" + revision);
        dto.setScanType(AuditTask.ScanType.STATIC.name());
        dto.setRevision(revision);
        dto.setEngine(engine);
        dto.setTimeoutSeconds(timeoutSeconds != null ? timeoutSeconds : 3600);
        dto.setOverwriteScan(overwrite);
        dto.setSkipCallGraph(skipCallGraph);
        dto.setTriggerSource(StringUtils.hasText(triggerSource) ? triggerSource.trim() : "api");
        if (config != null && StringUtils.hasText(config.getFileUuid())) {
            dto.setFileUuid(config.getFileUuid());
        }
        if (scanOptions != null) {
            dto.setScanOptionsJson(scanOptionsCodec.encode(scanOptions));
        }
        return dto;
    }

    private AuditTaskDTO createAndEnqueue(AuditTaskDTO dto) {
        return createAndEnqueue(dto, true);
    }

    private AuditTaskDTO createAndEnqueue(AuditTaskDTO dto, boolean respectIdempotency) {
        String revision = normalizeRevision(dto.getRevision());
        String engine = normalizeEngine(dto.getEngine());
        String idempotencyKey = buildIdempotencyKey(dto.getProjectId(), revision, engine);

        if (respectIdempotency) {
            java.util.Optional<AuditTask> existing =
                    auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(idempotencyKey);
            if (existing.isPresent()) {
                return toDto(existing.get());
            }
        }

        com.codeaudit.code_audit_backend.model.Project project =
                projectService.getProjectEntityById(dto.getProjectId());
        AuditTask task = new AuditTask();
        task.setProject(project);
        task.setName(dto.getName());
        task.setScanType(AuditTask.ScanType.STATIC);
        task.setRevision(revision);
        task.setEngine(engine);
        task.setIdempotencyKey(respectIdempotency
                ? idempotencyKey
                : idempotencyKey + ":" + System.currentTimeMillis());
        task.setTimeoutSeconds(dto.getTimeoutSeconds() != null ? dto.getTimeoutSeconds() : 3600);
        task.setOverwriteScan(dto.getOverwriteScan() != null ? dto.getOverwriteScan() : true);
        task.setSkipCallGraph(dto.getSkipCallGraph() != null ? dto.getSkipCallGraph() : false);
        task.setTriggerSource(dto.getTriggerSource());
        task.setFileUuid(dto.getFileUuid());
        task.setScanOptionsJson(dto.getScanOptionsJson());
        task.setStatus(AuditTask.TaskStatus.pending);

        AuditTask saved = auditTaskRepository.save(task);
        auditTaskProcessor.processAuditTask(saved.getId());
        return toDto(saved);
    }

    private String resolveEngine(String requested, ProjectConfigDTO config) {
        if (StringUtils.hasText(requested)) {
            return normalizeEngine(requested);
        }
        if (config != null && StringUtils.hasText(config.getEngine())) {
            String cfg = config.getEngine().trim();
            if (ENGINE_CODEQL.equalsIgnoreCase(cfg) || "codeql".equalsIgnoreCase(cfg)) {
                return ENGINE_CODEQL;
            }
            return ENGINE_BUILTIN;
        }
        return ENGINE_BUILTIN;
    }

    private boolean resolveSkipCallGraph(Boolean requested, String engine) {
        if (requested != null) {
            return requested.booleanValue();
        }
        return ENGINE_CODEQL.equalsIgnoreCase(engine);
    }

    private String normalizeRevision(String revision) {
        if (revision == null || revision.trim().isEmpty()) {
            return "latest";
        }
        return revision.trim();
    }

    private String normalizeEngine(String engine) {
        if (engine == null) {
            return ENGINE_BUILTIN;
        }
        String e = engine.trim();
        if (e.isEmpty()) {
            return ENGINE_BUILTIN;
        }
        if (ENGINE_CODEQL.equalsIgnoreCase(e) || "codeql".equalsIgnoreCase(e)) {
            return ENGINE_CODEQL;
        }
        if (CONFIG_BUILTIN.equals(e) || "builtin".equalsIgnoreCase(e) || "internal".equalsIgnoreCase(e)) {
            return ENGINE_BUILTIN;
        }
        return e.toUpperCase();
    }

    private String buildIdempotencyKey(Long projectId, String revision, String engine) {
        return projectId + ":" + revision + ":" + engine;
    }

    private AuditTaskDTO toDto(AuditTask task) {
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
        dto.setEngine(task.getEngine());
        dto.setIdempotencyKey(task.getIdempotencyKey());
        dto.setProgressPercent(task.getProgressPercent());
        dto.setProgressStage(task.getProgressStage());
        dto.setRetryCount(task.getRetryCount());
        dto.setMaxRetries(task.getMaxRetries());
        dto.setTimeoutSeconds(task.getTimeoutSeconds());
        dto.setCancelRequested(task.getCancelRequested());
        dto.setErrorMessage(task.getErrorMessage());
        dto.setFileUuid(task.getFileUuid());
        dto.setOverwriteScan(task.getOverwriteScan());
        dto.setSkipCallGraph(task.getSkipCallGraph());
        dto.setTriggerSource(task.getTriggerSource());
        dto.setScanOptionsJson(task.getScanOptionsJson());
        return dto;
    }
}
