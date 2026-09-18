package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineLanguageSupport;
import com.codeaudit.code_audit_backend.audit.AuditTaskProcessor;
import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.license.LicenseGuard;
import com.codeaudit.code_audit_backend.dto.AuditTaskDTO;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.ScanTaskCreateRequest;
import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptionsCodec;
import com.codeaudit.code_audit_backend.scan.incremental.ScanScopeSnapshot;
import com.codeaudit.code_audit_backend.scan.incremental.ScanScopeVersionService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.Arrays;
import java.util.Optional;

@Service
@RequiredArgsConstructor
public class ScanPipelineService {

    private static final String ENGINE_BUILTIN = "INTERNAL";
    private static final String ENGINE_CODEQL = "CODEQL";

    private final AuditTaskRepository auditTaskRepository;
    private final ProjectService projectService;
    private final ProjectConfigService projectConfigService;
    private final AuditTaskProcessor auditTaskProcessor;
    private final LicenseGuard licenseGuard;
    private final ScanOptionsCodec scanOptionsCodec;
    private final FileInfoService fileInfoService;
    private final CallGraphRuntimeConfig callGraphRuntimeConfig;
    private final ScanScopeVersionService scanScopeVersionService;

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
        boolean overwrite = Boolean.TRUE.equals(request.getOverwrite());
        boolean skipCallGraph = resolveSkipCallGraph(request.getSkipCallGraph(), engine);
        boolean force = Boolean.TRUE.equals(request.getForce());
        boolean bypassSuccessReplay = force || overwrite || isInteractiveRescan(request.getTriggerSource());
        String artifactSha256 = resolveArtifactSha256(request, config);
        ScanOptions persistedOptions = buildPersistedScanOptions(
                config, engine, ScanOptionsCodec.fromRequest(request));

        String idempotencyKey = buildIdempotencyKey(
                request.getProjectId(), revision, engine, artifactSha256,
                persistedOptions.getScopeFingerprint());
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
            if (status == AuditTask.TaskStatus.success && !bypassSuccessReplay
                    && hasReusableScope(persistedOptions)) {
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
                persistedOptions);
        applyVersionLineage(dto, request.getBranchName(), request.getParentRevision(), request.getParentTaskId());
        if (StringUtils.hasText(artifactSha256)) {
            dto.setArtifactSha256(artifactSha256);
        }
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
        ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(request.getProjectId());
        String engine = resolveEngine(request.getEngine(), config);
        String revision = normalizeRevision(request.getRevision());
        boolean force = Boolean.TRUE.equals(request.getForce());
        String artifactSha256 = resolveArtifactSha256(request, config);
        ScanOptions persistedOptions = buildPersistedScanOptions(
                config, engine, ScanOptionsCodec.fromRequest(request));
        String idempotencyKey = buildIdempotencyKey(
                request.getProjectId(), revision, engine, artifactSha256,
                persistedOptions.getScopeFingerprint());

        java.util.Optional<AuditTask> existing =
                auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(idempotencyKey);
        if (existing.isPresent()) {
            AuditTask task = existing.get();
            AuditTask.TaskStatus status = task.getStatus();
            if ((status == AuditTask.TaskStatus.success && hasReusableScope(persistedOptions))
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
        boolean overwrite = Boolean.TRUE.equals(auditTaskDTO.getOverwriteScan());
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
        applyVersionLineage(dto, auditTaskDTO.getBranchName(),
                auditTaskDTO.getParentRevision(), auditTaskDTO.getParentTaskId());
        if (StringUtils.hasText(auditTaskDTO.getFileUuid())) {
            dto.setFileUuid(auditTaskDTO.getFileUuid());
            hydrateArtifactSnapshot(dto, auditTaskDTO.getFileUuid(), auditTaskDTO.getProjectId());
        }
        if (StringUtils.hasText(auditTaskDTO.getFilePath())) {
            dto.setFilePath(auditTaskDTO.getFilePath());
        }
        if (StringUtils.hasText(auditTaskDTO.getArtifactSha256())) {
            dto.setArtifactSha256(auditTaskDTO.getArtifactSha256().trim().toLowerCase());
        }
        if (auditTaskDTO.getArtifactSize() != null) {
            dto.setArtifactSize(auditTaskDTO.getArtifactSize());
        }

        String idempotencyKey = buildIdempotencyKey(
                dto.getProjectId(), revision, engine, dto.getArtifactSha256(), dto.getScopeFingerprint());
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
            if (status == AuditTask.TaskStatus.success && !bypassSuccessReplay
                    && hasReusableScope(dto.getScopeFingerprint())) {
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
            hydrateArtifactSnapshot(dto, config.getFileUuid(), projectId);
        }
        ScanOptions persistedOptions = buildPersistedScanOptions(config, engine, scanOptions);
        dto.setScanOptionsJson(scanOptionsCodec.encode(persistedOptions));
        dto.setScopeFingerprint(persistedOptions.getScopeFingerprint());
        return dto;
    }

    private ScanOptions buildPersistedScanOptions(ProjectConfigDTO config, String engine, ScanOptions scanOptions) {
        ScanOptions persistedOptions = scanOptions != null ? scanOptions : new ScanOptions();
        boolean scanComponentVulnerabilities = config != null
                && Boolean.TRUE.equals(config.getScanComponentVulnerabilities());
        // 保留旧字段用于任务 JSON 兼容，但其值只能由组件漏洞开关派生。
        persistedOptions.setScanDependencies(scanComponentVulnerabilities);
        persistedOptions.setScanComponentVulnerabilities(scanComponentVulnerabilities);
        persistedOptions.setUnzipFileBlacklist(
                config != null && config.getUnzipFileBlacklist() != null
                        ? config.getUnzipFileBlacklist()
                        : "");
        scanScopeVersionService.capture(engine, config != null ? config.getLanguage() : null, persistedOptions);
        ScanScopeSnapshot scopeSnapshot = ScanScopeSnapshot.from(
                engine,
                persistedOptions,
                callGraphRuntimeConfig.resolvedUnpackMaxDepth());
        persistedOptions.setScopeFingerprint(scopeSnapshot.getFingerprint());
        return persistedOptions;
    }

    private AuditTaskDTO createAndEnqueue(AuditTaskDTO dto) {
        return createAndEnqueue(dto, true);
    }

    private AuditTaskDTO createAndEnqueue(AuditTaskDTO dto, boolean respectIdempotency) {
        String revision = normalizeRevision(dto.getRevision());
        String engine = normalizeEngine(dto.getEngine());
        String idempotencyKey = buildIdempotencyKey(
                dto.getProjectId(), revision, engine, dto.getArtifactSha256(), dto.getScopeFingerprint());

        if (respectIdempotency && !StringUtils.hasText(dto.getScopeFingerprint())) {
            // 缺少版本化范围时不能把旧任务当作可复用结果。
            respectIdempotency = false;
        }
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
        task.setBranchName(dto.getBranchName());
        task.setParentRevision(dto.getParentRevision());
        task.setParentTaskId(dto.getParentTaskId());
        task.setEngine(engine);
        task.setIdempotencyKey(respectIdempotency
                ? idempotencyKey
                : idempotencyKey + ":" + System.currentTimeMillis());
        task.setTimeoutSeconds(dto.getTimeoutSeconds() != null ? dto.getTimeoutSeconds() : 3600);
        task.setOverwriteScan(dto.getOverwriteScan() != null ? dto.getOverwriteScan() : true);
        task.setSkipCallGraph(dto.getSkipCallGraph() != null ? dto.getSkipCallGraph() : false);
        task.setTriggerSource(dto.getTriggerSource());
        task.setFileUuid(dto.getFileUuid());
        task.setFilePath(dto.getFilePath());
        task.setArtifactSha256(dto.getArtifactSha256());
        task.setArtifactSize(dto.getArtifactSize());
        task.setScanOptionsJson(dto.getScanOptionsJson());
        task.setScopeFingerprint(dto.getScopeFingerprint());
        task.setStatus(AuditTask.TaskStatus.pending);

        AuditTask saved = auditTaskRepository.save(task);
        auditTaskProcessor.processAuditTask(saved.getId());
        return toDto(saved);
    }

    private String resolveEngine(String requested, ProjectConfigDTO config) {
        String language = config != null ? config.getLanguage() : null;
        if (StringUtils.hasText(requested)) {
            return AnalysisEngineLanguageSupport.resolveEngineForLanguage(requested, language);
        }
        if (config != null && StringUtils.hasText(config.getEngine())) {
            return AnalysisEngineLanguageSupport.resolveEngineForLanguage(config.getEngine(), language);
        }
        return AnalysisEngineLanguageSupport.defaultEngineForLanguage(language);
    }

    private void applyVersionLineage(AuditTaskDTO dto,
                                     String branchName,
                                     String parentRevision,
                                     Long parentTaskId) {
        dto.setBranchName(normalizeOptional(branchName));
        dto.setParentRevision(normalizeOptional(parentRevision));
        dto.setParentTaskId(parentTaskId);
    }

    private String normalizeOptional(String value) {
        return StringUtils.hasText(value) ? value.trim() : null;
    }

    private boolean resolveSkipCallGraph(Boolean requested, String engine) {
        // Language workers own graph construction and persist it after SAST.
        // The existing parser only understands the Java artifact model.
        if (AnalysisEngineCodes.isGoDeep(engine)
                || AnalysisEngineCodes.isPhpSast(engine)
                || AnalysisEngineCodes.isAiMem(engine)
                || AnalysisEngineCodes.isNodeSast(engine)
                || AnalysisEngineCodes.isCsharpSast(engine)) {
            return true;
        }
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
        String normalized = AnalysisEngineCodes.normalize(engine);
        return StringUtils.hasText(normalized) ? normalized : ENGINE_BUILTIN;
    }

    private String buildIdempotencyKey(Long projectId, String revision, String engine) {
        return buildIdempotencyKey(projectId, revision, engine, null);
    }

    private String buildIdempotencyKey(Long projectId, String revision, String engine, String artifactSha256) {
        return buildIdempotencyKey(projectId, revision, engine, artifactSha256, null);
    }

    private String buildIdempotencyKey(Long projectId,
                                       String revision,
                                       String engine,
                                       String artifactSha256,
                                       String scopeFingerprint) {
        String scopePart = StringUtils.hasText(scopeFingerprint)
                ? ":scope=" + scopeFingerprint.trim().toLowerCase()
                : "";
        if (StringUtils.hasText(artifactSha256)) {
            return projectId + ":" + artifactSha256.trim().toLowerCase() + ":" + engine + scopePart;
        }
        return projectId + ":" + revision + ":" + engine + scopePart;
    }

    private boolean hasReusableScope(ScanOptions options) {
        return options != null && StringUtils.hasText(options.getScopeFingerprint());
    }

    private boolean hasReusableScope(String scopeFingerprint) {
        return StringUtils.hasText(scopeFingerprint);
    }

    private String resolveArtifactSha256(ScanTaskCreateRequest request, ProjectConfigDTO config) {
        if (request != null && StringUtils.hasText(request.getContentSha256())) {
            return request.getContentSha256().trim().toLowerCase();
        }
        if (config == null || !StringUtils.hasText(config.getFileUuid())) {
            return null;
        }
        return resolveFileInfo(config.getFileUuid())
                .map(FileInfo::getContentSha256)
                .filter(StringUtils::hasText)
                .map(value -> value.trim().toLowerCase())
                .orElse(null);
    }

    private void hydrateArtifactSnapshot(AuditTaskDTO dto, String fileUuidOrFilename, Long projectId) {
        Optional<FileInfo> fileInfo = resolveFileInfo(fileUuidOrFilename);
        if (!fileInfo.isPresent() && projectId != null) {
            Optional<FileInfo> byProject = fileInfoService.getFileInfoByProjectId(projectId);
            fileInfo = byProject != null ? byProject : Optional.<FileInfo>empty();
        }
        if (!fileInfo.isPresent()) {
            return;
        }
        FileInfo info = fileInfo.get();
        if (StringUtils.hasText(info.getFilePath())) {
            dto.setFilePath(info.getFilePath());
        }
        if (StringUtils.hasText(info.getContentSha256())) {
            dto.setArtifactSha256(info.getContentSha256().trim().toLowerCase());
        }
        dto.setArtifactSize(info.getFileSize());
    }

    private Optional<FileInfo> resolveFileInfo(String fileUuidOrFilename) {
        if (!StringUtils.hasText(fileUuidOrFilename)) {
            return Optional.empty();
        }
        String raw = fileUuidOrFilename.trim();
        Optional<FileInfo> exact = fileInfoService.getFileInfoByUuid(raw);
        if (exact != null && exact.isPresent()) {
            return exact;
        }
        String normalized = raw.replace('\\', '/');
        int slash = normalized.lastIndexOf('/');
        if (slash >= 0) {
            normalized = normalized.substring(slash + 1);
        }
        int dot = normalized.lastIndexOf('.');
        if (dot > 0) {
            Optional<FileInfo> byUuid = fileInfoService.getFileInfoByUuid(normalized.substring(0, dot));
            return byUuid != null ? byUuid : Optional.<FileInfo>empty();
        }
        return Optional.empty();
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
        dto.setBranchName(task.getBranchName());
        dto.setParentRevision(task.getParentRevision());
        dto.setParentTaskId(task.getParentTaskId());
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
        dto.setArtifactSha256(task.getArtifactSha256());
        dto.setArtifactSize(task.getArtifactSize());
        dto.setOverwriteScan(task.getOverwriteScan());
        dto.setSkipCallGraph(task.getSkipCallGraph());
        dto.setTriggerSource(task.getTriggerSource());
        dto.setScanOptionsJson(task.getScanOptionsJson());
        dto.setScopeFingerprint(task.getScopeFingerprint());
        return dto;
    }
}
