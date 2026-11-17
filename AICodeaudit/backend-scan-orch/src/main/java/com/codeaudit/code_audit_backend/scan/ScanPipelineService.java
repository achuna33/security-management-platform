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
import com.codeaudit.code_audit_backend.service.ComponentIgnoreRuleService;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptionsCodec;
import com.codeaudit.code_audit_backend.scan.incremental.ScanScopeSnapshot;
import com.codeaudit.code_audit_backend.scan.incremental.ScanScopeVersionService;
import com.codeaudit.code_audit_backend.utils.archive.ComponentIgnoreMatcher;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.Arrays;
import java.util.Optional;

@Slf4j
@Service
@RequiredArgsConstructor
public class ScanPipelineService {

    private static final String ENGINE_BUILTIN = "INTERNAL";
    private static final String ENGINE_CODEQL = "CODEQL";
    static final String POLYGLOT_FANOUT_TRIGGER = "polyglot-fanout";

    private final AuditTaskRepository auditTaskRepository;
    private final ProjectService projectService;
    private final ProjectConfigService projectConfigService;
    private final AuditTaskProcessor auditTaskProcessor;
    private final LicenseGuard licenseGuard;
    private final ScanOptionsCodec scanOptionsCodec;
    private final FileInfoService fileInfoService;
    private final CallGraphRuntimeConfig callGraphRuntimeConfig;
    private final ScanScopeVersionService scanScopeVersionService;
    private final ArtifactLanguageDetectionService artifactLanguageDetectionService;

    /** 组件忽略名单：任务创建时冻结（scan-orch-app 最小装配时为 null，降级空名单）。 */
    @Autowired(required = false)
    private ComponentIgnoreRuleService componentIgnoreRuleService;

    /** M3/TODO-098：制品事实驱动的多引擎 fan-out 开关（用户显式指定引擎时不 fan-out）。 */
    @org.springframework.beans.factory.annotation.Value("${analysis.polyglot-fanout-enabled:true}")
    private boolean polyglotFanoutEnabled;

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
        AuditTaskDTO primary = createAndEnqueue(dto, !force && !bypassSuccessReplay);
        maybeFanOutPolyglotTasks(primary, config, request.getEngine());
        return ScanTaskCreateResult.created(primary);
    }

    /**
     * M3/TODO-098：制品事实驱动的引擎 fan-out。
     *
     * <p>用户未显式指定引擎时（engine 参数为空），按制品内容探测语言集合，
     * 为「非主语言」派生次引擎任务（buildadmin 形态：PHP 主 + web/ 子目录 Vue → 追加 NODE_SAST）。
     * 用户显式选择了引擎则尊重其选择，不做 fan-out；fan-out 产生的任务 triggerSource=
     * {@value #POLYGLOT_FANOUT_TRIGGER}，自身不再级联。子任务幂等语义见
     * {@link #createOrReuseFanOutTask}（健康复用、终态失败重建）。
     */
    void maybeFanOutPolyglotTasks(AuditTaskDTO primary, ProjectConfigDTO config, String explicitlyRequestedEngine) {
        if (!polyglotFanoutEnabled || primary == null) {
            return;
        }
        if (StringUtils.hasText(explicitlyRequestedEngine)) {
            return; // 显式指定引擎 = 用户意图，尊重之
        }
        if (POLYGLOT_FANOUT_TRIGGER.equals(primary.getTriggerSource())) {
            return; // fan-out 任务不再级联
        }
        if (!StringUtils.hasText(primary.getFilePath())) {
            return; // 无本地制品路径（CI 直传等场景）不探测
        }
        java.nio.file.Path artifactPath = java.nio.file.Paths.get(primary.getFilePath());
        if (!java.nio.file.Files.exists(artifactPath)) {
            return;
        }
        ArtifactLanguageDetectionService.DetectionResult detection;
        try {
            detection = artifactLanguageDetectionService.detect(artifactPath);
        } catch (Exception e) {
            return; // 探测失败不阻塞主任务
        }
        if (detection == null || detection.getLanguages().isEmpty()) {
            return;
        }
        String projectLanguage = config != null ? config.getLanguage() : null;
        String primaryEngine = normalizeEngine(primary.getEngine());
        for (String language : detection.getLanguages()) {
            if (language.equalsIgnoreCase(projectLanguage)) {
                continue;
            }
            String secondaryEngine;
            try {
                secondaryEngine = AnalysisEngineLanguageSupport.defaultEngineForLanguage(language);
            } catch (Exception e) {
                continue;
            }
            if (!StringUtils.hasText(secondaryEngine)
                    || secondaryEngine.equals(primaryEngine)
                    || !AnalysisEngineLanguageSupport.supports(secondaryEngine, language)) {
                continue;
            }
            try {
                AuditTaskDTO secondary = buildDto(
                        primary.getProjectId(), config, secondaryEngine,
                        primary.getRevision(), Boolean.TRUE.equals(primary.getOverwriteScan()),
                        Boolean.TRUE.equals(primary.getSkipCallGraph()),
                        (StringUtils.hasText(primary.getName()) ? primary.getName() : "scan")
                                + " [" + language + "/" + secondaryEngine + "]",
                        primary.getTimeoutSeconds(), POLYGLOT_FANOUT_TRIGGER);
                secondary.setFileUuid(primary.getFileUuid());
                secondary.setFilePath(primary.getFilePath());
                secondary.setArtifactSha256(primary.getArtifactSha256());
                secondary.setArtifactSize(primary.getArtifactSize());
                AuditTaskDTO created = createOrReuseFanOutTask(secondary);
                log.info("[PolyglotFanOut] 次语言引擎任务已派生 projectId={} engine={} language={} taskId={}",
                        primary.getProjectId(), secondaryEngine, language, created.getId());
            } catch (Exception e) {
                log.warn("[PolyglotFanOut] 次语言引擎任务派生失败 projectId={} language={} engine={} reason={}",
                        primary.getProjectId(), language, secondaryEngine, e.getMessage());
            }
        }
    }

    /**
     * fan-out 子任务落库：健康状态（pending/running/success）按幂等键复用（重复提交去重、
     * 成功结果复用）；终态失败（failed/timeout/cancelled）不得静默复用——同制品重扫时
     * 复用死子任务会让次语言扫描永久缺失（TODO-184：项目 87 的 NODE_SAST 子任务在
     * worker 通道故障时代失败一次后，其后每次同制品重扫都复用失败任务、无任何新扫描）。
     * 按主任务强制重扫语义重建新任务重跑（幂等键时间戳后缀，必落新行）。
     */
    private AuditTaskDTO createOrReuseFanOutTask(AuditTaskDTO secondary) {
        String idempotencyKey = buildIdempotencyKey(
                secondary.getProjectId(), normalizeRevision(secondary.getRevision()),
                normalizeEngine(secondary.getEngine()), secondary.getArtifactSha256(),
                secondary.getScopeFingerprint());
        java.util.Optional<AuditTask> existing =
                auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(idempotencyKey);
        if (existing.isPresent()) {
            AuditTask.TaskStatus status = existing.get().getStatus();
            if (status == AuditTask.TaskStatus.pending || status == AuditTask.TaskStatus.running
                    || status == AuditTask.TaskStatus.success) {
                return toDto(existing.get());
            }
            log.info("[PolyglotFanOut] 历史次语言任务已终态失败 status={} taskId={}，重建新任务重跑",
                    status, existing.get().getId());
        }
        return createAndEnqueue(secondary, false);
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
        AuditTaskDTO primary = createAndEnqueue(dto, false);
        maybeFanOutPolyglotTasks(primary, config, null);
        return primary;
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

        AuditTaskDTO primaryTask = createAndEnqueue(dto, !bypassSuccessReplay);
        maybeFanOutPolyglotTasks(primaryTask, config, auditTaskDTO.getEngine());
        return primaryTask;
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
        boolean analyzeDependencyCode = config != null
                && Boolean.TRUE.equals(config.getAnalyzeDependencyCode());
        // 保留旧字段用于任务 JSON 兼容；scanDependencies = 依赖代码进分析（analyzeDependencyCode 单独决定）。
        persistedOptions.setScanDependencies(analyzeDependencyCode);
        persistedOptions.setScanComponentVulnerabilities(scanComponentVulnerabilities);
        persistedOptions.setAnalyzeDependencyCode(analyzeDependencyCode);
        persistedOptions.setUnzipFileBlacklist(
                config != null && config.getUnzipFileBlacklist() != null
                        ? config.getUnzipFileBlacklist()
                        : "");
        // 依赖代码扫描模式冻结（analyzeDependencyCode 开启时生效；CUSTOM 规则进指纹——变化触发全量重扫）
        String depScanMode = config != null && config.getDependencyScanMode() != null
                ? com.codeaudit.code_audit_backend.utils.archive.DependencyScanModes
                        .normalize(config.getDependencyScanMode())
                : com.codeaudit.code_audit_backend.utils.archive.DependencyScanModes.ALL;
        persistedOptions.setDependencyScanMode(depScanMode);
        persistedOptions.setDependencyCustomPatterns(
                config != null ? config.getDependencyCustomPatterns() : null);
        freezeComponentIgnoreRules(persistedOptions,
                com.codeaudit.code_audit_backend.utils.archive.DependencyScanModes.CUSTOM.equals(depScanMode));
        scanScopeVersionService.capture(engine, config != null ? config.getLanguage() : null, persistedOptions);
        ScanScopeSnapshot scopeSnapshot = ScanScopeSnapshot.from(
                engine,
                persistedOptions,
                callGraphRuntimeConfig.resolvedUnpackMaxDepth());
        persistedOptions.setScopeFingerprint(scopeSnapshot.getFingerprint());
        return persistedOptions;
    }

    /**
     * 组件忽略名单冻结进任务：目录前缀追加到 unzipFileBlacklist（黑名单/指纹/worker 统一生效），
     * jar 名主干单独存 componentIgnoreJarStems 并进扫描范围指纹——名单变化触发全量重扫。
     * CUSTOM 白名单模式下忽略名单不参与（白名单即完整规则），冻结为空。
     */
    private void freezeComponentIgnoreRules(ScanOptions persistedOptions, boolean dependencyCustomMode) {
        persistedOptions.setComponentIgnoreJarStems(java.util.Collections.<String>emptyList());
        if (dependencyCustomMode) {
            return;
        }
        ComponentIgnoreMatcher matcher = ComponentIgnoreMatcher.empty();
        if (componentIgnoreRuleService != null) {
            try {
                matcher = ComponentIgnoreMatcher.fromRules(componentIgnoreRuleService.findEnabledEntries());
            } catch (Exception ex) {
                log.warn("组件忽略名单加载失败，任务按无名单冻结: {}", ex.getMessage());
            }
        }
        if (matcher.isEmpty()) {
            return;
        }
        String existing = persistedOptions.getUnzipFileBlacklist() != null
                ? persistedOptions.getUnzipFileBlacklist() : "";
        String joinedPrefixes = String.join(",", matcher.directoryPrefixes());
        persistedOptions.setUnzipFileBlacklist(
                existing.isEmpty() ? joinedPrefixes : existing + "," + joinedPrefixes);
        persistedOptions.setComponentIgnoreJarStems(
                new java.util.ArrayList<String>(matcher.jarStems()));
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
                || AnalysisEngineCodes.isCsharpSast(engine)
                || AnalysisEngineCodes.isPythonSast(engine)
                || AnalysisEngineCodes.isCppSast(engine)) {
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
