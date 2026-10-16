package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import com.codeaudit.code_audit_backend.scan.CallGraphParseService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

@Service
@RequiredArgsConstructor
@Slf4j
public class IncrementalScanPlanner {

    private final IncrementalScanProperties properties;
    private final AuditTaskRepository auditTaskRepository;
    private final ArtifactManifestCacheService artifactManifestCacheService;
    private final ArtifactDiffService artifactDiffService;
    private final IncrementalImpactService incrementalImpactService;
    private final CallGraphParseService callGraphParseService;
    private final ProjectScanModeService projectScanModeService;
    private final ProjectComponentRepository projectComponentRepository;
    private final ScanOptionsCodec scanOptionsCodec;
    private final IncrementalScanRuntimeMetrics runtimeMetrics;
    private final CallGraphRuntimeConfig callGraphRuntimeConfig;

    public IncrementalScanPlan plan(Long projectId,
                                    Long targetTaskId,
                                    Path currentArtifactPath,
                                    ScanOptions options,
                                    String triggerSource) {
        long startedAt = System.nanoTime();
        IncrementalScanPlan plan = doPlan(
                projectId, targetTaskId, currentArtifactPath, options, triggerSource);
        runtimeMetrics.recordPlan(
                options != null ? options.getScanMode() : null,
                plan,
                System.nanoTime() - startedAt);
        log.info("event=incremental.plan.completed projectId={} taskId={} requestedMode={} "
                        + "effectiveMode={} baselineTaskId={} changedFiles={} impactedMethods={} "
                        + "impactedClasses={} fallbackCode={} elapsedMs={}",
                projectId,
                targetTaskId,
                options != null ? options.getScanMode() : null,
                plan != null ? plan.getMode() : null,
                plan != null ? plan.getBaselineTaskId() : null,
                plan != null ? plan.safeChangedFiles().size() : 0,
                plan != null ? plan.safeImpactMethodIds().size() : 0,
                plan != null ? plan.safeImpactClassNames().size() : 0,
                plan != null && plan.getMode() == IncrementalScanMode.FULL
                        ? runtimeMetrics.fallbackCode(plan.getReason())
                        : null,
                (System.nanoTime() - startedAt) / 1_000_000L);
        return plan;
    }

    private IncrementalScanPlan doPlan(Long projectId,
                                       Long targetTaskId,
                                       Path currentArtifactPath,
                                       ScanOptions options,
                                       String triggerSource) {
        if (projectScanModeService.isFirstScan(projectId)) {
            warmCurrentManifest(targetTaskId, currentArtifactPath);
            return IncrementalScanPlan.fullScan("项目首次扫描");
        }
        ScanOptions effective = resolveOptions(projectId, options);

        // T2-10/TODO-149：全局 kill switch——单点强制全量，压过项目默认/任务显式 incremental，
        // 一键回退口径（含 IDENTICAL 复用快路径，本门在其之前）
        if (!properties.isEnabled()) {
            return IncrementalScanPlan.fullScan("增量扫描全局停用（kill switch scan.incremental.enabled=false），回退全量");
        }
        if (effective.requestsFull()) {
            return IncrementalScanPlan.fullScan("scanMode=full 显式全量");
        }
        if (!effective.requestsIncremental()) {
            return IncrementalScanPlan.fullScan("非增量扫描请求");
        }
        if (ScanOptions.MODE_AUTO.equalsIgnoreCase(normalize(effective.getScanMode()))
                && !isCiTrigger(triggerSource)) {
            return IncrementalScanPlan.fullScan("auto 模式仅对 CI 触发启用增量");
        }

        AuditTask targetTask = targetTaskId != null ? findTaskById(targetTaskId) : null;
        ScanOptions currentOptions = mergeRuntimeScopeVersions(
                decodeScanOptions(targetTask), effective);
        AuditTask baselineTask;
        try {
            baselineTask = resolveBaselineTask(projectId, targetTaskId, effective, targetTask);
        } catch (Exception ex) {
            log.warn("增量扫描基线查询失败，回退全量 projectId={} taskId={}: {}",
                    projectId, targetTaskId, ex.getMessage());
            return IncrementalScanPlan.fullScan("基线任务查询异常，回退全量");
        }
        if (baselineTask == null) {
            return IncrementalScanPlan.fullScan("无可用基线任务");
        }

        if (currentArtifactPath == null) {
            return IncrementalScanPlan.fullScan("当前任务制品缺失，回退全量");
        }

        try {
            ScanOptions baselineOptions = decodeScanOptions(baselineTask);
            ScanScopeSnapshot currentScope = scanScope(targetTask, currentOptions);
            ScanScopeSnapshot baselineScope = scanScope(baselineTask, baselineOptions);
            if (!currentScope.isComplete() || !baselineScope.isComplete()) {
                return IncrementalScanPlan.fullScan("扫描配置快照缺失，回退全量");
            }
            if (!baselineScope.compatibleWith(currentScope)) {
                return IncrementalScanPlan.fullScan("扫描配置快照不一致，回退全量");
            }
            List<String> blackList = currentScope.getBlacklistPatterns();
            Map<String, String> baselineManifest = artifactManifestCacheService
                    .loadCached(baselineTask, blackList)
                    .orElse(null);
            if (baselineManifest == null) {
                Path baselineArtifactPath = resolveArtifactPath(baselineTask);
                if (baselineArtifactPath == null) {
                    return IncrementalScanPlan.fullScan("基线任务制品和 Manifest 缓存均缺失，回退全量");
                }
                baselineManifest = artifactManifestCacheService.getOrBuild(
                        baselineTask, baselineArtifactPath, blackList);
            }
            Map<String, String> currentManifest = artifactManifestCacheService.getOrBuild(
                    targetTask, currentArtifactPath, blackList);

            if (manifestsIdentical(baselineManifest, currentManifest)) {
                if (!artifactSha256Matches(baselineTask, targetTask)) {
                    return IncrementalScanPlan.fullScan("制品内容哈希不一致，不能 IDENTICAL 复用");
                }
                if (properties.isIdenticalArtifactFastPath()) {
                    return IncrementalScanPlan.identicalReplay(
                            baselineTask.getId(),
                            "制品哈希和扫描配置快照一致，复用基线结果");
                }
                return IncrementalScanPlan.fullScan("制品一致，但 IDENTICAL 快路径未启用，回退全量");
            }

            ArtifactDiffService.ArtifactDiff diff = artifactDiffService.diff(baselineManifest, currentManifest);
            if (diff.dependencyManifestChanged()) {
                return IncrementalScanPlan.fullScan("依赖/classpath 清单变化，调用目标集合需全量重建");
            }
            if (diff.callGraphSemanticConfigChanged()) {
                return IncrementalScanPlan.fullScan("框架/反射配置变化，调用目标集合需全量重建");
            }
            if (diff.codeAddedOrDeleted()) {
                return IncrementalScanPlan.fullScan("代码新增或删除可能改变继承、重载或动态目标集合");
            }
            List<String> changedFiles = resolveChangedFiles(effective, diff, currentManifest);
            changedFiles = IncrementalArtifactSubsetBuilder.collapseBytecodeWhenSourceChanged(changedFiles);
            if (changedFiles.isEmpty() && diff.getDeleted().isEmpty()) {
                return IncrementalScanPlan.fullScan("未检测到可扫描的变更文件");
            }

            int affectedEntryCount = diff.getChanged().size() + diff.getDeleted().size();
            if (affectedEntryCount > properties.getMaxChangedFilesForIncremental()) {
                return IncrementalScanPlan.fullScan("变更文件数超过阈值: " + affectedEntryCount);
            }
            if (diff.getChangeRatio() > properties.getMaxChangeRatioForIncremental()) {
                return IncrementalScanPlan.fullScan("变更占比超过阈值: " + diff.getChangeRatio());
            }

            IncrementalImpactService.ImpactSet impact = incrementalImpactService.computeImpact(projectId, changedFiles);
            return IncrementalScanPlan.builder()
                    .mode(IncrementalScanMode.INCREMENTAL)
                    .baselineTaskId(baselineTask.getId())
                    .changedFiles(changedFiles)
                    .addedFiles(diff.getAdded())
                    .modifiedFiles(diff.getModified())
                    .deletedFiles(diff.getDeleted())
                    .impactMethodIds(impact.getMethodIds())
                    .impactClassNames(impact.getClassNames())
                    .changeRatio(diff.getChangeRatio())
                    .dependencyManifestChanged(diff.dependencyManifestChanged())
                    .componentBaselineReusable(canReuseComponentBaseline(
                            baselineTask, currentOptions, true))
                    .reason("影响面增量扫描")
                    .build();
        } catch (Exception e) {
            log.warn("增量扫描规划失败，回退全量 projectId={}: {}", projectId, e.getMessage());
            return IncrementalScanPlan.fullScan("规划异常: " + e.getMessage());
        }
    }

    private ScanOptions resolveOptions(Long projectId, ScanOptions options) {
        ScanOptions effective = options != null ? options : new ScanOptions();
        if (!StringUtils.hasText(effective.getScanMode())) {
            effective.setScanMode(projectScanModeService.resolveEffectiveScanMode(projectId, options));
        }
        return effective;
    }

    /**
     * 任务创建时保存的是历史快照；流水线开始执行前重新采集的语义版本必须覆盖它，
     * 否则规则/调用图热更新仍可能命中 identical replay。
     */
    private ScanOptions mergeRuntimeScopeVersions(ScanOptions persisted, ScanOptions runtime) {
        ScanOptions current = persisted != null ? persisted : new ScanOptions();
        if (runtime == null) {
            return current;
        }
        if (StringUtils.hasText(runtime.getRuleSetVersion())) {
            current.setRuleSetVersion(runtime.getRuleSetVersion());
        }
        if (StringUtils.hasText(runtime.getAnalysisModelVersion())) {
            current.setAnalysisModelVersion(runtime.getAnalysisModelVersion());
        }
        if (StringUtils.hasText(runtime.getCallGraphSemanticVersion())) {
            current.setCallGraphSemanticVersion(runtime.getCallGraphSemanticVersion());
        }
        return current;
    }

    private List<String> resolveChangedFiles(ScanOptions options,
                                             ArtifactDiffService.ArtifactDiff diff,
                                             Map<String, String> currentManifest) {
        List<String> resolved = new ArrayList<String>();
        for (String changed : diff != null ? diff.getChanged() : Collections.<String>emptyList()) {
            if (ArtifactPathNormalizer.isCodeEntry(changed)) {
                resolved.add(changed);
            }
        }
        if (options == null || options.getChangedFiles() == null || options.getChangedFiles().isEmpty()
                || currentManifest == null || currentManifest.isEmpty()) {
            return resolved;
        }
        for (String file : options.getChangedFiles()) {
            String path = ArtifactPathNormalizer.normalize(file);
            if (!ArtifactPathNormalizer.isCodeEntry(path)) {
                continue;
            }
            for (String manifestPath : currentManifest.keySet()) {
                if (ArtifactPathNormalizer.isCodeEntry(manifestPath)
                        && ArtifactPathNormalizer.pathsMatch(manifestPath, path)
                        && !resolved.contains(manifestPath)) {
                    resolved.add(manifestPath);
                }
            }
        }
        return resolved;
    }

    private AuditTask resolveBaselineTask(Long projectId,
                                          Long targetTaskId,
                                          ScanOptions options,
                                          AuditTask targetTask) {
        String targetEngine = normalizedEngine(targetTask);
        if (options.getBaseTaskId() != null) {
            return auditTaskRepository.findById(options.getBaseTaskId())
                    .filter(task -> isEligibleBaseline(projectId, targetTaskId, targetTask, task))
                    .orElse(null);
        }
        if (StringUtils.hasText(options.getBaseRevision())) {
            AuditTask revisionBaseline = StringUtils.hasText(targetEngine)
                    ? auditTaskRepository
                    .findTopByProjectIdAndRevisionAndEngineAndStatusOrderByIdDesc(
                            projectId, options.getBaseRevision().trim(), targetEngine,
                            AuditTask.TaskStatus.success)
                    .orElse(null)
                    : auditTaskRepository
                    .findTopByProjectIdAndRevisionAndStatusOrderByIdDesc(
                            projectId, options.getBaseRevision().trim(), AuditTask.TaskStatus.success)
                    .orElse(null);
            return isEligibleBaseline(projectId, targetTaskId, targetTask, revisionBaseline)
                    ? revisionBaseline
                    : null;
        }
        AuditTask parentTask = resolveParentTask(projectId, targetTaskId, options, targetTask);
        if (parentTask != null) {
            return parentTask;
        }
        String branchName = firstText(targetTask != null ? targetTask.getBranchName() : null,
                options.getBranchName());
        if (StringUtils.hasText(branchName) && targetTaskId != null) {
            AuditTask branchBaseline = StringUtils.hasText(targetEngine)
                    ? auditTaskRepository
                    .findTopByProjectIdAndBranchNameAndEngineAndStatusAndIdLessThanOrderByIdDesc(
                            projectId, branchName, targetEngine, AuditTask.TaskStatus.success, targetTaskId)
                    .orElse(null)
                    : auditTaskRepository
                    .findTopByProjectIdAndBranchNameAndStatusAndIdLessThanOrderByIdDesc(
                            projectId, branchName, AuditTask.TaskStatus.success, targetTaskId)
                    .orElse(null);
            if (isEligibleBaseline(projectId, targetTaskId, targetTask, branchBaseline)) {
                return branchBaseline;
            }
        }
        if (targetTaskId != null) {
            AuditTask linearBaseline = StringUtils.hasText(targetEngine)
                    ? auditTaskRepository
                    .findTopByProjectIdAndEngineAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                            projectId, targetEngine, AuditTask.TaskStatus.success,
                            AuditTask.TaskKind.SCAN, targetTaskId)
                    .orElse(null)
                    : auditTaskRepository
                    .findTopByProjectIdAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                            projectId, AuditTask.TaskStatus.success,
                            AuditTask.TaskKind.SCAN, targetTaskId)
                    .orElse(null);
            return isEligibleBaseline(projectId, targetTaskId, targetTask, linearBaseline)
                    ? linearBaseline
                    : null;
        }
        AuditTask latestBaseline = StringUtils.hasText(targetEngine)
                ? auditTaskRepository
                .findTopByProjectIdAndEngineAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                        projectId, targetEngine, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN)
                .orElse(null)
                : auditTaskRepository
                .findTopByProjectIdAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                        projectId, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN)
                .orElse(null);
        return isEligibleBaseline(projectId, targetTaskId, targetTask, latestBaseline)
                ? latestBaseline
                : null;
    }

    private AuditTask resolveParentTask(Long projectId,
                                        Long targetTaskId,
                                        ScanOptions options,
                                        AuditTask targetTask) {
        Long parentTaskId = targetTask != null && targetTask.getParentTaskId() != null
                ? targetTask.getParentTaskId()
                : options.getParentTaskId();
        if (parentTaskId != null) {
            AuditTask parent = findTaskById(parentTaskId);
            if (isEligibleBaseline(projectId, targetTaskId, targetTask, parent)) {
                return parent;
            }
        }
        String parentRevision = firstText(targetTask != null ? targetTask.getParentRevision() : null,
                options.getParentRevision());
        if (StringUtils.hasText(parentRevision)) {
            String targetEngine = normalizedEngine(targetTask);
            AuditTask parent = StringUtils.hasText(targetEngine)
                    ? auditTaskRepository
                    .findTopByProjectIdAndRevisionAndEngineAndStatusOrderByIdDesc(
                            projectId, parentRevision, targetEngine, AuditTask.TaskStatus.success)
                    .orElse(null)
                    : auditTaskRepository
                    .findTopByProjectIdAndRevisionAndStatusOrderByIdDesc(
                            projectId, parentRevision, AuditTask.TaskStatus.success)
                    .orElse(null);
            return isEligibleBaseline(projectId, targetTaskId, targetTask, parent)
                    ? parent
                    : null;
        }
        return null;
    }

    private AuditTask findTaskById(Long taskId) {
        java.util.Optional<AuditTask> task = auditTaskRepository.findById(taskId);
        return task != null ? task.orElse(null) : null;
    }

    private boolean isEligibleBaseline(Long projectId,
                                       Long targetTaskId,
                                       AuditTask targetTask,
                                       AuditTask task) {
        return task != null
                && task.getProject() != null
                && projectId.equals(task.getProject().getId())
                && task.getStatus() == AuditTask.TaskStatus.success
                // 增量基线必须是正式扫描任务：对话 SCA 快照（CHAT_SNAPSHOT，0 条 SAST 数据）
                // 即使成为最新 success 也不可作基线（TODO-114；null 视为 SCAN 兼容存量）
                && task.getTaskKind() != AuditTask.TaskKind.CHAT_SNAPSHOT
                && (targetTaskId == null || !targetTaskId.equals(task.getId()))
                && (targetTaskId == null || task.getId() == null || task.getId() < targetTaskId)
                && enginesCompatible(targetTask, task);
    }

    private boolean enginesCompatible(AuditTask targetTask, AuditTask baselineTask) {
        String targetEngine = normalizedEngine(targetTask);
        String baselineEngine = normalizedEngine(baselineTask);
        if (!StringUtils.hasText(targetEngine) || !StringUtils.hasText(baselineEngine)) {
            return true;
        }
        return targetEngine.equals(baselineEngine);
    }

    private String normalizedEngine(AuditTask task) {
        if (task == null || !StringUtils.hasText(task.getEngine())) {
            return null;
        }
        return AnalysisEngineCodes.normalize(task.getEngine());
    }

    private String firstText(String first, String second) {
        if (StringUtils.hasText(first)) {
            return first.trim();
        }
        return StringUtils.hasText(second) ? second.trim() : null;
    }

    private Path resolveArtifactPath(AuditTask task) {
        if (task == null) {
            return null;
        }
        if (StringUtils.hasText(task.getFilePath())) {
            Path bySnapshot = java.nio.file.Paths.get(task.getFilePath()).normalize();
            if (Files.exists(bySnapshot) && (Files.isRegularFile(bySnapshot) || Files.isDirectory(bySnapshot))) {
                return bySnapshot;
            }
            log.warn("基线任务制品快照路径不可用 taskId={} path={}", task.getId(), bySnapshot);
        }
        if (StringUtils.hasText(task.getFileUuid())) {
            Path byTask = callGraphParseService.resolveUploadedArtifactPath(task.getFileUuid());
            if (byTask != null && Files.exists(byTask)) {
                return byTask;
            }
        }
        return null;
    }

    boolean artifactSha256Matches(AuditTask baseline, AuditTask target) {
        String left = baseline != null ? normalize(baseline.getArtifactSha256()) : "";
        String right = target != null ? normalize(target.getArtifactSha256()) : "";
        return StringUtils.hasText(left) && left.equals(right);
    }

    private boolean manifestsIdentical(Map<String, String> baseline, Map<String, String> current) {
        if (baseline.size() != current.size()) {
            return false;
        }
        for (Map.Entry<String, String> entry : baseline.entrySet()) {
            String other = current.get(entry.getKey());
            if (other == null || !other.equals(entry.getValue())) {
                return false;
            }
        }
        return true;
    }

    private ScanOptions decodeScanOptions(AuditTask task) {
        return task == null ? null : scanOptionsCodec.decode(task.getScanOptionsJson());
    }

    private boolean areScanProfilesCompatible(ScanOptions baseline, ScanOptions current) {
        return baseline != null && current != null && baseline.sameScanProfile(current);
    }

    private ScanScopeSnapshot scanScope(AuditTask task, ScanOptions options) {
        ScanOptions effective = options != null ? options : new ScanOptions();
        if (task != null
                && StringUtils.hasText(task.getScopeFingerprint())
                && !StringUtils.hasText(effective.getScopeFingerprint())) {
            effective.setScopeFingerprint(task.getScopeFingerprint().trim());
        }
        return ScanScopeSnapshot.from(
                task != null ? task.getEngine() : null,
                effective,
                callGraphRuntimeConfig.resolvedUnpackMaxDepth());
    }

    private boolean canReuseComponentBaseline(AuditTask baselineTask,
                                              ScanOptions currentOptions,
                                              boolean scanProfileCompatible) {
        if (!scanProfileCompatible
                || currentOptions == null
                || !Boolean.TRUE.equals(currentOptions.getScanComponentVulnerabilities())
                || baselineTask == null
                || baselineTask.getId() == null) {
            return false;
        }
        return projectComponentRepository.countByAuditTaskId(baselineTask.getId()) > 0;
    }

    private void warmCurrentManifest(Long targetTaskId, Path currentArtifactPath) {
        if (targetTaskId == null || currentArtifactPath == null) {
            return;
        }
        AuditTask targetTask = findTaskById(targetTaskId);
        if (targetTask == null) {
            return;
        }
        try {
            artifactManifestCacheService.getOrBuild(
                    targetTask, currentArtifactPath, Collections.<String>emptyList());
        } catch (Exception ex) {
            log.warn("首次扫描 Manifest 预热失败 taskId={}: {}", targetTaskId, ex.getMessage());
        }
    }

    private boolean isCiTrigger(String triggerSource) {
        if (!StringUtils.hasText(triggerSource)) {
            return false;
        }
        String source = triggerSource.trim().toLowerCase();
        return source.startsWith("ci") || "api".equals(source);
    }

    private String normalize(String value) {
        return value == null ? "" : value.trim().toLowerCase();
    }
}
