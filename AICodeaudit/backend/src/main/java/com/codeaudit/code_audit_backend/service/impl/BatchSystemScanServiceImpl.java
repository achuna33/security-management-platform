package com.codeaudit.code_audit_backend.service.impl;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineLanguageSupport;
import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.audit.AuditTaskProcessor;
import com.codeaudit.code_audit_backend.dto.BatchSystemScanItemResult;
import com.codeaudit.code_audit_backend.dto.BatchSystemScanPrecheckItem;
import com.codeaudit.code_audit_backend.dto.BatchSystemScanPrecheckRequest;
import com.codeaudit.code_audit_backend.dto.BatchSystemScanRequest;
import com.codeaudit.code_audit_backend.dto.BatchSystemScanResponse;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.ProjectDTO;
import com.codeaudit.code_audit_backend.dto.ScanConfigTemplateDTO;
import com.codeaudit.code_audit_backend.dto.ScanTaskCreateRequest;
import com.codeaudit.code_audit_backend.entity.System;
import com.codeaudit.code_audit_backend.model.BatchSystemScanJob;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.BatchSystemScanJobRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.SystemRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.scan.MemoryPressureGuard;
import com.codeaudit.code_audit_backend.scan.ScanPipelineService;
import com.codeaudit.code_audit_backend.scan.ScanTaskCreateResult;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.codeaudit.code_audit_backend.service.BatchSystemScanService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.util.StringUtils;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

@Service
@RequiredArgsConstructor
public class BatchSystemScanServiceImpl implements BatchSystemScanService {

    private static final String DETECTION_METHOD_GIT = "Git拉取";

    private final SystemRepository systemRepository;
    private final ProjectRepository projectRepository;
    private final ProjectServiceImpl projectService;
    private final ProjectConfigServiceImpl projectConfigService;
    private final ScanPipelineService scanPipelineService;
    private final AuditTaskProcessor auditTaskProcessor;
    private final ScanConfigTemplateServiceImpl templateService;
    private final BatchSystemScanJobRepository jobRepository;
    private final MemoryPressureGuard memoryPressureGuard;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final ProjectComponentRepository projectComponentRepository;

    @org.springframework.beans.factory.annotation.Value("${batch-system-scan.max-submit-per-request:50}")
    private int maxSubmitPerRequest;

    @org.springframework.beans.factory.annotation.Value("${batch-system-scan.queue-reserve:20}")
    private int queueReserve;

    @org.springframework.beans.factory.annotation.Value("${batch-system-scan.submit-delay-ms:150}")
    private long submitDelayMs;

    private final ExecutorService batchExecutor = new ThreadPoolExecutor(
            1,
            2,
            60L,
            TimeUnit.SECONDS,
            new ArrayBlockingQueue<Runnable>(8),
            new ThreadPoolExecutor.AbortPolicy()
    );

    @Override
    @Transactional
    public BatchSystemScanResponse createJob(BatchSystemScanRequest request) {
        ScanConfigTemplateDTO template = resolveTemplate(request);
        ScanConfigTemplateDTO normalized = normalizeTemplate(template);
        normalized = maybeSaveTemplate(request, normalized);

        BatchSystemScanJob job = new BatchSystemScanJob();
        job.setStatus(BatchSystemScanJob.JobStatus.pending);
        job.setTemplateId(normalized.getId());
        job.setRequestJson(JSON.toJSONString(request));
        job.setTemplateSnapshotJson(JSON.toJSONString(normalized));
        job = jobRepository.save(job);

        final Long jobId = job.getId();
        final ScanConfigTemplateDTO jobTemplate = normalized;
        Runnable submitTask = () -> submitAfterCommit(jobId, request, jobTemplate);
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCommit() {
                    submitTask.run();
                }
            });
        } else {
            submitTask.run();
        }

        BatchSystemScanResponse response = new BatchSystemScanResponse();
        response.setJobId(jobId);
        response.setStatus(job.getStatus().name());
        response.setTotal(0);
        response.setTemplateId(normalized.getId());
        response.setCreatedAt(job.getCreatedAt());
        response.setUpdatedAt(job.getUpdatedAt());
        return response;
    }

    private void submitAfterCommit(Long jobId, BatchSystemScanRequest request, ScanConfigTemplateDTO template) {
        try {
            batchExecutor.submit(() -> executeAsync(jobId, request, template));
        } catch (RejectedExecutionException ex) {
            markSubmissionFailure(jobId, "批量扫描队列已满，请稍后重试");
        }
    }

    private void markSubmissionFailure(Long jobId, String message) {
        jobRepository.findById(jobId).ifPresent(job -> {
            job.setStatus(BatchSystemScanJob.JobStatus.failed);
            job.setErrorMessage(message);
            job.setCurrentMessage(message);
            job.setUpdatedAt(LocalDateTime.now());
            jobRepository.save(job);
        });
    }

    @Override
    public List<BatchSystemScanPrecheckItem> precheckResetImpact(BatchSystemScanPrecheckRequest request) {
        String requestedVersion = resolveBatchProjectVersion(request == null ? null : request.getProjectVersion());
        List<BatchSystemScanPrecheckItem> items = new ArrayList<BatchSystemScanPrecheckItem>();
        for (System system : resolveTargetSystems(request == null ? null : request.getSystemIds())) {
            BatchSystemScanPrecheckItem item = new BatchSystemScanPrecheckItem();
            item.setSystemId(system.getId());
            item.setSystemName(system.getSystemName());
            if (!StringUtils.hasText(system.getRepositoryUrl())) {
                // 未配置 Git 地址的系统会被批量扫描跳过，不存在重置既有数据的可能
                items.add(item);
                continue;
            }
            Project existing = projectRepository.findBySystemIdAndVersion(system.getId(), requestedVersion);
            boolean reusable = isReusableBatchProject(existing);
            item.setReusableProject(reusable);
            if (reusable) {
                item.setProjectId(existing.getId());
                item.setVersion(existing.getVersion());
                long vulnerabilityCount = vulnerabilityRepository.countByProject_Id(existing.getId());
                long componentCount = componentVulnerabilityRepository.countByProject_Id(existing.getId())
                        + projectComponentRepository.countByProject_Id(existing.getId());
                item.setVulnerabilityCount(vulnerabilityCount);
                item.setAiAuditConclusionCount(
                        vulnerabilityRepository.countByProject_IdAndAiAuditConclusionIsNotNull(existing.getId()));
                item.setComponentSnapshotCount(componentCount);
                item.setHasScanResults(vulnerabilityCount > 0 || componentCount > 0
                        || Boolean.TRUE.equals(existing.getAuditCompleted()));
            }
            items.add(item);
        }
        return items;
    }

    private boolean isReusableBatchProject(Project project) {
        return project != null
                && "批量扫描自动创建".equals(project.getDescription())
                && DETECTION_METHOD_GIT.equals(project.getDetectionMethod());
    }

    private String resolveBatchProjectVersion(String requestedVersion) {
        return StringUtils.hasText(requestedVersion) ? requestedVersion.trim() : "batch-git";
    }

    private ScanConfigTemplateDTO maybeSaveTemplate(BatchSystemScanRequest request, ScanConfigTemplateDTO template) {
        if (!Boolean.TRUE.equals(request.getSaveTemplate())) {
            return template;
        }
        ScanConfigTemplateDTO saveDto = copyTemplate(template);
        if (StringUtils.hasText(request.getTemplateName())) {
            saveDto.setName(request.getTemplateName().trim());
        }
        if (!StringUtils.hasText(saveDto.getName())) {
            throw new IllegalArgumentException("保存模板时必须填写模板名称");
        }
        if (request.getTemplateId() != null) {
            return templateService.updateTemplate(request.getTemplateId(), saveDto);
        }
        return templateService.saveTemplate(saveDto);
    }

    @Override
    public BatchSystemScanResponse getJob(Long jobId) {
        BatchSystemScanJob job = jobRepository.findById(jobId)
                .orElseThrow(() -> new IllegalArgumentException("批量扫描作业不存在: " + jobId));
        return toResponse(job, true);
    }

    @Override
    public List<BatchSystemScanResponse> listRecentJobs() {
        List<BatchSystemScanResponse> responses = new ArrayList<BatchSystemScanResponse>();
        for (BatchSystemScanJob job : jobRepository.findTop20ByOrderByCreatedAtDesc()) {
            responses.add(toResponse(job, false));
        }
        return responses;
    }

    private BatchSystemScanResponse toResponse(BatchSystemScanJob job, boolean includeResults) {
        BatchSystemScanResponse response = new BatchSystemScanResponse();
        response.setJobId(job.getId());
        response.setStatus(job.getStatus() != null ? job.getStatus().name() : null);
        response.setTotal(job.getTotalCount() != null ? job.getTotalCount() : 0);
        response.setQueued(job.getQueuedCount() != null ? job.getQueuedCount() : 0);
        response.setReplayed(job.getReplayedCount() != null ? job.getReplayedCount() : 0);
        response.setSkipped(job.getSkippedCount() != null ? job.getSkippedCount() : 0);
        response.setFailed(job.getFailedCount() != null ? job.getFailedCount() : 0);
        response.setTemplateId(job.getTemplateId());
        response.setCreatedAt(job.getCreatedAt());
        response.setUpdatedAt(job.getUpdatedAt());
        response.setCurrentMessage(job.getCurrentMessage());
        response.setErrorMessage(job.getErrorMessage());
        if (includeResults && StringUtils.hasText(job.getResultJson())) {
            response.setResults(JSON.parseArray(job.getResultJson(), BatchSystemScanItemResult.class));
        }
        return response;
    }

    public void executeAsync(Long jobId, BatchSystemScanRequest request, ScanConfigTemplateDTO template) {
        BatchSystemScanJob job = jobRepository.findById(jobId).orElse(null);
        if (job == null) {
            return;
        }
        job.setStatus(BatchSystemScanJob.JobStatus.running);
        job.setCurrentMessage("批量扫描作业已启动");
        job.setUpdatedAt(LocalDateTime.now());
        jobRepository.save(job);

        List<BatchSystemScanItemResult> results = new ArrayList<BatchSystemScanItemResult>();
        try {
            List<System> targets = resolveTargets(request);
            job.setTotalCount(targets.size());
            jobRepository.save(job);

            int submitLimit = Math.max(0, Math.min(maxSubmitPerRequest,
                    Math.max(0, auditTaskProcessor.getMaxQueueDepthSnapshot()
                            - auditTaskProcessor.getQueueDepthSnapshot()
                            - Math.max(0, queueReserve))));
            int submitted = 0;

            for (System system : targets) {
                BatchSystemScanItemResult item = new BatchSystemScanItemResult();
                item.setSystemId(system.getId());
                item.setSystemName(system.getSystemName());
                item.setRepositoryUrl(system.getRepositoryUrl());
                results.add(item);
                updateCurrentMessage(job, "正在处理系统「" + system.getSystemName() + "」");

                if (!StringUtils.hasText(system.getRepositoryUrl())) {
                    skip(job, item, "系统未配置 Git 仓库地址");
                    continue;
                }
                if (submitted >= submitLimit) {
                    skip(job, item, "扫描队列容量不足，已暂缓入队");
                    continue;
                }
                if (memoryPressureGuard.shouldRejectNewWork()) {
                    skip(job, item, memoryPressureGuard.buildRejectMessage("批量扫描"));
                    continue;
                }

                try {
                    updateCurrentMessage(job, "正在拉取并打包「" + system.getSystemName() + "」的 Git 仓库");
                    memoryPressureGuard.rejectIfNecessary("批量扫描拉取 Git");
                    ProjectDTO project = createOrReuseProject(system, template, request, jobId);
                    item.setProjectId(project.getId());
                    ProjectConfigDTO config = buildProjectConfig(system, project, template, request);
                    ProjectConfigDTO savedConfig = projectConfigService.createOrUpdateProjectConfig(config);
                    updateCurrentMessage(job, "正在为「" + system.getSystemName() + "」创建扫描任务");
                    memoryPressureGuard.rejectIfNecessary("批量扫描提交任务");

                    ScanTaskCreateRequest scanRequest = new ScanTaskCreateRequest();
                    scanRequest.setProjectId(project.getId());
                    scanRequest.setRevision(resolveRevision(request));
                    scanRequest.setBranchName(StringUtils.hasText(savedConfig.getGitBranch())
                            ? savedConfig.getGitBranch().trim()
                            : template.getGitBranch());
                    scanRequest.setEngine(template.getEngine());
                    scanRequest.setName("batch-system-scan-" + system.getId() + "-" + java.lang.System.currentTimeMillis());
                    scanRequest.setTimeoutSeconds(request.getTimeoutSeconds());
                    scanRequest.setOverwrite(resolveOverwrite(request, template));
                    scanRequest.setForce(Boolean.TRUE.equals(request.getForce()));
                    scanRequest.setTriggerSource("batch-system-scan");
                    scanRequest.setScanMode(StringUtils.hasText(template.getDefaultScanMode())
                            ? template.getDefaultScanMode()
                            : ScanOptions.MODE_INCREMENTAL);

                    ScanTaskCreateResult taskResult = scanPipelineService.createScanTaskResult(scanRequest);
                    item.setSuccess(true);
                    item.setTaskId(taskResult.getTask().getId());
                    item.setStatus(taskResult.getTask().getStatus());
                    item.setReplayed(taskResult.isReplayed());
                    item.setMessage(taskResult.isReplayed() ? "已复用已有任务" : "已提交扫描队列");
                    submitted++;
                    if (taskResult.isReplayed()) {
                        job.setReplayedCount(add(job.getReplayedCount(), 1));
                    } else {
                        job.setQueuedCount(add(job.getQueuedCount(), 1));
                        sleepBetweenSubmissions();
                    }
                } catch (Exception ex) {
                    item.setSuccess(false);
                    item.setMessage(ex.getMessage());
                    job.setFailedCount(add(job.getFailedCount(), 1));
                    updateCurrentMessage(job, "系统「" + system.getSystemName() + "」处理失败：" + ex.getMessage());
                }
                job.setUpdatedAt(LocalDateTime.now());
                jobRepository.save(job);
            }

            job.setResultJson(JSON.toJSONString(results));
            job.setStatus(resolveFinalStatus(job));
            job.setCurrentMessage(buildFinalMessage(job));
            job.setUpdatedAt(LocalDateTime.now());
            jobRepository.save(job);
        } catch (Exception ex) {
            job.setStatus(BatchSystemScanJob.JobStatus.failed);
            job.setErrorMessage(ex.getMessage());
            job.setResultJson(JSON.toJSONString(results));
            job.setUpdatedAt(LocalDateTime.now());
            jobRepository.save(job);
        }
    }

    private ScanConfigTemplateDTO resolveTemplate(BatchSystemScanRequest request) {
        if (request.getTemplate() != null) {
            ScanConfigTemplateDTO supplied = copyTemplate(request.getTemplate());
            if (request.getTemplateId() != null) {
                supplied.setId(request.getTemplateId());
            }
            return supplied;
        }
        if (request.getTemplateId() != null) {
            return templateService.getTemplate(request.getTemplateId());
        }
        throw new IllegalArgumentException("请选择扫描配置模板");
    }

    private ScanConfigTemplateDTO normalizeTemplate(ScanConfigTemplateDTO template) {
        ScanConfigTemplateDTO normalized = copyTemplate(template);
        String language = LanguageCodes.normalize(normalized.getLanguage());
        normalized.setLanguage(language);
        normalized.setEngine(AnalysisEngineLanguageSupport.resolveEngineForLanguage(
                normalized.getEngine(), language));
        if (!StringUtils.hasText(normalized.getGitBranch())) {
            normalized.setGitBranch("main");
        }
        if (!StringUtils.hasText(normalized.getDefaultScanMode())) {
            normalized.setDefaultScanMode(ScanOptions.MODE_INCREMENTAL);
        }
        if (!StringUtils.hasText(normalized.getSendEmail())) {
            normalized.setSendEmail("否");
        }
        if (!StringUtils.hasText(normalized.getSecurityAgentModules())) {
            normalized.setSecurityAgentModules("CONFIG");
        }
        if (!StringUtils.hasText(normalized.getSecurityAgentRunMode())) {
            normalized.setSecurityAgentRunMode("STATIC_ONLY");
        }
        if (normalized.getSecurityAgentConfidenceThreshold() == null) {
            normalized.setSecurityAgentConfidenceThreshold(0.75D);
        }
        if (normalized.getForceGitRefresh() == null) {
            normalized.setForceGitRefresh(Boolean.TRUE);
        }
        if (normalized.getSdkSourceSearchEnabled() == null) {
            normalized.setSdkSourceSearchEnabled(Boolean.TRUE);
        }
        return normalized;
    }

    private ScanConfigTemplateDTO copyTemplate(ScanConfigTemplateDTO source) {
        ScanConfigTemplateDTO copy = new ScanConfigTemplateDTO();
        if (source == null) {
            return copy;
        }
        copy.setId(source.getId());
        copy.setName(source.getName());
        copy.setDescription(source.getDescription());
        copy.setLanguage(source.getLanguage());
        copy.setEngine(source.getEngine());
        copy.setSecurityLevel(source.getSecurityLevel());
        copy.setSendEmail(source.getSendEmail());
        copy.setGitBranch(source.getGitBranch());
        copy.setCredentialId(source.getCredentialId());
        copy.setDefaultScanMode(source.getDefaultScanMode());
        copy.setScanDependencies(source.getScanDependencies());
        copy.setScanComponentVulnerabilities(source.getScanComponentVulnerabilities());
        copy.setAiAuditConfidenceThreshold(source.getAiAuditConfidenceThreshold());
        copy.setSecurityAgentEnabled(source.getSecurityAgentEnabled());
        copy.setSecurityAgentAutoRun(source.getSecurityAgentAutoRun());
        copy.setSecurityAgentModules(source.getSecurityAgentModules());
        copy.setSecurityAgentRunMode(source.getSecurityAgentRunMode());
        copy.setSecurityAgentConfidenceThreshold(source.getSecurityAgentConfidenceThreshold());
        copy.setSecurityAgentSyncToVulnOps(source.getSecurityAgentSyncToVulnOps());
        copy.setUnzipFileBlacklist(source.getUnzipFileBlacklist());
        copy.setForceGitRefresh(source.getForceGitRefresh());
        copy.setSdkSourceSearchEnabled(source.getSdkSourceSearchEnabled());
        return copy;
    }

    private List<System> resolveTargets(BatchSystemScanRequest request) {
        return resolveTargetSystems(request.getSystemIds());
    }

    private List<System> resolveTargetSystems(List<Long> systemIds) {
        if (systemIds == null || systemIds.isEmpty()) {
            List<System> all = systemRepository.findAll();
            all.sort(Comparator.comparing(System::getId));
            return all;
        }
        Set<Long> uniqueIds = new LinkedHashSet<Long>(systemIds);
        List<System> systems = new ArrayList<System>();
        for (Long id : uniqueIds) {
            if (id != null) {
                systemRepository.findById(id).ifPresent(systems::add);
            }
        }
        return systems;
    }

    private ProjectDTO createOrReuseProject(System system, ScanConfigTemplateDTO template,
            BatchSystemScanRequest request, Long jobId) {
        String requestedVersion = resolveBatchProjectVersion(request.getProjectVersion());
        String version = requestedVersion;
        Project existing = projectRepository.findBySystemIdAndVersion(system.getId(), version);
        if (existing != null) {
            if (isReusableBatchProject(existing)) {
                return toProjectDto(existing);
            }

            String versionPrefix = requestedVersion + "-batch-"
                    + (jobId != null ? jobId : java.lang.System.currentTimeMillis());
            boolean available = false;
            for (int suffix = 0; suffix < 100; suffix++) {
                version = suffix == 0 ? versionPrefix : versionPrefix + "-" + suffix;
                existing = projectRepository.findBySystemIdAndVersion(system.getId(), version);
                if (existing == null) {
                    available = true;
                    break;
                }
                if (isReusableBatchProject(existing)) {
                    return toProjectDto(existing);
                }
            }
            if (!available) {
                throw new IllegalStateException("无法为批量扫描生成可用项目版本");
            }
        }
        ProjectDTO dto = new ProjectDTO();
        dto.setName(system.getSystemName());
        dto.setSystemId(system.getId());
        dto.setVersion(version);
        dto.setDescription("批量扫描自动创建");
        dto.setLanguage(template.getLanguage());
        dto.setDetectionMethod(DETECTION_METHOD_GIT);
        dto.setConfigCompleted(false);
        dto.setAuditCompleted(false);
        dto.setHasUnfixedVulnerabilities(false);
        dto.setStatus(Project.ProjectStatus.active.name());
        return projectService.createProject(dto);
    }

    private ProjectDTO toProjectDto(Project project) {
        ProjectDTO dto = new ProjectDTO();
        dto.setId(project.getId());
        dto.setName(project.getName());
        dto.setSystemId(project.getSystemId());
        dto.setVersion(project.getVersion());
        dto.setDescription(project.getDescription());
        dto.setLanguage(project.getLanguage());
        dto.setDetectionMethod(project.getDetectionMethod());
        dto.setConfigCompleted(project.getConfigCompleted());
        dto.setAuditCompleted(project.getAuditCompleted());
        dto.setHasUnfixedVulnerabilities(project.getHasUnfixedVulnerabilities());
        dto.setStatus(project.getStatus().name());
        dto.setCreateTime(project.getCreateTime());
        dto.setUpdateTime(project.getUpdateTime());
        return dto;
    }

    private ProjectConfigDTO buildProjectConfig(System system, ProjectDTO project,
            ScanConfigTemplateDTO template, BatchSystemScanRequest request) {
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setProjectId(project.getId());
        config.setProjectName(project.getName());
        config.setSystemId(system.getId());
        config.setVersion(project.getVersion());
        config.setLanguage(template.getLanguage());
        config.setEngine(template.getEngine());
        config.setSecurityLevel(template.getSecurityLevel());
        config.setSendEmail(template.getSendEmail());
        config.setDetectionMethod(DETECTION_METHOD_GIT);
        config.setGitUrl(system.getRepositoryUrl().trim());
        config.setGitBranch(template.getGitBranch());
        config.setCredentialId(template.getCredentialId());
        config.setForceGitRefresh(resolveForceGitRefresh(request, template));
        config.setDefaultScanMode(template.getDefaultScanMode());
        config.setScanDependencies(template.getScanDependencies());
        config.setSdkSourceSearchEnabled(template.getSdkSourceSearchEnabled());
        config.setScanComponentVulnerabilities(template.getScanComponentVulnerabilities());
        config.setAiAuditConfidenceThreshold(template.getAiAuditConfidenceThreshold() != null
                ? Math.max(0D, Math.min(1D, template.getAiAuditConfidenceThreshold()))
                : 0.5D);
        config.setSecurityAgentEnabled(template.getSecurityAgentEnabled());
        config.setSecurityAgentAutoRun(template.getSecurityAgentAutoRun());
        config.setSecurityAgentModules(template.getSecurityAgentModules());
        config.setSecurityAgentRunMode(template.getSecurityAgentRunMode());
        config.setSecurityAgentConfidenceThreshold(template.getSecurityAgentConfidenceThreshold());
        config.setSecurityAgentSyncToVulnOps(template.getSecurityAgentSyncToVulnOps());
        config.setUnzipFileBlacklist(template.getUnzipFileBlacklist());
        return config;
    }

    private boolean resolveForceGitRefresh(BatchSystemScanRequest request, ScanConfigTemplateDTO template) {
        if (request != null && request.getForceGitRefresh() != null) {
            return Boolean.TRUE.equals(request.getForceGitRefresh());
        }
        return template == null || template.getForceGitRefresh() == null
                || Boolean.TRUE.equals(template.getForceGitRefresh());
    }

    private boolean resolveOverwrite(BatchSystemScanRequest request, ScanConfigTemplateDTO template) {
        if (request != null && request.getOverwrite() != null) {
            return Boolean.TRUE.equals(request.getOverwrite());
        }
        return template != null && ScanOptions.MODE_FULL.equalsIgnoreCase(template.getDefaultScanMode());
    }

    private String resolveRevision(BatchSystemScanRequest request) {
        return StringUtils.hasText(request.getRevision()) ? request.getRevision().trim() : "latest";
    }

    private void skip(BatchSystemScanJob job, BatchSystemScanItemResult item, String message) {
        item.setSkipped(true);
        item.setSuccess(false);
        item.setMessage(message);
        job.setSkippedCount(add(job.getSkippedCount(), 1));
        job.setCurrentMessage("系统「" + item.getSystemName() + "」未提交：" + message);
    }

    private void updateCurrentMessage(BatchSystemScanJob job, String message) {
        job.setCurrentMessage(message);
        job.setUpdatedAt(LocalDateTime.now());
        jobRepository.save(job);
    }

    private BatchSystemScanJob.JobStatus resolveFinalStatus(BatchSystemScanJob job) {
        int skipped = job.getSkippedCount() != null ? job.getSkippedCount() : 0;
        int failed = job.getFailedCount() != null ? job.getFailedCount() : 0;
        if (skipped > 0 || failed > 0) {
            return BatchSystemScanJob.JobStatus.partial_success;
        }
        return BatchSystemScanJob.JobStatus.success;
    }

    private String buildFinalMessage(BatchSystemScanJob job) {
        return "批量扫描完成：入队 " + safeCount(job.getQueuedCount())
                + " 个，复用 " + safeCount(job.getReplayedCount())
                + " 个，跳过 " + safeCount(job.getSkippedCount())
                + " 个，失败 " + safeCount(job.getFailedCount()) + " 个";
    }

    private int add(Integer current, int delta) {
        return (current == null ? 0 : current) + delta;
    }

    private int safeCount(Integer value) {
        return value == null ? 0 : value;
    }

    private void sleepBetweenSubmissions() {
        if (submitDelayMs <= 0) {
            return;
        }
        try {
            TimeUnit.MILLISECONDS.sleep(submitDelayMs);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    @javax.annotation.PreDestroy
    public void shutdown() {
        batchExecutor.shutdownNow();
    }
}
