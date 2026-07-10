package com.codeaudit.code_audit_backend.integration.vulnops;

import com.codeaudit.code_audit_backend.entity.System;
import com.codeaudit.code_audit_backend.finding.FindingScaTitleHelper;
import com.codeaudit.code_audit_backend.finding.VulnNumberAssignService;
import com.codeaudit.code_audit_backend.integration.vulnops.dto.*;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.SystemRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;
import org.springframework.web.client.HttpStatusCodeException;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

@Service
public class VulnOpsFindingSyncService {

    private static final Logger logger = LoggerFactory.getLogger(VulnOpsFindingSyncService.class);
    private static final String SOURCE_SCANNER_SAST = "AICodeaudit-SAST";
    private static final String SOURCE_SCANNER_SCA = "AICodeaudit-SCA";
    private static final String SCA_VULN_TYPE = "SCA组件漏洞";
    private static final String DISCOVERY_TYPE = "代码审计";
    private static final DateTimeFormatter DATE_FMT = DateTimeFormatter.ofPattern("yyyy年MM月dd日");

    private final VulnOpsIntegrationProperties properties;
    private final VulnOpsApiClient apiClient;
    private final SystemMappingRepository systemMappingRepository;
    private final ProjectRepository projectRepository;
    private final ProjectFindingRepository projectFindingRepository;
    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final SystemRepository systemRepository;
    private final VulnNumberAssignService vulnNumberAssignService;
    private final ObjectProvider<VulnOpsSystemSyncService> systemSyncServiceProvider;

    public VulnOpsFindingSyncService(
            VulnOpsIntegrationProperties properties,
            VulnOpsApiClient apiClient,
            SystemMappingRepository systemMappingRepository,
            ProjectRepository projectRepository,
            ProjectFindingRepository projectFindingRepository,
            ComponentVulnerabilityRepository componentVulnerabilityRepository,
            VulnerabilityRepository vulnerabilityRepository,
            SystemRepository systemRepository,
            VulnNumberAssignService vulnNumberAssignService,
            ObjectProvider<VulnOpsSystemSyncService> systemSyncServiceProvider) {
        this.properties = properties;
        this.apiClient = apiClient;
        this.systemMappingRepository = systemMappingRepository;
        this.projectRepository = projectRepository;
        this.projectFindingRepository = projectFindingRepository;
        this.componentVulnerabilityRepository = componentVulnerabilityRepository;
        this.vulnerabilityRepository = vulnerabilityRepository;
        this.systemRepository = systemRepository;
        this.vulnNumberAssignService = vulnNumberAssignService;
        this.systemSyncServiceProvider = systemSyncServiceProvider;
    }

    public boolean isConfigured() {
        return apiClient.isConfigured();
    }

    public ProjectFindingSyncResultDto syncProject(Long projectId, Long auditTaskId) {
        ensureConfigured();
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new IllegalArgumentException("项目不存在: " + projectId));
        System system = systemRepository.findById(project.getSystemId())
                .orElseThrow(() -> new IllegalArgumentException("系统不存在: " + project.getSystemId()));
        ensureSystemAligned(project.getSystemId());

        List<ProjectFinding> sastFindings = projectFindingRepository.findByProject_IdAndKind(projectId, "sast");
        List<ProjectFinding> scaFindings = projectFindingRepository.findByProject_IdAndKind(projectId, "sca");
        List<ProjectFinding> findings = new ArrayList<>(sastFindings.size() + scaFindings.size());
        findings.addAll(sastFindings);
        findings.addAll(scaFindings);
        java.util.Set<String> allowedStatuses = properties.getSyncFindingStatusSet();
        List<VulnOpsFindingSyncItem> items = new ArrayList<>();
        List<ProjectFinding> eligibleFindings = new ArrayList<>();
        int skipped = 0;
        for (ProjectFinding finding : findings) {
            if (!FindingSyncEligibility.isEligible(finding, allowedStatuses)) {
                skipped++;
                continue;
            }
            ProjectFinding assigned = vulnNumberAssignService.ensureAssigned(finding);
            eligibleFindings.add(assigned);
            items.add(toSyncItem(assigned, project, system, auditTaskId));
        }

        return syncPreparedFindings(project, system, auditTaskId, findings.size(), skipped, items, eligibleFindings);
    }

    /**
     * 系统档案同步成功后，推送该系统下全部项目的可同步台账。
     */
    public void syncProjectsForSystem(Long sastSystemId) {
        if (sastSystemId == null || !isConfigured()) {
            return;
        }
        ensureSystemAligned(sastSystemId);
        List<Project> projects = projectRepository.findBySystemId(sastSystemId);
        for (Project project : projects) {
            try {
                syncProject(project.getId(), null);
            } catch (Exception ex) {
                logger.warn("Finding sync failed for project {} under system {}: {}",
                        project.getId(), sastSystemId, ex.getMessage());
            }
        }
    }

    public boolean syncFindingOnChangeIfNeeded(Long findingId) {
        if (!isConfigured() || findingId == null) {
            return false;
        }
        Optional<ProjectFinding> findingOpt = projectFindingRepository.findById(findingId);
        if (!findingOpt.isPresent()) {
            return false;
        }
        ProjectFinding finding = findingOpt.get();
        if (finding.getProject() == null || finding.getProject().getId() == null) {
            return false;
        }
        if (!shouldSyncFindingOnChange(finding, properties.getSyncFindingStatusSet())) {
            logger.debug("Skip incremental finding sync for finding {} status={} kind={}",
                    finding.getId(), finding.getStatus(), finding.getKind());
            return false;
        }
        try {
            syncFinding(finding, finding.getLastSeenTaskId());
            return true;
        } catch (Exception ex) {
            logger.warn("Incremental finding sync failed for finding {}: {}", findingId, ex.getMessage());
            return false;
        }
    }

    public ProjectFindingSyncResultDto syncFinding(ProjectFinding finding, Long auditTaskId) {
        ensureConfigured();
        if (finding == null || finding.getId() == null) {
            throw new IllegalArgumentException("finding 不存在");
        }
        ProjectFinding persisted = projectFindingRepository.findById(finding.getId())
                .orElseThrow(() -> new IllegalArgumentException("finding 不存在: " + finding.getId()));
        Project project = persisted.getProject();
        if (project == null || project.getId() == null) {
            throw new IllegalArgumentException("finding 缺少项目信息: " + finding.getId());
        }
        System system = systemRepository.findById(project.getSystemId())
                .orElseThrow(() -> new IllegalArgumentException("系统不存在: " + project.getSystemId()));
        ensureSystemAligned(project.getSystemId());

        ProjectFinding assigned = vulnNumberAssignService.ensureAssigned(persisted);
        List<VulnOpsFindingSyncItem> items = new ArrayList<>();
        items.add(toSyncItem(assigned, project, system, auditTaskId));
        List<ProjectFinding> eligibleFindings = new ArrayList<>();
        eligibleFindings.add(assigned);

        return syncPreparedFindings(project, system, auditTaskId, 1, 0, items, eligibleFindings);
    }

    private ProjectFindingSyncResultDto syncPreparedFindings(Project project,
                                                             System system,
                                                             Long auditTaskId,
                                                             int totalFindings,
                                                             int skipped,
                                                             List<VulnOpsFindingSyncItem> items,
                                                             List<ProjectFinding> eligibleFindings) {
        
        if (items.isEmpty()) {
            logger.info("No eligible findings to sync for project {} (total={}, skipped={}, allowed={}, sast={}, sca={})",
                    project.getId(), totalFindings, skipped, properties.getSyncFindingStatusSet(), 0, 0);
            return ProjectFindingSyncResultDto.builder()
                    .sastProjectId(project.getId())
                    .auditTaskId(auditTaskId)
                    .findingCount(0)
                    .totalFindings(totalFindings)
                    .skipped(skipped)
                    .syncedAt(LocalDateTime.now())
                    .build();
        }

        VulnOpsFindingBatchSyncResult aggregate = VulnOpsFindingBatchSyncResult.builder().build();
        int partial = 0;
        int batchSize = Math.max(properties.getFindingBatchSize(), 1);
        for (int i = 0; i < items.size(); i += batchSize) {
            int end = Math.min(i + batchSize, items.size());
            List<VulnOpsFindingSyncItem> chunk = items.subList(i, end);
            List<ProjectFinding> chunkFindings = eligibleFindings.subList(i, end);
            VulnOpsFindingBatchSyncRequest request = buildBatchRequest(project, system, auditTaskId, chunk);
            try {
                VulnOpsFindingBatchSyncResult part = apiClient.upsertFindingsBatch(request);
                if (part == null) {
                    markChunkSyncFailed(chunkFindings, "漏洞运营返回空响应");
                    throw new IllegalStateException("漏洞同步失败: 漏洞运营返回空响应");
                }
                if (part.getFailed() > 0) {
                    partial += chunkFindings.size();
                    markChunkSyncPartial(chunkFindings, buildPartialMessage(part));
                } else {
                    markChunkSynced(chunkFindings);
                }
                mergeResult(aggregate, part);
            } catch (HttpStatusCodeException ex) {
                String message = apiClient.extractErrorMessage(ex);
                markChunkSyncFailed(chunkFindings, message);
                throw new IllegalStateException("漏洞同步失败: " + message, ex);
            } catch (RuntimeException ex) {
                markChunkSyncFailed(chunkFindings, ex.getMessage());
                throw ex;
            }
        }

        logger.info("Synced {} confirmed findings for project {} task {} (skipped {}, sast={}, sca={})",
                items.size(), project.getId(), auditTaskId, skipped, 0, 0);
        return ProjectFindingSyncResultDto.builder()
                .sastProjectId(project.getId())
                .auditTaskId(auditTaskId)
                .findingCount(items.size())
                .totalFindings(totalFindings)
                .skipped(skipped)
                .created(aggregate.getCreated())
                .updated(aggregate.getUpdated())
                .partial(partial)
                .failed(aggregate.getFailed())
                .syncedAt(LocalDateTime.now())
                .build();
    }

    public void syncProjectIfEnabled(Long projectId, Long auditTaskId) {
        if (!properties.isAutoSyncFindingsOnScan() || !isConfigured()) {
            return;
        }
        try {
            Optional<SystemMapping> mapping = systemMappingRepository.findBySastSystemId(
                    projectRepository.findById(projectId).map(Project::getSystemId).orElse(null));
            if (!mapping.isPresent() || !SystemMappingStatus.CONFIRMED.getCode().equals(mapping.get().getStatus())) {
                logger.debug("Skip finding sync: system mapping not confirmed for project {}", projectId);
                return;
            }
            syncProject(projectId, auditTaskId);
        } catch (Exception ex) {
            logger.warn("Auto finding sync failed for project {} task {}: {}", projectId, auditTaskId, ex.getMessage());
        }
    }

    private VulnOpsFindingSyncItem toSyncItem(
            ProjectFinding finding,
            Project project,
            System system,
            Long auditTaskId) {
        if ("sca".equalsIgnoreCase(finding.getKind())) {
            return toScaSyncItem(finding, project, system, auditTaskId);
        }
        return toSastSyncItem(finding, project, system, auditTaskId);
    }

    private VulnOpsFindingSyncItem toSastSyncItem(
            ProjectFinding finding,
            Project project,
            System system,
            Long auditTaskId) {
        Long taskId = auditTaskId != null ? auditTaskId : finding.getLastSeenTaskId();
        Optional<Vulnerability> snapshot = taskId != null
                ? vulnerabilityRepository.findFirstByFindingIdAndAuditTaskId(finding.getId(), taskId)
                : Optional.empty();

        VulnOpsFindingSyncItem item = new VulnOpsFindingSyncItem();
        item.setSastFingerprint(finding.getFingerprint());
        item.setSastFindingId(finding.getId());
        item.setSastProjectId(project.getId());
        item.setSastSystemId(system.getId());
        item.setSystemName(system.getSystemName());
        item.setSystemVersion(project.getVersion());
        item.setSystemOwner(system.getSystemOwner());
        item.setSastStatus(finding.getStatus());
        item.setResolutionType(finding.getResolutionType());
        item.setSeverity(finding.getSeverity());
        item.setDiscoveryType(DISCOVERY_TYPE);
        item.setDiscoveryDate(formatDate(finding.getFirstSeenAt()));
        String vulnNo = finding.getVulnNo();
        item.setVulnNo(vulnNo);
        item.setExternalTicketId(vulnNo);
        item.setSourceScanner(SOURCE_SCANNER_SAST);

        if (snapshot.isPresent()) {
            Vulnerability v = snapshot.get();
            item.setName(firstNonBlank(v.getName(), finding.getTitle(), finding.getKind(), "SAST漏洞"));
            item.setType(v.getType());
            item.setDescription(buildSastDescription(v, finding));
            item.setFixSuggestion(v.getRecommendation());
        } else {
            item.setName(firstNonBlank(finding.getTitle(), finding.getKind(), "SAST漏洞"));
            item.setType(finding.getKind());
            item.setDescription(buildSastDescription(null, finding));
        }

        if (StringUtils.hasText(finding.getAiAuditConclusion())) {
            item.setRemarks("AI结论: " + finding.getAiAuditConclusion());
        } else if (StringUtils.hasText(finding.getRemark())) {
            item.setRemarks(finding.getRemark());
        }
        return item;
    }

    private VulnOpsFindingSyncItem toScaSyncItem(
            ProjectFinding finding,
            Project project,
            System system,
            Long auditTaskId) {
        Long taskId = auditTaskId != null ? auditTaskId : finding.getLastSeenTaskId();
        Optional<ComponentVulnerability> snapshot = resolveScaSnapshot(finding.getId(), taskId);

        VulnOpsFindingSyncItem item = new VulnOpsFindingSyncItem();
        item.setSastFingerprint(finding.getFingerprint());
        item.setSastFindingId(finding.getId());
        item.setSastProjectId(project.getId());
        item.setSastSystemId(system.getId());
        item.setSystemName(system.getSystemName());
        item.setSystemVersion(project.getVersion());
        item.setSystemOwner(system.getSystemOwner());
        item.setSastStatus(finding.getStatus());
        item.setResolutionType(finding.getResolutionType());
        item.setSeverity(finding.getSeverity());
        item.setDiscoveryType(DISCOVERY_TYPE);
        item.setDiscoveryDate(formatDate(finding.getFirstSeenAt()));
        String vulnNo = finding.getVulnNo();
        item.setVulnNo(vulnNo);
        item.setExternalTicketId(vulnNo);
        item.setSourceScanner(SOURCE_SCANNER_SCA);
        item.setType(SCA_VULN_TYPE);

        if (snapshot.isPresent()) {
            ComponentVulnerability cv = snapshot.get();
            item.setName(firstNonBlank(FindingScaTitleHelper.buildTitle(cv), finding.getTitle(), "SCA组件漏洞"));
            if (StringUtils.hasText(cv.getSeverity())) {
                item.setSeverity(cv.getSeverity());
            }
            item.setCveId(normalizeCveId(cv.getVulnId()));
            item.setCvssScore(cv.getCvssScore());
            item.setDescription(buildScaDescription(cv, finding));
            item.setFixSuggestion(buildScaFixSuggestion(cv));
        } else {
            item.setName(firstNonBlank(finding.getTitle(), "SCA组件漏洞"));
            item.setCveId(normalizeCveId(FindingScaTitleHelper.vulnIdFromFingerprint(finding.getFingerprint())));
            item.setDescription(buildScaDescription(null, finding));
        }

        if (StringUtils.hasText(finding.getAiAuditConclusion())) {
            item.setRemarks("AI结论: " + finding.getAiAuditConclusion());
        } else if (StringUtils.hasText(finding.getRemark())) {
            item.setRemarks(finding.getRemark());
        }
        return item;
    }

    private Optional<ComponentVulnerability> resolveScaSnapshot(Long findingId, Long taskId) {
        if (findingId == null) {
            return Optional.empty();
        }
        if (taskId != null) {
            Optional<ComponentVulnerability> byTask = componentVulnerabilityRepository
                    .findFirstByFindingIdAndAuditTaskId(findingId, taskId);
            if (byTask.isPresent()) {
                return byTask;
            }
        }
        List<ComponentVulnerability> rows = componentVulnerabilityRepository
                .findByFindingIdOrderByDetectedTimeDesc(findingId);
        return rows.isEmpty() ? Optional.empty() : Optional.of(rows.get(0));
    }

    private String buildSastDescription(Vulnerability snapshot, ProjectFinding finding) {
        StringBuilder sb = new StringBuilder();
        if (snapshot != null) {
            if (StringUtils.hasText(snapshot.getDescription())) {
                sb.append(snapshot.getDescription().trim());
            }
            appendLine(sb, "文件", snapshot.getFile());
            appendLine(sb, "行号", snapshot.getLine());
            if (Boolean.TRUE.equals(snapshot.getHit())) {
                appendLine(sb, "污点追踪", "命中");
            }
            if (StringUtils.hasText(snapshot.getSlink())) {
                appendLine(sb, "规则", snapshot.getSlink());
            }
            if (StringUtils.hasText(snapshot.getAiAuditResult())) {
                appendLine(sb, "AI审计", truncate(snapshot.getAiAuditResult(), 500));
            }
        } else if (StringUtils.hasText(finding.getTitle())) {
            sb.append(finding.getTitle().trim());
        }
        appendLine(sb, "指纹", finding.getFingerprint());
        return sb.toString().trim();
    }

    private String buildScaDescription(ComponentVulnerability snapshot, ProjectFinding finding) {
        StringBuilder sb = new StringBuilder();
        if (snapshot != null) {
            if (StringUtils.hasText(snapshot.getSummary())) {
                sb.append(snapshot.getSummary().trim());
            }
            ProjectComponent component = snapshot.getComponent();
            if (component != null) {
                appendLine(sb, "生态", component.getEcosystem());
                appendLine(sb, "组件", component.getPackageName());
                appendLine(sb, "版本", component.getVersion());
                appendLine(sb, "引入路径", component.getSourcePath());
            }
            appendLine(sb, "漏洞编号", snapshot.getVulnId());
            if (snapshot.getCvssScore() != null) {
                appendLine(sb, "CVSS", snapshot.getCvssScore().toString());
            }
            appendLine(sb, "影响版本", snapshot.getAffectedVersions());
            appendLine(sb, "详情", snapshot.getDetailsUrl());
            if (snapshot.getReachable() != null) {
                appendLine(sb, "代码可达", Boolean.TRUE.equals(snapshot.getReachable()) ? "是" : "否");
            }
            if (StringUtils.hasText(snapshot.getAiAuditResult())) {
                appendLine(sb, "AI审计", truncate(snapshot.getAiAuditResult(), 500));
            }
        } else if (StringUtils.hasText(finding.getTitle())) {
            sb.append(finding.getTitle().trim());
        }
        appendLine(sb, "指纹", finding.getFingerprint());
        return sb.toString().trim();
    }

    private String buildScaFixSuggestion(ComponentVulnerability snapshot) {
        if (snapshot == null) {
            return null;
        }
        if (StringUtils.hasText(snapshot.getAffectedVersions())) {
            return "请升级组件至不受影响版本。影响版本: " + snapshot.getAffectedVersions().trim();
        }
        return "请升级存在漏洞的组件至安全版本。";
    }

    private String normalizeCveId(String vulnId) {
        if (!StringUtils.hasText(vulnId)) {
            return null;
        }
        String trimmed = vulnId.trim();
        if (trimmed.regionMatches(true, 0, "CVE-", 0, 4)) {
            return trimmed.toUpperCase(java.util.Locale.ROOT);
        }
        return trimmed;
    }

    private VulnOpsFindingBatchSyncRequest buildBatchRequest(
            Project project,
            System system,
            Long auditTaskId,
            List<VulnOpsFindingSyncItem> items) {
        VulnOpsFindingBatchSyncRequest request = new VulnOpsFindingBatchSyncRequest();
        request.setSastSystemId(system.getId());
        request.setSastProjectId(project.getId());
        request.setSystemName(system.getSystemName());
        request.setSystemVersion(project.getVersion());
        request.setSystemOwner(system.getSystemOwner());
        request.setAuditTaskId(auditTaskId);
        request.setFindings(items);
        return request;
    }

    private void mergeResult(VulnOpsFindingBatchSyncResult target, VulnOpsFindingBatchSyncResult part) {
        if (part == null) {
            return;
        }
        target.setTotal(target.getTotal() + part.getTotal());
        target.setCreated(target.getCreated() + part.getCreated());
        target.setUpdated(target.getUpdated() + part.getUpdated());
        target.setSkipped(target.getSkipped() + part.getSkipped());
        target.setFailed(target.getFailed() + part.getFailed());
        if (part.getErrors() != null) {
            target.getErrors().addAll(part.getErrors());
        }
    }

    private void markChunkSynced(List<ProjectFinding> findings) {
        updateChunkSyncState(findings, VulnOpsFindingSyncStatus.SYNCED, null);
    }

    private void markChunkSyncPartial(List<ProjectFinding> findings, String error) {
        updateChunkSyncState(findings, VulnOpsFindingSyncStatus.PARTIAL, error);
    }

    private void markChunkSyncFailed(List<ProjectFinding> findings, String error) {
        updateChunkSyncState(findings, VulnOpsFindingSyncStatus.FAILED, error);
    }

    private void updateChunkSyncState(List<ProjectFinding> findings, String status, String error) {
        if (findings == null || findings.isEmpty()) {
            return;
        }
        LocalDateTime now = LocalDateTime.now();
        for (ProjectFinding finding : findings) {
            finding.setVulnOpsSyncStatus(status);
            finding.setVulnOpsLastSyncAt(now);
            finding.setVulnOpsLastSyncError(StringUtils.hasText(error) ? truncate(error, 1000) : null);
            finding.setUpdatedAt(now);
        }
        projectFindingRepository.saveAll(findings);
    }

    private String buildPartialMessage(VulnOpsFindingBatchSyncResult part) {
        List<String> errors = part.getErrors() == null ? Collections.emptyList() : part.getErrors();
        if (!errors.isEmpty()) {
            return truncate(String.join("; ", errors), 1000);
        }
        return "批次同步部分失败: failed=" + part.getFailed();
    }

    private SystemMapping ensureSystemAligned(Long systemId) {
        VulnOpsSystemSyncService systemSync = systemSyncServiceProvider.getIfAvailable();
        if (systemSync != null) {
            try {
                systemSync.ensureSystemArchive(systemId);
            } catch (Exception ex) {
                logger.warn("Failed to ensure remote system archive for {}: {}", systemId, ex.getMessage());
            }
        }
        return requireConfirmedMapping(systemId);
    }

    private SystemMapping requireConfirmedMapping(Long systemId) {
        return systemMappingRepository.findBySastSystemId(systemId)
                .filter(m -> SystemMappingStatus.CONFIRMED.getCode().equals(m.getStatus()))
                .orElseThrow(() -> new IllegalStateException(
                        "系统尚未对齐漏洞运营，请先完成系统档案同步: systemId=" + systemId));
    }

    private boolean shouldSyncFindingOnChange(ProjectFinding finding, java.util.Set<String> allowedStatuses) {
        if (finding == null || !FindingSyncEligibility.isSyncableKind(finding.getKind())) {
            return false;
        }
        if (FindingSyncEligibility.isEligible(finding, allowedStatuses)) {
            return true;
        }
        return finding.getVulnOpsLastSyncAt() != null;
    }

    private String formatDate(LocalDateTime time) {
        if (time == null) {
            return LocalDateTime.now().format(DATE_FMT);
        }
        return time.format(DATE_FMT);
    }

    private String firstNonBlank(String... values) {
        for (String value : values) {
            if (StringUtils.hasText(value)) {
                return value.trim();
            }
        }
        return "SAST漏洞";
    }

    private void appendLine(StringBuilder sb, String label, String value) {
        if (!StringUtils.hasText(value)) {
            return;
        }
        if (sb.length() > 0) {
            sb.append('\n');
        }
        sb.append(label).append(": ").append(value.trim());
    }

    private String truncate(String text, int max) {
        if (text == null) {
            return null;
        }
        return text.length() <= max ? text : text.substring(0, max) + "...";
    }

    private void ensureConfigured() {
        if (!isConfigured()) {
            throw new IllegalStateException("漏洞运营集成未配置，请在系统设置 → 漏洞运营集成中配置 API 地址");
        }
    }
}
