package com.codeaudit.code_audit_backend.integration.vulnops;

import com.codeaudit.code_audit_backend.entity.System;
import com.codeaudit.code_audit_backend.finding.FindingScaTitleHelper;
import com.codeaudit.code_audit_backend.finding.VulnNumberAssignService;
import com.codeaudit.code_audit_backend.integration.vulnops.dto.*;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.model.SecurityAgentFinding;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentFindingRepository;
import com.codeaudit.code_audit_backend.repository.SystemRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;
import org.springframework.web.client.HttpStatusCodeException;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import com.alibaba.fastjson2.JSON;

@Service
public class VulnOpsFindingSyncService {

    private static final Logger logger = LoggerFactory.getLogger(VulnOpsFindingSyncService.class);
    private static final String SOURCE_SCANNER_SAST = "AICodeaudit-SAST";
    private static final String SOURCE_SCANNER_SCA = "AICodeaudit-SCA";
    private static final String SOURCE_SCANNER_AGENT = "AICodeaudit-Security-Agent";
    private static final String SCA_VULN_TYPE = "SCA组件漏洞";
    private static final String DISCOVERY_TYPE = "代码审计";
    private static final int DETAIL_TEXT_LIMIT = 12000;
    private static final DateTimeFormatter DATE_FMT = DateTimeFormatter.ofPattern("yyyy年MM月dd日");

    private final VulnOpsIntegrationProperties properties;
    private final VulnOpsApiClient apiClient;
    private final SystemMappingRepository systemMappingRepository;
    private final ProjectRepository projectRepository;
    private final ProjectFindingRepository projectFindingRepository;
    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final SecurityAgentFindingRepository securityAgentFindingRepository;
    private final SystemRepository systemRepository;
    private final VulnNumberAssignService vulnNumberAssignService;
    private final ObjectProvider<VulnOpsSystemSyncService> systemSyncServiceProvider;
    /** 规则名集合（backend 侧规则目录；缺失时判别退回「只与记录自身字段比对」，TODO-240）。 */
    private final ObjectProvider<SastRuleNameSupplier> ruleNameSupplierProvider;

    public VulnOpsFindingSyncService(
            VulnOpsIntegrationProperties properties,
            VulnOpsApiClient apiClient,
            SystemMappingRepository systemMappingRepository,
            ProjectRepository projectRepository,
            ProjectFindingRepository projectFindingRepository,
            ComponentVulnerabilityRepository componentVulnerabilityRepository,
            VulnerabilityRepository vulnerabilityRepository,
            SecurityAgentFindingRepository securityAgentFindingRepository,
            SystemRepository systemRepository,
            VulnNumberAssignService vulnNumberAssignService,
            ObjectProvider<VulnOpsSystemSyncService> systemSyncServiceProvider,
            ObjectProvider<SastRuleNameSupplier> ruleNameSupplierProvider) {
        this.properties = properties;
        this.apiClient = apiClient;
        this.systemMappingRepository = systemMappingRepository;
        this.projectRepository = projectRepository;
        this.projectFindingRepository = projectFindingRepository;
        this.componentVulnerabilityRepository = componentVulnerabilityRepository;
        this.vulnerabilityRepository = vulnerabilityRepository;
        this.securityAgentFindingRepository = securityAgentFindingRepository;
        this.systemRepository = systemRepository;
        this.vulnNumberAssignService = vulnNumberAssignService;
        this.systemSyncServiceProvider = systemSyncServiceProvider;
        this.ruleNameSupplierProvider = ruleNameSupplierProvider;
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
        List<ProjectFinding> agentFindings = projectFindingRepository.findByProject_IdAndKind(projectId, "agent");
        List<ProjectFinding> findings = new ArrayList<>(
                sastFindings.size() + scaFindings.size() + agentFindings.size());
        findings.addAll(sastFindings);
        findings.addAll(scaFindings);
        findings.addAll(agentFindings);
        java.util.Set<String> allowedStatuses = properties.getSyncFindingStatusSet();
        List<VulnOpsFindingSyncItem> items = new ArrayList<>();
        List<ProjectFinding> eligibleFindings = new ArrayList<>();
        int skipped = 0;
        // 规则名集合一次取齐（修复建议过滤用），不随台账条数重复读规则目录
        java.util.Collection<String> ruleNames = resolveRuleNames();
        for (ProjectFinding finding : findings) {
            if (!FindingSyncEligibility.isEligible(finding, allowedStatuses)) {
                skipped++;
                continue;
            }
            ProjectFinding assigned = vulnNumberAssignService.ensureAssigned(finding);
            eligibleFindings.add(assigned);
            items.add(toSyncItem(assigned, project, system, auditTaskId, ruleNames));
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
        Long systemId = finding.getProject().getSystemId();
        if (isAutoSyncDisabled(systemId)) {
            logger.debug("Skip incremental finding sync for finding {} because system {} sync is disabled",
                    findingId, systemId);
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
        items.add(toSyncItem(assigned, project, system, auditTaskId, resolveRuleNames()));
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

    /**
     * 计算漏洞运营 upsert 载荷的幂等哈希（evt.finding.confirmed 契约字段 upsertPayloadHash，
     * 见 contracts/events/schema/evt.finding.confirmed.schema.json）。
     *
     * <p>复用 {@link #toSyncItem} 的真实载荷构建逻辑，对载荷 JSON 做 SHA-256：
     * 载荷内容不变则哈希不变，消费方（vuln-ops 同步器/webhook）可据此幂等去重。
     */
    public String computeUpsertPayloadHash(ProjectFinding finding) {
        if (finding == null || finding.getId() == null) {
            throw new IllegalArgumentException("finding 不存在");
        }
        Project project = finding.getProject();
        if (project == null || project.getId() == null) {
            throw new IllegalArgumentException("finding 缺少项目信息: " + finding.getId());
        }
        System system = systemRepository.findById(project.getSystemId())
                .orElseThrow(() -> new IllegalArgumentException("系统不存在: " + project.getSystemId()));
        VulnOpsFindingSyncItem item = toSyncItem(finding, project, system, finding.getLastSeenTaskId(),
                resolveRuleNames());
        return sha256Hex(JSON.toJSONString(item));
    }

    private static String sha256Hex(String text) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] bytes = digest.digest(text.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(bytes.length * 2);
            for (byte b : bytes) {
                hex.append(Character.forDigit((b >> 4) & 0xF, 16));
                hex.append(Character.forDigit(b & 0xF, 16));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 不可用", ex);
        }
    }

    public void syncProjectIfEnabled(Long projectId, Long auditTaskId) {
        if (!properties.isAutoSyncFindingsOnScan() || !isConfigured()) {
            return;
        }
        try {
            Long systemId = projectRepository.findById(projectId).map(Project::getSystemId).orElse(null);
            if (isAutoSyncDisabled(systemId)) {
                logger.debug("Skip finding sync for project {} because system {} sync is disabled",
                        projectId, systemId);
                return;
            }
            Optional<SystemMapping> mapping = systemMappingRepository.findBySastSystemId(systemId);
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
            Long auditTaskId,
            java.util.Collection<String> ruleNames) {
        if ("sca".equalsIgnoreCase(finding.getKind())) {
            return toScaSyncItem(finding, project, system, auditTaskId);
        }
        if ("agent".equalsIgnoreCase(finding.getKind())) {
            return toAgentSyncItem(finding, project, system, auditTaskId, ruleNames);
        }
        return toSastSyncItem(finding, project, system, auditTaskId, ruleNames);
    }

    /**
     * 规则目录的规则名集合（trim 去重）；backend 侧未提供目录或读取失败返回 null——
     * 判别退回「只与记录自身字段比对」，不阻断通报（TODO-240 修复建议过滤）。
     */
    private java.util.Collection<String> resolveRuleNames() {
        SastRuleNameSupplier supplier = ruleNameSupplierProvider != null
                ? ruleNameSupplierProvider.getIfAvailable() : null;
        if (supplier == null) {
            return null;
        }
        try {
            java.util.Collection<String> names = supplier.ruleNames();
            return names == null ? null : com.codeaudit.code_audit_backend.finding.FindingFixSuggestion.normalizeRuleNames(names);
        } catch (Exception ex) {
            logger.warn("Failed to load SAST rule names for fix suggestion filter: {}", ex.getMessage());
            return null;
        }
    }

    private VulnOpsFindingSyncItem toAgentSyncItem(
            ProjectFinding finding,
            Project project,
            System system,
            Long auditTaskId,
            java.util.Collection<String> ruleNames) {
        Long taskId = auditTaskId != null ? auditTaskId : finding.getLastSeenTaskId();
        Optional<SecurityAgentFinding> snapshot = resolveAgentSnapshot(finding.getId(), taskId);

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
        item.setVulnNo(finding.getVulnNo());
        item.setExternalTicketId(finding.getVulnNo());
        item.setSourceScanner(SOURCE_SCANNER_AGENT);

        if (snapshot.isPresent()) {
            SecurityAgentFinding agentFinding = snapshot.get();
            item.setName(firstNonBlank(agentFinding.getTitle(), finding.getTitle(), "Security Agent 发现"));
            item.setType("Security Agent-" + agentFinding.getModule());
            item.setDescription(buildAgentProblemDescription(agentFinding, finding));
            item.setVulContent(buildAgentVulContent(agentFinding, finding));
            // 修复建议过滤（TODO-240）：占位句（如 playbook 提示语）、与标题相同的文案不算建议
            item.setFixSuggestion(com.codeaudit.code_audit_backend.finding.FindingFixSuggestion.resolve(
                    agentFinding.getRecommendation(),
                    finding.getTitle(),
                    agentFinding.getTitle(),
                    agentFinding.getRuleKey(),
                    ruleNames,
                    null));
        } else {
            item.setName(firstNonBlank(finding.getTitle(), "Security Agent 发现"));
            item.setType("Security Agent");
            item.setDescription(buildAgentProblemDescription(null, finding));
            item.setVulContent(buildAgentVulContent(null, finding));
        }
        if (StringUtils.hasText(finding.getRemark())) {
            item.setRemarks(finding.getRemark());
        }
        return item;
    }

    private VulnOpsFindingSyncItem toSastSyncItem(
            ProjectFinding finding,
            Project project,
            System system,
            Long auditTaskId,
            java.util.Collection<String> ruleNames) {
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
            item.setDescription(buildSastProblemDescription(v, finding));
            // 修复建议过滤（TODO-240）：空值、等于规则名 / 标题 / 漏洞名、4 句占位句都不算建议；
            // 规则建议无效时回填 AI 审计结果里的 fix_suggestions，再没有就不带（正文第 5 节同样不输出）
            String fixSuggestion = com.codeaudit.code_audit_backend.finding.FindingFixSuggestion.resolve(
                    v.getRecommendation(),
                    finding.getTitle(),
                    v.getName(),
                    v.getSlink(),
                    ruleNames,
                    v.getAiAuditResult());
            item.setVulContent(buildSastVulContent(v, finding, fixSuggestion));
            item.setFixSuggestion(fixSuggestion);
        } else {
            item.setName(firstNonBlank(finding.getTitle(), finding.getKind(), "SAST漏洞"));
            item.setType(finding.getKind());
            item.setDescription(buildSastProblemDescription(null, finding));
            item.setVulContent(buildSastVulContent(null, finding, null));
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
            item.setDescription(buildScaProblemDescription(cv, finding));
            item.setVulContent(buildScaVulContent(cv, finding));
            item.setFixSuggestion(buildScaFixSuggestion(cv));
        } else {
            item.setName(firstNonBlank(finding.getTitle(), "SCA组件漏洞"));
            item.setCveId(normalizeCveId(FindingScaTitleHelper.vulnIdFromFingerprint(finding.getFingerprint())));
            item.setDescription(buildScaProblemDescription(null, finding));
            item.setVulContent(buildScaVulContent(null, finding));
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

    private Optional<SecurityAgentFinding> resolveAgentSnapshot(Long findingId, Long taskId) {
        if (findingId == null) {
            return Optional.empty();
        }
        if (taskId != null) {
            Optional<SecurityAgentFinding> byTask = securityAgentFindingRepository
                    .findFirstByFindingIdAndAuditTaskIdOrderByIdDesc(findingId, taskId);
            if (byTask.isPresent()) {
                return byTask;
            }
        }
        List<SecurityAgentFinding> rows =
                securityAgentFindingRepository.findByFindingIdOrderByCreatedAtDesc(findingId);
        return rows.isEmpty() ? Optional.empty() : Optional.of(rows.get(0));
    }

    /** 问题描述 → vuln-ops current_Vuln_Description */
    private String buildSastProblemDescription(Vulnerability snapshot, ProjectFinding finding) {
        StringBuilder sb = new StringBuilder();
        appendHeading(sb, "漏洞概述");
        appendParagraph(sb, firstNonBlank(
                snapshot != null ? snapshot.getDescription() : null,
                finding.getTitle(),
                "SAST 检出漏洞"));

        if (snapshot != null) {
            appendHeading(sb, "关键定位");
            appendBullet(sb, "漏洞类型", firstNonBlankOrNull(snapshot.getType(), finding.getKind()));
            appendBullet(sb, "风险等级", firstNonBlankOrNull(snapshot.getSeverity(), finding.getSeverity()));
            appendBullet(sb, "文件", snapshot.getFile());
            appendBullet(sb, "行号", snapshot.getLine());
            if (snapshot.getColumnNumber() != null) {
                appendBullet(sb, "列号", snapshot.getColumnNumber().toString());
            }
            appendBullet(sb, "方法", snapshot.getMethodName());
            appendBullet(sb, "污点追踪", Boolean.TRUE.equals(snapshot.getHit()) ? "命中" : null);
            appendBullet(sb, "规则", snapshot.getSlink());
            appendBullet(sb, "源码链接", snapshot.getSourceLink());
        }

        if (StringUtils.hasText(finding.getAiAuditConclusion())) {
            appendHeading(sb, "AI 审计结论");
            appendParagraph(sb, finding.getAiAuditConclusion());
        } else if (snapshot != null && StringUtils.hasText(snapshot.getAiAuditConclusion())) {
            appendHeading(sb, "AI 审计结论");
            appendParagraph(sb, snapshot.getAiAuditConclusion());
        }

        return sb.toString().trim();
    }

    /** 测试过程 / 定位信息 → vuln-ops vulContent；fixSuggestion 是过滤后的修复建议（可回填 AI，null = 没有建议）。 */
    private String buildSastVulContent(Vulnerability snapshot, ProjectFinding finding, String fixSuggestion) {
        StringBuilder sb = new StringBuilder();
        appendHeading(sb, "漏洞全貌");
        if (snapshot != null) {
            appendHeading(sb, "1. 基本定位");
            appendBullet(sb, "文件", snapshot.getFile());
            appendBullet(sb, "行号", snapshot.getLine());
            if (snapshot.getColumnNumber() != null) {
                appendBullet(sb, "列号", snapshot.getColumnNumber().toString());
            }
            appendBullet(sb, "方法", snapshot.getMethodName());
            appendBullet(sb, "漏洞类型", snapshot.getType());
            appendBullet(sb, "风险等级", snapshot.getSeverity());
            if (Boolean.TRUE.equals(snapshot.getHit())) {
                appendBullet(sb, "污点追踪", "命中");
            }
            if (StringUtils.hasText(snapshot.getSlink())) {
                appendBullet(sb, "检测规则", snapshot.getSlink());
            }
            if (StringUtils.hasText(snapshot.getSourceLink())) {
                appendBullet(sb, "源码链接", snapshot.getSourceLink());
            }

            if (StringUtils.hasText(snapshot.getDescription())) {
                appendHeading(sb, "2. 漏洞描述");
                appendParagraph(sb, snapshot.getDescription());
            }

            if (StringUtils.hasText(snapshot.getCallGraph())) {
                appendHeading(sb, "3. 调用链 / 数据流");
                appendCodeBlock(sb, snapshot.getCallGraph(), DETAIL_TEXT_LIMIT);
            }

            if (StringUtils.hasText(snapshot.getAiAuditResult())) {
                appendHeading(sb, "4. AI 审计详情");
                appendCodeBlock(sb, snapshot.getAiAuditResult(), DETAIL_TEXT_LIMIT);
            }

            // 修复建议（TODO-240）：只输出过滤后的建议（规则建议或 AI 回填）；
            // 规则名 / 占位句不算建议，整节不输出——不拿别的东西冒充修复建议
            if (StringUtils.hasText(fixSuggestion)) {
                appendHeading(sb, "5. 修复建议");
                appendParagraph(sb, fixSuggestion);
            }
        } else if (StringUtils.hasText(finding.getTitle())) {
            appendParagraph(sb, finding.getTitle());
        }

        appendHeading(sb, "同步信息");
        appendBullet(sb, "漏洞编号", finding.getVulnNo());
        appendBullet(sb, "项目台账 ID", finding.getId() != null ? finding.getId().toString() : null);
        appendBullet(sb, "状态", finding.getStatus());
        appendBullet(sb, "发现次数", String.valueOf(finding.getOccurrenceCount()));
        appendBullet(sb, "首次发现", finding.getFirstSeenAt() != null ? finding.getFirstSeenAt().toString() : null);
        appendBullet(sb, "最近发现", finding.getLastSeenAt() != null ? finding.getLastSeenAt().toString() : null);
        appendBullet(sb, "扫描引擎", finding.getLastSeenEngine());
        appendBullet(sb, "分支", finding.getLastSeenBranch());
        appendBullet(sb, "指纹", finding.getFingerprint());
        return sb.toString().trim();
    }

    private String buildScaProblemDescription(ComponentVulnerability snapshot, ProjectFinding finding) {
        if (snapshot != null && StringUtils.hasText(snapshot.getSummary())) {
            return snapshot.getSummary().trim();
        }
        if (StringUtils.hasText(finding.getTitle())) {
            return finding.getTitle().trim();
        }
        return "SCA 组件漏洞";
    }

    private String buildScaVulContent(ComponentVulnerability snapshot, ProjectFinding finding) {
        StringBuilder sb = new StringBuilder();
        if (snapshot != null) {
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
                appendLine(sb, "AI审计", truncate(snapshot.getAiAuditResult(), 800));
            }
        }
        appendLine(sb, "指纹", finding.getFingerprint());
        return sb.toString().trim();
    }

    private String buildAgentProblemDescription(SecurityAgentFinding snapshot, ProjectFinding finding) {
        if (snapshot != null && StringUtils.hasText(snapshot.getDescription())) {
            return snapshot.getDescription().trim();
        }
        if (StringUtils.hasText(finding.getTitle())) {
            return finding.getTitle().trim();
        }
        return "Security Agent 发现";
    }

    private String buildAgentVulContent(SecurityAgentFinding snapshot, ProjectFinding finding) {
        StringBuilder sb = new StringBuilder();
        if (snapshot != null) {
            appendLine(sb, "模块", snapshot.getModule());
            appendLine(sb, "规则", snapshot.getRuleKey());
            appendLine(sb, "文件", snapshot.getFilePath());
            if (snapshot.getLineNumber() != null) {
                appendLine(sb, "行号", snapshot.getLineNumber().toString());
            }
            if (snapshot.getConfidence() != null) {
                appendLine(sb, "可信度", String.format(java.util.Locale.ROOT,
                        "%.2f", snapshot.getConfidence()));
            }
            appendLine(sb, "验证状态", snapshot.getVerificationStatus());
            if (StringUtils.hasText(snapshot.getEvidenceJson())) {
                appendLine(sb, "证据", truncate(snapshot.getEvidenceJson(), 800));
            }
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

    private boolean isAutoSyncDisabled(Long systemId) {
        if (systemId == null) {
            return false;
        }
        return systemMappingRepository.findBySastSystemId(systemId)
                .map(mapping -> Boolean.FALSE.equals(mapping.getSyncEnabled()))
                .orElse(false);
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

    private String firstNonBlankOrNull(String... values) {
        for (String value : values) {
            if (StringUtils.hasText(value)) {
                return value.trim();
            }
        }
        return null;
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

    private void appendHeading(StringBuilder sb, String heading) {
        if (!StringUtils.hasText(heading)) {
            return;
        }
        appendBlankLineIfNeeded(sb);
        sb.append("## ").append(heading.trim()).append('\n');
    }

    private void appendParagraph(StringBuilder sb, String text) {
        if (!StringUtils.hasText(text)) {
            return;
        }
        appendBlankLineIfNeeded(sb);
        sb.append(text.trim()).append('\n');
    }

    private void appendBullet(StringBuilder sb, String label, String value) {
        if (!StringUtils.hasText(value)) {
            return;
        }
        sb.append("- ").append(label).append(": ").append(value.trim()).append('\n');
    }

    private void appendCodeBlock(StringBuilder sb, String text, int max) {
        if (!StringUtils.hasText(text)) {
            return;
        }
        appendBlankLineIfNeeded(sb);
        sb.append("```text\n")
                .append(truncate(text.trim().replace("```", "'''"), max))
                .append("\n```\n");
    }

    private void appendBlankLineIfNeeded(StringBuilder sb) {
        if (sb.length() == 0) {
            return;
        }
        int len = sb.length();
        if (len >= 2 && sb.charAt(len - 1) == '\n' && sb.charAt(len - 2) == '\n') {
            return;
        }
        if (sb.charAt(len - 1) != '\n') {
            sb.append('\n');
        }
        sb.append('\n');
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
