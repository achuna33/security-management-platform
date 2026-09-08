package com.codeaudit.code_audit_backend.component;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.model.SbomComponent;
import com.codeaudit.code_audit_backend.model.SbomComponentVulnerabilitySummary;
import com.codeaudit.code_audit_backend.model.SbomDocument;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.SbomComponentRepository;
import com.codeaudit.code_audit_backend.repository.SbomComponentVulnerabilitySummaryRepository;
import com.codeaudit.code_audit_backend.repository.SbomDocumentRepository;
import com.codeaudit.code_audit_backend.vulnintel.ComponentVersionAdvisor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

@Service
@Slf4j
public class SbomBuildService {

    private final SbomProperties properties;
    private final AuditTaskRepository auditTaskRepository;
    private final ProjectComponentRepository projectComponentRepository;
    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final SbomDocumentRepository sbomDocumentRepository;
    private final SbomComponentRepository sbomComponentRepository;
    private final SbomComponentVulnerabilitySummaryRepository summaryRepository;
    private final ProjectRepository projectRepository;
    private final ProjectConfigRepository projectConfigRepository;
    private final SbomOnDemandComponentBackfill onDemandComponentBackfill;
    private final PlatformTransactionManager transactionManager;
    private final ScaCompletedDualPublisher scaCompletedDualPublisher;
    private final ConcurrentMap<Long, Object> systemEnsureLocks =
            new ConcurrentHashMap<Long, Object>();

    public SbomBuildService(
            SbomProperties properties,
            AuditTaskRepository auditTaskRepository,
            ProjectComponentRepository projectComponentRepository,
            ComponentVulnerabilityRepository componentVulnerabilityRepository,
            SbomDocumentRepository sbomDocumentRepository,
            SbomComponentRepository sbomComponentRepository,
            SbomComponentVulnerabilitySummaryRepository summaryRepository,
            ProjectRepository projectRepository,
            ProjectConfigRepository projectConfigRepository,
            @Lazy SbomOnDemandComponentBackfill onDemandComponentBackfill,
            PlatformTransactionManager transactionManager,
            ScaCompletedDualPublisher scaCompletedDualPublisher) {
        this.properties = properties;
        this.auditTaskRepository = auditTaskRepository;
        this.projectComponentRepository = projectComponentRepository;
        this.componentVulnerabilityRepository = componentVulnerabilityRepository;
        this.sbomDocumentRepository = sbomDocumentRepository;
        this.sbomComponentRepository = sbomComponentRepository;
        this.summaryRepository = summaryRepository;
        this.projectRepository = projectRepository;
        this.projectConfigRepository = projectConfigRepository;
        this.onDemandComponentBackfill = onDemandComponentBackfill;
        this.transactionManager = transactionManager;
        this.scaCompletedDualPublisher = scaCompletedDualPublisher;
    }

    @Transactional
    public SbomDocument publishTask(Long auditTaskId) {
        if (!properties.isEnabled() || auditTaskId == null) {
            return null;
        }
        AuditTask task = auditTaskRepository.findById(auditTaskId).orElse(null);
        if (task == null || task.getStatus() != AuditTask.TaskStatus.success || task.getProject() == null) {
            return null;
        }
        List<ProjectComponent> sourceComponents = projectComponentRepository.findByAuditTaskId(auditTaskId);
        if (sourceComponents == null || sourceComponents.isEmpty()) {
            return null;
        }
        SbomDocument existing = sbomDocumentRepository.findByAuditTaskId(auditTaskId).orElse(null);
        if (existing != null && "READY".equals(existing.getStatus())) {
            if (!Boolean.TRUE.equals(existing.getCurrentSnapshot())) {
                if (existing.getSystemId() != null) {
                    sbomDocumentRepository.clearCurrentBySystemId(existing.getSystemId());
                } else {
                    sbomDocumentRepository.clearCurrentByProjectId(existing.getProjectId());
                }
                existing.setCurrentSnapshot(Boolean.TRUE);
                return sbomDocumentRepository.save(existing);
            }
            return existing;
        }
        if (existing != null) {
            deleteDocumentData(existing);
        }

        Project project = task.getProject();
        List<ComponentVulnerability> vulnerabilities =
                componentVulnerabilityRepository.findByAuditTaskId(auditTaskId);
        Map<Long, List<ComponentVulnerability>> vulnerabilitiesByComponent =
                groupVulnerabilities(vulnerabilities);

        SbomDocument document = new SbomDocument();
        document.setSystemId(project.getSystemId());
        document.setProjectId(project.getId());
        document.setProjectVersion(project.getVersion());
        document.setAuditTaskId(auditTaskId);
        document.setArtifactSha256(task.getArtifactSha256());
        document.setStatus("BUILDING");
        document.setCurrentSnapshot(Boolean.FALSE);
        document = sbomDocumentRepository.save(document);

        List<SbomComponent> sbomComponents = new ArrayList<SbomComponent>();
        Map<Long, SbomComponent> bySourceComponentId = new HashMap<Long, SbomComponent>();
        for (ProjectComponent source : sourceComponents) {
            SbomComponent component = toSbomComponent(document, project, task, source);
            SbomComponent saved = sbomComponentRepository.save(component);
            sbomComponents.add(saved);
            if (source.getId() != null) {
                bySourceComponentId.put(source.getId(), saved);
            }
        }

        List<SbomComponentVulnerabilitySummary> summaries =
                buildSummaries(sourceComponents, bySourceComponentId, vulnerabilitiesByComponent);
        if (!summaries.isEmpty()) {
            summaryRepository.saveAll(summaries);
        }

        document.setComponentCount(sbomComponents.size());
        document.setVulnerabilityCount(vulnerabilities != null ? vulnerabilities.size() : 0);
        document.setRawBomJson(buildCycloneDxJson(document, project, task, sbomComponents, summaries));
        document.setStatus("READY");
        document.setErrorMessage(null);
        if (project.getSystemId() != null) {
            sbomDocumentRepository.clearCurrentBySystemId(project.getSystemId());
        } else {
            sbomDocumentRepository.clearCurrentByProjectId(project.getId());
        }
        document.setCurrentSnapshot(Boolean.TRUE);
        SbomDocument published = sbomDocumentRepository.save(document);
        log.info("SBOM published projectId={} taskId={} documentId={} components={} vulnerabilities={}",
                project.getId(), auditTaskId, published.getId(),
                published.getComponentCount(), published.getVulnerabilityCount());
        scaCompletedDualPublisher.publishIfEnabled(published, vulnerabilities);
        return published;
    }

    public int ensureCurrentSboms(Long systemId) {
        return ensureCurrentSboms(systemId, null);
    }

    public int ensureCurrentSboms(Long systemId, String searchKeyword) {
        if (!properties.isEnabled()) {
            return 0;
        }
        List<EnsureCandidate> candidates = resolveEnsureCandidates(systemId, searchKeyword);
        if (candidates.isEmpty()) {
            return 0;
        }
        candidates.sort((a, b) -> {
            int priority = Boolean.compare(b.scaDisabledOrMissing, a.scaDisabledOrMissing);
            if (priority != 0) {
                return priority;
            }
            return Boolean.compare(
                    b.latestComponentTaskId == null,
                    a.latestComponentTaskId == null);
        });

        int ensureBudget = systemId != null
                ? Integer.MAX_VALUE
                : Math.max(0, properties.getSearchBackfillMaxSystems());
        if (ensureBudget <= 0) {
            return 0;
        }
        boolean allowFullSearchOnDemand = systemId != null
                || properties.isSearchBackfillAllSystemsEnabled();
        int published = 0;
        int attempted = 0;
        TransactionTemplate transactionTemplate = new TransactionTemplate(transactionManager);
        transactionTemplate.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);

        for (EnsureCandidate candidate : candidates) {
            if (systemId == null && attempted >= ensureBudget) {
                break;
            }
            attempted++;
            Object lock = systemEnsureLocks.computeIfAbsent(candidate.systemId, key -> new Object());
            synchronized (lock) {
                if (isCurrentLatestReady(candidate, searchKeyword)) {
                    continue;
                }
                Long taskId = resolvePublishTaskId(candidate, allowFullSearchOnDemand, searchKeyword);
                if (taskId == null) {
                    continue;
                }
                try {
                    SbomDocument document = transactionTemplate.execute(status -> publishTask(taskId));
                    if (document != null) {
                        published++;
                    }
                } catch (Exception ex) {
                    log.warn("SBOM ensure failed systemId={} taskId={}: {}",
                            candidate.systemId, taskId, ex.getMessage());
                }
            }
        }
        return published;
    }

    private boolean isCurrentLatestReady(EnsureCandidate candidate, String searchKeyword) {
        if (candidate == null || candidate.systemId == null || candidate.latestProject == null) {
            return false;
        }
        List<SbomDocument> currentDocuments =
                sbomDocumentRepository.findCurrentReadyDocuments("READY", candidate.systemId);
        if (currentDocuments == null || currentDocuments.isEmpty()) {
            return false;
        }
        for (SbomDocument document : currentDocuments) {
            if (document != null
                    && candidate.latestProject.getId().equals(document.getProjectId())
                    && "READY".equals(document.getStatus())
                    && Boolean.TRUE.equals(document.getCurrentSnapshot())) {
                return !candidate.needsInventoryRefresh
                        || (candidate.latestSuccessTaskId != null
                        && !inventoryMissesKeyword(candidate.latestSuccessTaskId, searchKeyword));
            }
        }
        return false;
    }

    private Long resolvePublishTaskId(
            EnsureCandidate candidate, boolean allowOnDemand, String searchKeyword) {
        boolean needsRefresh = candidate.needsInventoryRefresh;
        // 1) 最新版本已有 SCA 组件，且搜索关键词已能命中 → 直接发布
        if (candidate.latestComponentTaskId != null && !needsRefresh) {
            return candidate.latestComponentTaskId;
        }
        // 2) 无组件，或已有清单但关键词未命中 → 按需（重）扫后再发布
        if (allowOnDemand
                && candidate.latestSuccessTaskId != null
                && candidate.latestProject != null) {
            AuditTask task = auditTaskRepository.findById(candidate.latestSuccessTaskId).orElse(null);
            if (task != null
                    && onDemandComponentBackfill.backfillFromTask(
                    candidate.latestProject, task, searchKeyword)) {
                candidate.usedOnDemandScan = Boolean.TRUE;
                return candidate.latestSuccessTaskId;
            }
        }
        // 3) 回退：刷新失败时仍用已有组件；否则用次新版本
        if (candidate.latestComponentTaskId != null) {
            return candidate.latestComponentTaskId;
        }
        return candidate.fallbackComponentTaskId;
    }

    private List<EnsureCandidate> resolveEnsureCandidates(Long systemId, String searchKeyword) {
        List<Project> projects = projectRepository.findByOptionalSystemIdOrderByLatest(systemId);
        if (projects == null || projects.isEmpty()) {
            return Collections.emptyList();
        }

        Map<Long, List<Project>> projectsBySystem = new LinkedHashMap<Long, List<Project>>();
        for (Project project : projects) {
            if (project.getSystemId() == null) {
                continue;
            }
            List<Project> rows = projectsBySystem.get(project.getSystemId());
            if (rows == null) {
                rows = new ArrayList<Project>();
                projectsBySystem.put(project.getSystemId(), rows);
            }
            rows.add(project);
        }

        Map<Long, SbomDocument> currentBySystem = new HashMap<Long, SbomDocument>();
        for (SbomDocument document : sbomDocumentRepository.findCurrentReadyDocuments("READY", systemId)) {
            if (document.getSystemId() != null && !currentBySystem.containsKey(document.getSystemId())) {
                currentBySystem.put(document.getSystemId(), document);
            }
        }

        List<EnsureCandidate> candidates = new ArrayList<EnsureCandidate>();
        for (Map.Entry<Long, List<Project>> entry : projectsBySystem.entrySet()) {
            EnsureCandidate candidate = buildCandidate(
                    entry.getKey(), entry.getValue(), currentBySystem.get(entry.getKey()), searchKeyword);
            if (candidate != null) {
                candidates.add(candidate);
            }
        }
        return candidates;
    }

    private EnsureCandidate buildCandidate(
            Long systemIdValue,
            List<Project> systemProjects,
            SbomDocument currentDocument,
            String searchKeyword) {
        Project latestProject = pickLatestProject(systemProjects);
        if (latestProject == null || latestProject.getId() == null) {
            return null;
        }

        AuditTask latestSuccessTask = auditTaskRepository
                .findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(
                        latestProject.getId(), AuditTask.TaskStatus.success)
                .orElse(null);
        Long latestSuccessTaskId = latestSuccessTask != null ? latestSuccessTask.getId() : null;
        Long latestComponentTaskId = null;
        if (latestSuccessTaskId != null
                && projectComponentRepository.countByAuditTaskId(latestSuccessTaskId) > 0) {
            latestComponentTaskId = latestSuccessTaskId;
        }

        Long fallbackComponentTaskId = null;
        if (latestComponentTaskId == null) {
            List<Project> ordered = new ArrayList<Project>(systemProjects);
            ordered.sort((a, b) -> compareProjectNewestFirst(a, b));
            for (Project project : ordered) {
                if (project.getId().equals(latestProject.getId())) {
                    continue;
                }
                AuditTask task = auditTaskRepository
                        .findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(
                                project.getId(), AuditTask.TaskStatus.success)
                        .orElse(null);
                if (task == null) {
                    continue;
                }
                if (projectComponentRepository.countByAuditTaskId(task.getId()) > 0) {
                    fallbackComponentTaskId = task.getId();
                    break;
                }
            }
        }

        boolean needsInventoryRefresh = inventoryMissesKeyword(latestComponentTaskId, searchKeyword);
        boolean currentIsLatestReady = currentDocument != null
                && latestProject.getId().equals(currentDocument.getProjectId())
                && latestComponentTaskId != null
                && "READY".equals(currentDocument.getStatus())
                && Boolean.TRUE.equals(currentDocument.getCurrentSnapshot())
                && !needsInventoryRefresh;
        boolean canAttempt = latestComponentTaskId != null
                || latestSuccessTaskId != null
                || fallbackComponentTaskId != null;
        if (currentIsLatestReady || !canAttempt) {
            return null;
        }

        EnsureCandidate candidate = new EnsureCandidate();
        candidate.systemId = systemIdValue;
        candidate.latestProject = latestProject;
        candidate.latestSuccessTaskId = latestSuccessTaskId;
        candidate.latestComponentTaskId = latestComponentTaskId;
        candidate.fallbackComponentTaskId = fallbackComponentTaskId;
        candidate.needsInventoryRefresh = needsInventoryRefresh;
        candidate.scaDisabledOrMissing = isScaDisabledOrMissing(latestProject.getId());
        return candidate;
    }

    private boolean inventoryMissesKeyword(Long taskId, String searchKeyword) {
        if (taskId == null || !StringUtils.hasText(searchKeyword)) {
            return false;
        }
        String keyword = searchKeyword.trim();
        if (keyword.isEmpty()) {
            return false;
        }
        return projectComponentRepository.countMatchingKeywordByAuditTaskId(taskId, keyword) <= 0;
    }

    private boolean isScaDisabledOrMissing(Long projectId) {
        if (projectId == null) {
            return true;
        }
        ProjectConfig config = projectConfigRepository.findByProjectId(projectId);
        return config == null || !Boolean.TRUE.equals(config.getScanComponentVulnerabilities());
    }

    private Project pickLatestProject(List<Project> projects) {
        if (projects == null || projects.isEmpty()) {
            return null;
        }
        Project best = null;
        for (Project project : projects) {
            if (best == null || compareProjectNewestFirst(project, best) < 0) {
                best = project;
            }
        }
        return best;
    }

    /** 负值表示 a 比 b 更新。 */
    private int compareProjectNewestFirst(Project a, Project b) {
        int versionCmp = ComponentVersionAdvisor.compareVersions(
                a != null ? a.getVersion() : null,
                b != null ? b.getVersion() : null);
        if (versionCmp != 0) {
            return -versionCmp;
        }
        LocalDateTime aTime = a != null ? a.getCreateTime() : null;
        LocalDateTime bTime = b != null ? b.getCreateTime() : null;
        if (aTime != null && bTime != null) {
            int timeCmp = bTime.compareTo(aTime);
            if (timeCmp != 0) {
                return timeCmp;
            }
        } else if (aTime != null) {
            return -1;
        } else if (bTime != null) {
            return 1;
        }
        Long aId = a != null ? a.getId() : null;
        Long bId = b != null ? b.getId() : null;
        if (aId != null && bId != null) {
            return Long.compare(bId, aId);
        }
        return 0;
    }

    private static final class EnsureCandidate {
        private Long systemId;
        private Project latestProject;
        private Long latestSuccessTaskId;
        private Long latestComponentTaskId;
        private Long fallbackComponentTaskId;
        private boolean scaDisabledOrMissing;
        private boolean needsInventoryRefresh;
        private Boolean usedOnDemandScan;
    }

    @Transactional
    public void deleteByProjectId(Long projectId) {
        if (projectId == null) {
            return;
        }
        List<SbomComponent> components = sbomComponentRepository.findByProjectId(projectId);
        List<Long> componentIds = new ArrayList<Long>();
        for (SbomComponent component : components) {
            if (component.getId() != null) {
                componentIds.add(component.getId());
            }
        }
        if (!componentIds.isEmpty()) {
            summaryRepository.deleteBySbomComponentIdIn(componentIds);
        }
        sbomComponentRepository.deleteByProjectId(projectId);
        sbomDocumentRepository.deleteByProjectId(projectId);
    }

    private void deleteDocumentData(SbomDocument document) {
        List<SbomComponent> components = sbomComponentRepository.findBySbomDocumentId(document.getId());
        List<Long> componentIds = new ArrayList<Long>();
        for (SbomComponent component : components) {
            if (component.getId() != null) {
                componentIds.add(component.getId());
            }
        }
        if (!componentIds.isEmpty()) {
            summaryRepository.deleteBySbomComponentIdIn(componentIds);
        }
        sbomComponentRepository.deleteBySbomDocumentId(document.getId());
        sbomDocumentRepository.delete(document);
        sbomDocumentRepository.flush();
    }

    private Map<Long, List<ComponentVulnerability>> groupVulnerabilities(
            List<ComponentVulnerability> vulnerabilities) {
        if (vulnerabilities == null || vulnerabilities.isEmpty()) {
            return Collections.emptyMap();
        }
        Map<Long, List<ComponentVulnerability>> grouped =
                new HashMap<Long, List<ComponentVulnerability>>();
        for (ComponentVulnerability vulnerability : vulnerabilities) {
            Long componentId = vulnerability.getComponent() != null
                    ? vulnerability.getComponent().getId()
                    : null;
            if (componentId == null) {
                continue;
            }
            List<ComponentVulnerability> rows = grouped.get(componentId);
            if (rows == null) {
                rows = new ArrayList<ComponentVulnerability>();
                grouped.put(componentId, rows);
            }
            rows.add(vulnerability);
        }
        return grouped;
    }

    private SbomComponent toSbomComponent(
            SbomDocument document,
            Project project,
            AuditTask task,
            ProjectComponent source) {
        SbomComponent component = new SbomComponent();
        component.setSbomDocumentId(document.getId());
        component.setSystemId(project.getSystemId());
        component.setProjectId(project.getId());
        component.setProjectName(project.getName());
        component.setProjectVersion(project.getVersion());
        component.setAuditTaskId(task.getId());
        component.setEcosystem(PackageCoordinateNormalizer.normalizeEcosystem(source.getEcosystem()));
        component.setPackageName(source.getPackageName());
        component.setNormalizedName(SbomCoordinateNormalizer.normalizedName(
                source.getEcosystem(), source.getPackageName()));
        component.setGroupName(SbomCoordinateNormalizer.groupName(
                source.getEcosystem(), source.getPackageName()));
        component.setArtifactName(SbomCoordinateNormalizer.artifactName(
                source.getEcosystem(), source.getPackageName()));
        component.setVersion(source.getVersion());
        component.setPurl(SbomCoordinateNormalizer.toPurl(
                source.getEcosystem(), source.getPackageName(), source.getVersion()));
        component.setScope(source.getScope());
        component.setSourcePath(source.getSourcePath());
        component.setDirect(source.getDirect());
        component.setVersionResolved(source.getVersionResolved());
        component.setResolutionConfidence(source.getResolutionConfidence());
        component.setResolutionSource(source.getResolutionSource());
        component.setDetectedTime(source.getDetectedTime() != null
                ? source.getDetectedTime()
                : LocalDateTime.now());
        return component;
    }

    private List<SbomComponentVulnerabilitySummary> buildSummaries(
            List<ProjectComponent> sourceComponents,
            Map<Long, SbomComponent> bySourceComponentId,
            Map<Long, List<ComponentVulnerability>> vulnerabilitiesByComponent) {
        List<SbomComponentVulnerabilitySummary> summaries =
                new ArrayList<SbomComponentVulnerabilitySummary>();
        for (ProjectComponent source : sourceComponents) {
            SbomComponent target = bySourceComponentId.get(source.getId());
            if (target == null) {
                continue;
            }
            List<ComponentVulnerability> vulnerabilities = vulnerabilitiesByComponent.get(source.getId());
            SbomComponentVulnerabilitySummary summary = new SbomComponentVulnerabilitySummary();
            summary.setSbomComponentId(target.getId());
            applyVulnerabilityCounts(summary, vulnerabilities);
            summaries.add(summary);
        }
        return summaries;
    }

    private void applyVulnerabilityCounts(
            SbomComponentVulnerabilitySummary summary,
            List<ComponentVulnerability> vulnerabilities) {
        if (vulnerabilities == null || vulnerabilities.isEmpty()) {
            return;
        }
        summary.setVulnCount(vulnerabilities.size());
        double maxCvss = -1D;
        for (ComponentVulnerability vulnerability : vulnerabilities) {
            String severity = vulnerability.getSeverity() != null
                    ? vulnerability.getSeverity().trim().toUpperCase()
                    : "UNKNOWN";
            if ("CRITICAL".equals(severity)) {
                summary.setCriticalCount(summary.getCriticalCount() + 1);
            } else if ("HIGH".equals(severity)) {
                summary.setHighCount(summary.getHighCount() + 1);
            } else if ("MEDIUM".equals(severity)) {
                summary.setMediumCount(summary.getMediumCount() + 1);
            } else if ("LOW".equals(severity)) {
                summary.setLowCount(summary.getLowCount() + 1);
            } else {
                summary.setUnknownCount(summary.getUnknownCount() + 1);
            }
            if (Boolean.TRUE.equals(vulnerability.getReachable())) {
                summary.setReachableVulnCount(summary.getReachableVulnCount() + 1);
            }
            if (!"fixed".equalsIgnoreCase(vulnerability.getStatus())
                    && !"false_positive".equalsIgnoreCase(vulnerability.getStatus())) {
                summary.setOpenVulnCount(summary.getOpenVulnCount() + 1);
            }
            if (vulnerability.getCvssScore() != null) {
                maxCvss = Math.max(maxCvss, vulnerability.getCvssScore());
            }
        }
        if (maxCvss >= 0D) {
            summary.setMaxCvssScore(maxCvss);
        }
    }

    private String buildCycloneDxJson(
            SbomDocument document,
            Project project,
            AuditTask task,
            List<SbomComponent> components,
            List<SbomComponentVulnerabilitySummary> summaries) {
        Map<Long, SbomComponentVulnerabilitySummary> summaryByComponent =
                new HashMap<Long, SbomComponentVulnerabilitySummary>();
        for (SbomComponentVulnerabilitySummary summary : summaries) {
            summaryByComponent.put(summary.getSbomComponentId(), summary);
        }

        JSONObject root = new JSONObject();
        root.put("bomFormat", "CycloneDX");
        root.put("specVersion", document.getSchemaVersion());
        root.put("serialNumber", buildSerialNumber(task.getId()));
        root.put("version", 1);

        JSONObject metadata = new JSONObject();
        LocalDateTime completedAt = task.getEndTime() != null ? task.getEndTime() : LocalDateTime.now();
        metadata.put("timestamp", completedAt.atOffset(ZoneOffset.UTC).toString());
        JSONObject application = new JSONObject();
        application.put("type", "application");
        application.put("name", project.getName());
        application.put("version", project.getVersion());
        metadata.put("component", application);
        root.put("metadata", metadata);

        JSONArray componentRows = new JSONArray();
        for (SbomComponent component : components) {
            JSONObject row = new JSONObject();
            row.put("type", "library");
            if (StringUtils.hasText(component.getGroupName())) {
                row.put("group", component.getGroupName());
            }
            row.put("name", component.getArtifactName());
            if (StringUtils.hasText(component.getVersion())) {
                row.put("version", component.getVersion());
            }
            if (StringUtils.hasText(component.getPurl())) {
                row.put("purl", component.getPurl());
                row.put("bom-ref", component.getPurl());
            } else {
                row.put("bom-ref", "component:" + component.getId());
            }
            JSONArray properties = new JSONArray();
            addProperty(properties, "aicodeaudit:ecosystem", component.getEcosystem());
            addProperty(properties, "aicodeaudit:scope", component.getScope());
            addProperty(properties, "aicodeaudit:direct", String.valueOf(component.getDirect()));
            addProperty(properties, "aicodeaudit:sourcePath", component.getSourcePath());
            SbomComponentVulnerabilitySummary summary = summaryByComponent.get(component.getId());
            if (summary != null) {
                addProperty(properties, "aicodeaudit:vulnerabilityCount",
                        String.valueOf(summary.getVulnCount()));
            }
            row.put("properties", properties);
            componentRows.add(row);
        }
        root.put("components", componentRows);
        return root.toJSONString();
    }

    private void addProperty(JSONArray properties, String name, String value) {
        if (!StringUtils.hasText(value)) {
            return;
        }
        JSONObject property = new JSONObject();
        property.put("name", name);
        property.put("value", value);
        properties.add(property);
    }

    private String buildSerialNumber(Long auditTaskId) {
        UUID uuid = UUID.nameUUIDFromBytes(
                ("aicodeaudit-sbom-" + auditTaskId).getBytes(StandardCharsets.UTF_8));
        return "urn:uuid:" + uuid;
    }
}
