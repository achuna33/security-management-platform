package com.codeaudit.code_audit_backend.component;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import com.codeaudit.code_audit_backend.dto.ComponentRiskFindingDTO;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 组件风险「涉及系统」搜索时的按需补扫：
 * 覆盖未开启「扫描组件漏洞」的项目——只要最新成功审计制品仍在，就提取依赖清单并落库。
 * <p>
 * 搜索快路径只落库坐标，不做全量漏洞情报查询，以降低首次搜索耗时。
 */
@Service
@Slf4j
public class SbomOnDemandComponentBackfill {

    private final ScaRuntimeConfig scaRuntimeConfig;
    private final DependencyExtractor dependencyExtractor;
    private final ComponentPersistenceService componentPersistenceService;
    private final ProjectComponentRepository projectComponentRepository;
    private final String uploadFilePath;

    public SbomOnDemandComponentBackfill(
            ScaRuntimeConfig scaRuntimeConfig,
            DependencyExtractor dependencyExtractor,
            ComponentPersistenceService componentPersistenceService,
            ProjectComponentRepository projectComponentRepository,
            @Value("${uploadFilePath}") String uploadFilePath) {
        this.scaRuntimeConfig = scaRuntimeConfig;
        this.dependencyExtractor = dependencyExtractor;
        this.componentPersistenceService = componentPersistenceService;
        this.projectComponentRepository = projectComponentRepository;
        this.uploadFilePath = uploadFilePath;
    }

    /**
     * @return true 若任务上已有组件，或本次成功写入至少 1 个组件
     */
    public boolean backfillFromTask(Project project, AuditTask task) {
        return backfillFromTask(project, task, null);
    }

    /**
     * @param searchKeyword 可选；用于截断时优先保留名称匹配的包，不改变「尽量落全量」的目标
     * @return true 若任务上已有组件，或本次成功写入至少 1 个组件
     */
    public boolean backfillFromTask(Project project, AuditTask task, String searchKeyword) {
        if (project == null || task == null || task.getId() == null) {
            return false;
        }
        if (projectComponentRepository.countByAuditTaskId(task.getId()) > 0) {
            if (!shouldRefreshIncompleteInventory(task.getId(), searchKeyword)) {
                return true;
            }
            log.info("Search SCA backfill refresh: existing inventory misses keyword='{}' systemId={} projectId={} taskId={}",
                    searchKeyword, project.getSystemId(), project.getId(), task.getId());
        }
        Path artifactPath = resolveArtifactPath(task);
        if (artifactPath == null || !Files.exists(artifactPath)) {
            log.info("Search SCA backfill skip: artifact missing systemId={} projectId={} taskId={} filePath={} fileUuid={}",
                    project.getSystemId(), project.getId(), task.getId(), task.getFilePath(), task.getFileUuid());
            return false;
        }

        List<String> warnings = new ArrayList<String>();
        try {
            DependencyExtractionResult extraction = dependencyExtractor.extract(artifactPath);
            if (extraction.getWarnings() != null) {
                warnings.addAll(extraction.getWarnings());
            }
            List<ResolvedDependency> dependencies = filterDependencies(
                    prioritizeForSearch(extraction.getDependencies(), searchKeyword));
            if (dependencies.isEmpty()) {
                log.info("Search SCA backfill skip: no dependencies systemId={} projectId={} taskId={}",
                        project.getSystemId(), project.getId(), task.getId());
                return false;
            }

            // 搜索快路径：只落库依赖清单，跳过全量漏洞查询
            Map<ResolvedDependency, List<ComponentRiskFindingDTO>> findingsByDep =
                    new LinkedHashMap<ResolvedDependency, List<ComponentRiskFindingDTO>>();
            for (ResolvedDependency dep : dependencies) {
                findingsByDep.put(dep, Collections.<ComponentRiskFindingDTO>emptyList());
            }

            ComponentScanResult persisted = componentPersistenceService.persistScan(
                    project.getId(), task.getId(), dependencies, findingsByDep, warnings);
            boolean ok = persisted != null
                    && ComponentScanResult.STATUS_SUCCESS.equals(persisted.getStatus())
                    && persisted.getTotalComponents() > 0;
            log.info("Search SCA inventory backfill finished systemId={} projectId={} taskId={} components={} status={}",
                    project.getSystemId(), project.getId(), task.getId(),
                    persisted != null ? persisted.getTotalComponents() : 0,
                    persisted != null ? persisted.getStatus() : "null");
            return ok;
        } catch (Exception ex) {
            log.warn("Search SCA backfill failed systemId={} projectId={} taskId={}: {}",
                    project.getSystemId(), project.getId(), task.getId(), ex.getMessage());
            return false;
        }
    }

    private List<ResolvedDependency> prioritizeForSearch(
            List<ResolvedDependency> dependencies, String searchKeyword) {
        if (dependencies == null || dependencies.isEmpty() || !StringUtils.hasText(searchKeyword)) {
            return dependencies != null ? dependencies : Collections.<ResolvedDependency>emptyList();
        }
        final String needle = searchKeyword.trim().toLowerCase(Locale.ROOT);
        List<ResolvedDependency> ranked = new ArrayList<ResolvedDependency>(dependencies);
        ranked.sort(new Comparator<ResolvedDependency>() {
            @Override
            public int compare(ResolvedDependency a, ResolvedDependency b) {
                return Integer.compare(matchScore(b, needle), matchScore(a, needle));
            }
        });
        return ranked;
    }

    private static int matchScore(ResolvedDependency dep, String needle) {
        if (dep == null || !StringUtils.hasText(dep.getPackageName())) {
            return 0;
        }
        String name = dep.getPackageName().toLowerCase(Locale.ROOT);
        if (name.equals(needle)) {
            return 3;
        }
        if (name.contains(needle)) {
            return 2;
        }
        if (name.replace(":", "").contains(needle.replace(":", ""))) {
            return 1;
        }
        return 0;
    }

    private Path resolveArtifactPath(AuditTask task) {
        if (StringUtils.hasText(task.getFilePath())) {
            Path path = Paths.get(task.getFilePath()).normalize();
            if (Files.exists(path)) {
                return path;
            }
        }
        String filename = StringUtils.hasText(task.getFileUuid()) ? task.getFileUuid().trim() : null;
        if (!StringUtils.hasText(filename) || !StringUtils.hasText(uploadFilePath)) {
            return null;
        }
        Path configured = Paths.get(uploadFilePath).resolve(filename.replace('\\', '/')).normalize();
        if (Files.exists(configured)) {
            return configured;
        }
        if (!filename.contains(".") && !filename.contains("/")) {
            Path withZip = Paths.get(uploadFilePath).resolve(filename + ".zip").normalize();
            if (Files.exists(withZip)) {
                return withZip;
            }
        }
        return Files.exists(configured) ? configured : null;
    }

    private List<ResolvedDependency> filterDependencies(List<ResolvedDependency> input) {
        if (input == null || input.isEmpty()) {
            return Collections.emptyList();
        }
        List<ResolvedDependency> filtered = new ArrayList<ResolvedDependency>();
        int limit = Math.max(1, scaRuntimeConfig.getMaxPackages());
        for (ResolvedDependency dep : input) {
            if (dep.getScope() != null && "test".equalsIgnoreCase(dep.getScope())
                    && !scaRuntimeConfig.isIncludeTestScope()) {
                continue;
            }
            if (dep.getScope() != null && "import".equalsIgnoreCase(dep.getScope())) {
                continue;
            }
            filtered.add(dep);
            if (filtered.size() >= limit) {
                break;
            }
        }
        return filtered;
    }

    /**
     * 搜索关键词在已有清单中未命中时，强制重扫（覆盖历史上仅识别到含 pom.properties 的 JAR 的情况）。
     */
    private boolean shouldRefreshIncompleteInventory(Long taskId, String searchKeyword) {
        if (taskId == null || !StringUtils.hasText(searchKeyword)) {
            return false;
        }
        String keyword = searchKeyword.trim();
        if (keyword.isEmpty()) {
            return false;
        }
        return projectComponentRepository.countMatchingKeywordByAuditTaskId(taskId, keyword) <= 0;
    }
}
