package com.codeaudit.code_audit_backend.audit.patrol.coverage;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.AuthzControlRegistry;
import com.codeaudit.code_audit_backend.scan.inventory.AuthzCoverageComputer;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.scan.inventory.EntryInventoryService;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.annotation.PreDestroy;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * TODO-212/PR-C（TODO-215）：覆盖事实的项目级供给——主轨道（命中缺陷审计）消费面。
 *
 * <p>巡检轨道在批次内一次预计算（patrolBatch 直接调用 batchFacts）；主轨道按缺陷逐个
 * 触发，本服务把「提取注册表 + 计算全项目入口事实」按 (projectId, fileUuid) 缓存，
 * 重扫换制品（fileUuid 变化）天然失效。开关默认 false=恒返回 null（零行为漂移）。</p>
 *
 * <p>失败纪律：任一环节失败（无清单/无制品/提取异常）返回 null 并告警——不注入事实，
 * 主轨道回落 LLM 检索自证（现行为）。</p>
 */
@Slf4j
@Service
public class AuthzCoverageFactsService {

    private static final int CACHE_MAX_ENTRIES = 32;

    @Value("${ai.audit.interceptor-coverage.facts-injection-enabled:false}")
    private boolean factsInjectionEnabled;

    @Value("${uploadFilePath:}")
    private String uploadFilePath;

    @Autowired(required = false)
    private EntryInventoryService entryInventoryService;

    @Autowired(required = false)
    private ProjectConfigService projectConfigService;

    /** (projectId:fileUuid) → (entryFilePath → 事实段)。LRU 有界，防长驻泄漏。 */
    private final Map<String, Map<String, String>> cache =
            java.util.Collections.synchronizedMap(
                    new LinkedHashMap<String, Map<String, String>>(16, 0.75f, true) {
                        @Override
                        protected boolean removeEldestEntry(
                                Map.Entry<String, Map<String, String>> eldest) {
                            return size() > CACHE_MAX_ENTRIES;
                        }
                    });

    /**
     * 按缺陷文件取事实段（无匹配/关闭/失败 → null，调用方不注入）。
     */
    public String factsForFile(Long projectId, String defectFilePath) {
        if (!factsInjectionEnabled || projectId == null || defectFilePath == null
                || defectFilePath.trim().isEmpty()) {
            return null;
        }
        Map<String, String> byFile = factsByFile(projectId);
        if (byFile == null || byFile.isEmpty()) {
            return null;
        }
        return byFile.get(normalizePath(defectFilePath));
    }

    private Map<String, String> factsByFile(Long projectId) {
        if (entryInventoryService == null || projectConfigService == null) {
            return null;
        }
        ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
        if (config == null || config.getFileUuid() == null || config.getFileUuid().trim().isEmpty()) {
            return null;
        }
        String cacheKey = projectId + ":" + config.getFileUuid();
        synchronized (cache) {
            Map<String, String> cached = cache.get(cacheKey);
            if (cached != null) {
                return cached;
            }
        }
        Map<String, String> computed = compute(projectId, config);
        synchronized (cache) {
            cache.put(cacheKey, computed);
        }
        return computed;
    }

    private Map<String, String> compute(Long projectId, ProjectConfigDTO config) {
        try {
            List<EntryRecord> entries = entryInventoryService.loadEntries(projectId);
            if (entries == null || entries.isEmpty()) {
                return null;
            }
            try (ProjectArchiveSession session = ProjectArchiveSession.open(
                    uploadFilePath, config.getFileUuid(), new DefaultCodeParser())) {
                AuthzControlRegistry registry = AuthzControlRegistry.extract(session);
                if (registry.isEmpty()) {
                    log.info("[CoverageFacts] 制品内未提取到控制注册（projectId={}，不注入）", projectId);
                    return null;
                }
                Map<String, String> byLogical = AuthzCoverageFacts.batchFacts(entries, registry);
                Map<String, String> byFile = new LinkedHashMap<String, String>();
                for (EntryRecord entry : entries) {
                    String fact = byLogical.get(entry.getLogicalId());
                    if (fact != null && entry.getFilePath() != null) {
                        byFile.put(normalizePath(entry.getFilePath()), fact);
                    }
                }
                log.info("[CoverageFacts] 注册 {} 条，事实覆盖入口文件 {} / {}（projectId={}）",
                        registry.registrations().size(), byFile.size(), entries.size(), projectId);
                return byFile;
            }
        } catch (Exception e) {
            log.warn("[CoverageFacts] 覆盖事实计算失败（不注入，回落 LLM 检索）projectId={} reason={}",
                    projectId, e.getMessage());
            return null;
        }
    }

    private static String normalizePath(String path) {
        String p = path.trim();
        while (p.startsWith("./")) {
            p = p.substring(2);
        }
        return p;
    }

    @PreDestroy
    void clearCache() {
        synchronized (cache) {
            cache.clear();
        }
    }
}
