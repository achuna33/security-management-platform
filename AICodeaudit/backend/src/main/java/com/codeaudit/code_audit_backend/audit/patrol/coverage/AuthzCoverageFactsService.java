package com.codeaudit.code_audit_backend.audit.patrol.coverage;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.knowledge.ProjectKnowledgeService;
import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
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
import java.util.ArrayList;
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

    /** 工作流 C：确定性种子写入（缺席=不写，不阻塞事实计算）。 */
    @Autowired(required = false)
    private ProjectKnowledgeService projectKnowledgeService;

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
                seedKnowledge(projectId, config, registry, byFile.size(), entries.size());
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

    /**
     * 工作流 C：确定性种子——覆盖事实计算成功时把注册汇总沉淀为项目知识（同键覆盖，
     * 每轮扫描刷新；知识库冷启动即有确定性内容，不依赖批次蒸馏）。失败不阻塞事实计算。
     */
    private void seedKnowledge(Long projectId, ProjectConfigDTO config,
                               AuthzControlRegistry registry, int coveredFiles, int totalEntries) {
        if (projectKnowledgeService == null) {
            return;
        }
        try {
            List<String> descriptions = new ArrayList<String>();
            List<AuthzControlRegistry.Registration> registrations = registry.registrations();
            for (int i = 0; i < registrations.size() && i < 5; i++) {
                AuthzControlRegistry.Registration r = registrations.get(i);
                descriptions.add(r.kind() + " include=" + r.includePatterns()
                        + " exclude=" + r.excludePatterns() + " 源 " + r.sourceRef());
            }
            ProjectKnowledge knowledge = new ProjectKnowledge();
            knowledge.setProjectId(projectId);
            knowledge.setKind(ProjectKnowledge.Kind.AUTHZ_CONTROL);
            knowledge.setTitle("鉴权控制注册汇总");
            knowledge.setContent(seedContent(registrations.size(), descriptions, coveredFiles, totalEntries));
            knowledge.setOrigin(ProjectKnowledge.Origin.DETERMINISTIC);
            knowledge.setScanFileUuid(config.getFileUuid());
            projectKnowledgeService.record(knowledge);
        } catch (Exception e) {
            log.info("[CoverageFacts] 知识种子写入失败（忽略）projectId={} reason={}", projectId, e.getMessage());
        }
    }

    /** 种子正文（纯函数，供单测）：注册条数 + 前 5 条注册形态 + 入口覆盖面。 */
    static String seedContent(int totalRegistrations, List<String> registrationDescriptions,
                              int coveredFiles, int totalEntries) {
        StringBuilder sb = new StringBuilder();
        sb.append("制品内提取到鉴权控制注册 ").append(totalRegistrations)
                .append(" 条，事实覆盖入口文件 ").append(coveredFiles).append('/').append(totalEntries).append("：");
        for (int i = 0; i < registrationDescriptions.size(); i++) {
            if (i > 0) {
                sb.append("；");
            }
            sb.append(registrationDescriptions.get(i));
        }
        if (totalRegistrations > registrationDescriptions.size()) {
            sb.append("；等共 ").append(totalRegistrations).append(" 条");
        }
        return sb.toString();
    }

    @PreDestroy
    void clearCache() {
        synchronized (cache) {
            cache.clear();
        }
    }
}
