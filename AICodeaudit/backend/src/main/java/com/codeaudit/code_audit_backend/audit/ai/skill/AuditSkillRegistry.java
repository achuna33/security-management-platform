package com.codeaudit.code_audit_backend.audit.ai.skill;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 审计技能注册中心（对标 StaticAnalysisEngineRegistry 的注册模式）：
 * 内置技能（classpath:skills）+ 导入技能（config/skills，ZIP 导入）启动期注册，
 * 导入/卸载后调用 {@link #reloadImported()} 热加载；
 * 运行期按「触发匹配 + 项目配置覆盖」解析出有序技能集。
 * <p>
 * resolve 过程异常按空技能集放行（失败开放），不阻断审计主链路。
 */
@Component
@Slf4j
public class AuditSkillRegistry {

    private final BuiltinSkillLoader builtinSkillLoader;
    private final ProjectSkillConfigService projectSkillConfigService;
    private final SkillPackageService skillPackageService;

    private final Map<String, SkillManifest> manifests = new LinkedHashMap<>();
    private final Set<String> importedIds = new HashSet<>();

    @Autowired
    public AuditSkillRegistry(BuiltinSkillLoader loader,
                              ProjectSkillConfigService projectSkillConfigService,
                              SkillPackageService skillPackageService) {
        this.builtinSkillLoader = loader;
        this.projectSkillConfigService = projectSkillConfigService;
        this.skillPackageService = skillPackageService;
        reload();
    }

    /** 兼容无导入能力的测试构造（等价于无导入包）。 */
    public AuditSkillRegistry(BuiltinSkillLoader loader,
                              ProjectSkillConfigService projectSkillConfigService) {
        this(loader, projectSkillConfigService, null);
    }

    /** 全量重建注册表：内置 + 导入；导入 id 与内置冲突时导入包拒绝合并并告警。 */
    public synchronized void reload() {
        List<SkillManifest> importedList = skillPackageService != null
                ? skillPackageService.loadImported()
                : Collections.<SkillManifest>emptyList();
        Map<String, SkillManifest> merged = new LinkedHashMap<>();
        for (SkillManifest manifest : builtinSkillLoader.load()) {
            SkillManifest existing = merged.put(manifest.getId(), manifest);
            if (existing != null) {
                throw new IllegalStateException("重复的审计技能 ID: " + manifest.getId());
            }
        }
        Set<String> imported = new HashSet<>();
        for (SkillManifest manifest : importedList) {
            if (merged.containsKey(manifest.getId())) {
                log.warn("导入技能与内置技能 ID 冲突，已忽略导入包 id={}", manifest.getId());
                continue;
            }
            merged.put(manifest.getId(), manifest);
            imported.add(manifest.getId());
        }
        manifests.clear();
        manifests.putAll(merged);
        importedIds.clear();
        importedIds.addAll(imported);
        log.info("审计技能注册表加载完成 builtin={} imported={} total={}",
                manifests.size() - importedIds.size(), importedIds.size(), manifests.size());
    }

    /** 导入/卸载技能包后调用：重建注册表。 */
    public synchronized void reloadImported() {
        reload();
    }

    public boolean isImported(String skillId) {
        return skillId != null && importedIds.contains(skillId.trim());
    }

    /** 全部已注册技能，按 (order, id) 稳定排序。 */
    public List<SkillManifest> all() {
        List<SkillManifest> list;
        synchronized (this) {
            list = new ArrayList<>(manifests.values());
        }
        list.sort(Comparator
                .comparingInt(SkillManifest::getOrder)
                .thenComparing(SkillManifest::getId));
        return list;
    }

    public SkillManifest byId(String skillId) {
        if (skillId == null) {
            return null;
        }
        synchronized (this) {
            return manifests.get(skillId.trim());
        }
    }

    public boolean exists(String skillId) {
        return byId(skillId) != null;
    }

    /**
     * 解析本次审计目标命中的技能集：触发匹配 ∩ 项目配置覆盖，按 (order, id) 排序。
     */
    public List<ResolvedSkill> resolve(SkillResolutionInput input) {
        if (input == null) {
            return Collections.emptyList();
        }
        try {
            Map<String, Boolean> overrides =
                    projectSkillConfigService != null
                            ? projectSkillConfigService.resolveOverrides(input.getProjectId())
                            : Collections.<String, Boolean>emptyMap();
            List<ResolvedSkill> resolved = new ArrayList<>();
            for (SkillManifest manifest : all()) {
                Boolean override = overrides.get(manifest.getId());
                boolean enabled = override != null ? override : manifest.isEnabledByDefault();
                if (!enabled) {
                    continue;
                }
                if (!manifest.getTriggers().matches(input.getLanguage(), input.getDefectType(), input.getEngineCode())) {
                    continue;
                }
                resolved.add(new ResolvedSkill(manifest, override != null));
            }
            return resolved;
        } catch (Exception e) {
            log.warn("审计技能解析失败，按空技能集继续 projectId={}: {}",
                    input.getProjectId(), e.getMessage());
            return Collections.emptyList();
        }
    }
}
