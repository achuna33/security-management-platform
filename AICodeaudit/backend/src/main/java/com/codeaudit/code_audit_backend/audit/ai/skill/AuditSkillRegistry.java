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
 * 运行期按「触发匹配 + 平台级开关覆盖」解析出有序技能集。
 * <p>
 * 开关为平台级（全项目统一）；技能是否适用于某次审计由清单触发条件（语言/漏洞类型/引擎）决定。
 * 导入技能须人工确认放行（review CONFIRMED）后方可参与解析——待审核技能硬性排除，
 * 无论清单 enabledByDefault 与平台开关如何声明。
 * resolve 过程异常按空技能集放行（失败开放），不阻断审计主链路。
 */
@Component
@Slf4j
public class AuditSkillRegistry {

    private final BuiltinSkillLoader builtinSkillLoader;
    private final SkillGlobalConfigService skillGlobalConfigService;
    private final SkillPackageService skillPackageService;

    private final Map<String, SkillManifest> manifests = new LinkedHashMap<>();
    private final Set<String> importedIds = new HashSet<>();
    private final Set<String> pendingReviewIds = new HashSet<>();

    @Autowired
    public AuditSkillRegistry(BuiltinSkillLoader loader,
                              SkillGlobalConfigService skillGlobalConfigService,
                              SkillPackageService skillPackageService) {
        this.builtinSkillLoader = loader;
        this.skillGlobalConfigService = skillGlobalConfigService;
        this.skillPackageService = skillPackageService;
        reload();
    }

    /** 兼容无导入能力的测试构造（等价于无导入包）。 */
    public AuditSkillRegistry(BuiltinSkillLoader loader,
                              SkillGlobalConfigService skillGlobalConfigService) {
        this(loader, skillGlobalConfigService, null);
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
        pendingReviewIds.clear();
        if (skillPackageService != null) {
            pendingReviewIds.addAll(skillPackageService.loadPendingReviewIds());
        }
        log.info("审计技能注册表加载完成 builtin={} imported={} total={} pendingReview={}",
                manifests.size() - importedIds.size(), importedIds.size(), manifests.size(),
                pendingReviewIds.size());
    }

    /** 导入/卸载技能包后调用：重建注册表。 */
    public synchronized void reloadImported() {
        reload();
    }

    public boolean isImported(String skillId) {
        return skillId != null && importedIds.contains(skillId.trim());
    }

    /** 导入技能是否仍待人工确认（内置技能恒为 false）。 */
    public boolean isPendingReview(String skillId) {
        return skillId != null && pendingReviewIds.contains(skillId.trim());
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
     * 解析本次审计目标命中的技能集：触发匹配 ∩ 平台级开关覆盖，按 (order, id) 排序。
     * input.projectId 仅作日志上下文，不参与解析。
     */
    public List<ResolvedSkill> resolve(SkillResolutionInput input) {
        if (input == null) {
            return Collections.emptyList();
        }
        try {
            return resolveGated(manifest -> manifest.getTriggers()
                    .matches(input.getLanguage(), input.getDefectType(), input.getEngineCode()));
        } catch (Exception e) {
            log.warn("审计技能解析失败，按空技能集继续 projectId={}: {}",
                    input.getProjectId(), e.getMessage());
            return Collections.emptyList();
        }
    }

    /**
     * 对话链路解析：仅命中「显式声明缺陷类型关键词且关键词出现在用户消息文本」的技能，
     * 语言维度照常用项目配置语言做别名组匹配；通配技能（defectTypes 为空）不进入对话，
     * 仍只作用于缺陷审计。projectId 仅作日志上下文，不参与解析。
     */
    public List<ResolvedSkill> resolveForChat(Long projectId, String language, String message) {
        try {
            return resolveGated(manifest -> manifest.getTriggers().matchesChat(language, message));
        } catch (Exception e) {
            log.warn("对话技能解析失败，按空技能集继续 projectId={}: {}", projectId, e.getMessage());
            return Collections.emptyList();
        }
    }

    /** 门控循环：待审核排除 → 平台级开关覆盖 → 启用判定 → 触发匹配，按 (order, id) 排序输出。 */
    private List<ResolvedSkill> resolveGated(java.util.function.Predicate<SkillManifest> matcher) {
        Map<String, Boolean> overrides =
                skillGlobalConfigService != null
                        ? skillGlobalConfigService.resolveOverrides()
                        : Collections.<String, Boolean>emptyMap();
        List<ResolvedSkill> resolved = new ArrayList<>();
        for (SkillManifest manifest : all()) {
            // 待审核排除仅对已注册的导入技能生效：同 ID 内置技能不受残留导入目录影响
            if (isImported(manifest.getId()) && isPendingReview(manifest.getId())) {
                continue;
            }
            Boolean override = overrides.get(manifest.getId());
            boolean enabled = override != null ? override : manifest.isEnabledByDefault();
            if (!enabled) {
                continue;
            }
            if (!matcher.test(manifest)) {
                continue;
            }
            resolved.add(new ResolvedSkill(manifest, override != null));
        }
        return resolved;
    }
}
