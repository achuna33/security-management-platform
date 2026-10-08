package com.codeaudit.code_audit_backend.audit.ai.skill;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

class AuditSkillRegistryTest {

    private SkillGlobalConfigService configService;
    private AuditSkillRegistry registry;

    private static SkillManifest manifest(String id, boolean enabledByDefault, int order,
                                          List<String> languages, List<String> defectTypes) {
        SkillManifest manifest = new SkillManifest();
        manifest.setId(id);
        manifest.setName(id);
        manifest.setEnabledByDefault(enabledByDefault);
        manifest.setOrder(order);
        manifest.setPromptSection("规则-" + id);
        SkillTriggers triggers = new SkillTriggers();
        triggers.setLanguages(languages);
        triggers.setDefectTypes(defectTypes);
        manifest.setTriggers(triggers);
        return manifest;
    }

    @BeforeEach
    void setUp() {
        configService = Mockito.mock(SkillGlobalConfigService.class);
        when(configService.resolveOverrides()).thenReturn(Collections.emptyMap());
        List<SkillManifest> manifests = Arrays.asList(
                manifest("lang-java-rules", true, 100, Collections.singletonList("java"), null),
                manifest("lang-php-rules", true, 100, Collections.singletonList("php"), null),
                manifest("sca-component-rules", true, 200, null, Collections.singletonList("SCA")),
                manifest("disabled-skill", false, 50, null, null));
        registry = new AuditSkillRegistry(new BuiltinSkillLoader(manifests), configService);
    }

    @Test
    void languageAliasGroupsMatchJavaFamily() {
        List<ResolvedSkill> skills = registry.resolve(SkillResolutionInput.of(1L, "java源码", "SQL注入"));
        assertEquals(Collections.singletonList("lang-java-rules"), ids(skills));
    }

    @Test
    void phpProjectDoesNotHitJavaSkill() {
        List<ResolvedSkill> skills = registry.resolve(SkillResolutionInput.of(1L, "php语言", "XSS"));
        assertEquals(Collections.singletonList("lang-php-rules"), ids(skills));
    }

    @Test
    void scaDefectTypeMatchesCaseInsensitive() {
        List<ResolvedSkill> skills = registry.resolve(SkillResolutionInput.of(1L, "java", "SCA"));
        assertEquals(Arrays.asList("lang-java-rules", "sca-component-rules"), ids(skills));
    }

    @Test
    void disabledByDefaultSkillExcludedUnlessGlobalSwitchEnables() {
        List<ResolvedSkill> skills = registry.resolve(SkillResolutionInput.of(1L, "java", "SQL注入"));
        assertTrue(ids(skills).isEmpty() || !ids(skills).contains("disabled-skill"));

        Map<String, Boolean> overrides = new HashMap<>();
        overrides.put("disabled-skill", true);
        when(configService.resolveOverrides()).thenReturn(overrides);
        List<ResolvedSkill> overridden = registry.resolve(SkillResolutionInput.of(1L, "java", "SQL注入"));
        assertTrue(ids(overridden).contains("disabled-skill"));
    }

    @Test
    void globalSwitchCanDisableDefaultSkill() {
        Map<String, Boolean> overrides = new HashMap<>();
        overrides.put("lang-java-rules", false);
        when(configService.resolveOverrides()).thenReturn(overrides);
        List<ResolvedSkill> skills = registry.resolve(SkillResolutionInput.of(1L, "java", "SQL注入"));
        assertTrue(ids(skills).isEmpty());
    }

    @Test
    void resolvedSkillsCarryOverrideFlag() {
        Map<String, Boolean> overrides = new HashMap<>();
        overrides.put("lang-java-rules", true);
        when(configService.resolveOverrides()).thenReturn(overrides);
        List<ResolvedSkill> skills = registry.resolve(SkillResolutionInput.of(1L, "java", "SQL注入"));
        assertEquals(1, skills.size());
        assertTrue(skills.get(0).isGlobalOverridden());
    }

    @Test
    void duplicateIdRejected() {
        List<SkillManifest> duplicates = Arrays.asList(
                manifest("dup", true, 1, null, null),
                manifest("dup", true, 2, null, null));
        try {
            new AuditSkillRegistry(new BuiltinSkillLoader(duplicates), configService);
            throw new AssertionError("重复技能 ID 应启动失败");
        } catch (IllegalStateException expected) {
            assertTrue(expected.getMessage().contains("dup"));
        }
    }

    @Test
    void importedSkillsMergedAndHotReloadable() {
        SkillManifest imported = manifest("demo-imported", true, 10, null, null);
        SkillPackageService packageService = Mockito.mock(SkillPackageService.class);
        when(packageService.loadImported()).thenReturn(Collections.singletonList(imported));
        when(packageService.loadPendingReviewIds()).thenReturn(Collections.<String>emptySet());
        AuditSkillRegistry merged = new AuditSkillRegistry(
                new BuiltinSkillLoader(Arrays.asList(manifest("builtin-a", true, 100, null, null))),
                configService, packageService);

        assertTrue(merged.isImported("demo-imported"));
        assertFalse(merged.isImported("builtin-a"));
        assertEquals(Arrays.asList("demo-imported", "builtin-a"),
                ids(merged.resolve(SkillResolutionInput.of(1L, null, null))));

        // 卸载后热加载：导入技能消失
        when(packageService.loadImported()).thenReturn(Collections.<SkillManifest>emptyList());
        merged.reloadImported();
        assertFalse(merged.isImported("demo-imported"));
        assertFalse(merged.exists("demo-imported"));
    }

    @Test
    void pendingReviewExcludesImportedSkillUntilConfirmed() {
        SkillManifest imported = manifest("demo-imported", true, 10, null, null);
        SkillPackageService packageService = Mockito.mock(SkillPackageService.class);
        when(packageService.loadImported()).thenReturn(Collections.singletonList(imported));
        when(packageService.loadPendingReviewIds()).thenReturn(Collections.singleton("demo-imported"));
        AuditSkillRegistry merged = new AuditSkillRegistry(
                new BuiltinSkillLoader(Arrays.asList(manifest("builtin-a", true, 100, null, null))),
                configService, packageService);

        // 待审核硬性排除：enabledByDefault=true 也不参与解析
        assertTrue(merged.isPendingReview("demo-imported"));
        assertEquals(Collections.singletonList("builtin-a"),
                ids(merged.resolve(SkillResolutionInput.of(1L, null, null))));

        // 确认放行后热加载 → 生效
        when(packageService.loadPendingReviewIds()).thenReturn(Collections.<String>emptySet());
        merged.reloadImported();
        assertFalse(merged.isPendingReview("demo-imported"));
        assertEquals(Arrays.asList("demo-imported", "builtin-a"),
                ids(merged.resolve(SkillResolutionInput.of(1L, null, null))));
    }

    @Test
    void importedIdConflictingWithBuiltinIsIgnored() {
        SkillManifest imported = manifest("builtin-a", true, 1, null, null);
        SkillPackageService packageService = Mockito.mock(SkillPackageService.class);
        when(packageService.loadImported()).thenReturn(Collections.singletonList(imported));
        when(packageService.loadPendingReviewIds()).thenReturn(Collections.singleton("builtin-a"));
        AuditSkillRegistry merged = new AuditSkillRegistry(
                new BuiltinSkillLoader(Arrays.asList(manifest("builtin-a", true, 100, null, null))),
                configService, packageService);
        // 冲突导入包被忽略，内置版本仍在；内置技能不受待审核集合影响
        assertFalse(merged.isImported("builtin-a"));
        assertTrue(merged.exists("builtin-a"));
        assertEquals(Collections.singletonList("builtin-a"),
                ids(merged.resolve(SkillResolutionInput.of(1L, null, null))));
    }

    @Test
    void orderingStableByOrderThenId() {
        List<SkillManifest> unordered = Arrays.asList(
                manifest("b-skill", true, 100, null, null),
                manifest("a-skill", true, 100, null, null),
                manifest("z-skill", true, 10, null, null));
        AuditSkillRegistry ordered = new AuditSkillRegistry(
                new BuiltinSkillLoader(unordered), configService);
        assertEquals(Arrays.asList("z-skill", "a-skill", "b-skill"),
                ids(ordered.resolve(SkillResolutionInput.of(1L, null, null))));
    }

    private static List<String> ids(List<ResolvedSkill> skills) {
        List<String> ids = new ArrayList<>();
        for (ResolvedSkill skill : skills) {
            ids.add(skill.getId());
        }
        return ids;
    }
}
