package com.codeaudit.code_audit_backend.audit.ai.agentloop.tools;

import com.codeaudit.code_audit_backend.utils.SkillPackagePaths;
import lombok.extern.slf4j.Slf4j;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * TODO-212/PR-B（TODO-214）：模式库装配解析——把「双层合并」收敛到单点。
 * <ul>
 *   <li>巡检轨道：技能绑定（config/skills/{id}/patterns/security-config.txt）——
 *       与 skill-id 热绑定链路同目录，SKILL.md 换包即换模式库；</li>
 *   <li>主轨道控制范式缺陷：显式文件路径配置（ai.audit.control-paradigm-tools.pattern-overrides-file）；</li>
 *   <li>共同纪律：开关（project-overrides-enabled，默认 false）关=纯内置层（行为基线）；
 *       文件缺席/解析失败一律回落内置层并告警，不炸批次。</li>
 * </ul>
 */
@Slf4j
public final class SecurityConfigPatternResolver {

    /** 技能包内模式库增量文件相对路径。 */
    public static final String SKILL_PATTERNS_RELATIVE_PATH = "patterns/security-config.txt";

    private SecurityConfigPatternResolver() {
    }

    /** 巡检轨道：技能绑定优先，缺席回落内置层。 */
    public static SecurityConfigPatternLibrary resolveForSkill(String skillId, boolean overridesEnabled) {
        if (!overridesEnabled || skillId == null || skillId.trim().isEmpty()) {
            return SecurityConfigPatternLibrary.builtin();
        }
        if (!skillId.trim().matches("[A-Za-z0-9][A-Za-z0-9._-]{0,63}")) {
            log.warn("[PatternResolver] skill-id 非法（路径段语法），回落内置模式库: {}", skillId);
            return SecurityConfigPatternLibrary.builtin();
        }
        try {
            Path patternsFile = SkillPackagePaths.resolveRuntimeDir()
                    .resolve(skillId.trim())
                    .resolve(SKILL_PATTERNS_RELATIVE_PATH);
            if (!Files.isRegularFile(patternsFile)) {
                log.info("[PatternResolver] 技能未携带模式库增量（{}），使用内置层: {}", skillId, patternsFile);
                return SecurityConfigPatternLibrary.builtin();
            }
            return mergeOrBuiltin(patternsFile);
        } catch (Exception e) {
            log.warn("[PatternResolver] 技能模式库加载失败，回落内置层 skill={} reason={}",
                    skillId, e.getMessage());
            return SecurityConfigPatternLibrary.builtin();
        }
    }

    /** 主轨道：显式文件路径（空=内置层）。 */
    public static SecurityConfigPatternLibrary resolveForFile(String overridesFilePath, boolean overridesEnabled) {
        if (!overridesEnabled || overridesFilePath == null || overridesFilePath.trim().isEmpty()) {
            return SecurityConfigPatternLibrary.builtin();
        }
        try {
            Path patternsFile = java.nio.file.Paths.get(overridesFilePath.trim());
            if (!Files.isRegularFile(patternsFile)) {
                log.warn("[PatternResolver] 模式库增量文件不存在，回落内置层: {}", overridesFilePath);
                return SecurityConfigPatternLibrary.builtin();
            }
            return mergeOrBuiltin(patternsFile);
        } catch (Exception e) {
            log.warn("[PatternResolver] 模式库增量文件路径非法，回落内置层: {} - {}",
                    overridesFilePath, e.getMessage());
            return SecurityConfigPatternLibrary.builtin();
        }
    }

    private static SecurityConfigPatternLibrary mergeOrBuiltin(Path patternsFile) {
        List<SecurityConfigPatternLibrary.Entry> overrides =
                SecurityConfigPatternLibrary.loadOverrides(patternsFile);
        if (overrides.isEmpty()) {
            return SecurityConfigPatternLibrary.builtin();
        }
        log.info("[PatternResolver] 模式库增量生效 file={} 条目={}", patternsFile, overrides.size());
        return SecurityConfigPatternLibrary.merge(SecurityConfigPatternLibrary.builtin(), overrides);
    }
}
