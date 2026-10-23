package com.codeaudit.code_audit_backend.utils;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.regex.Pattern;

/**
 * 技能包路径：内置技能留在 classpath（resources/skills）；ZIP 导入的技能包安装到
 * jar 外 {@code config/skills/<skillId>/}（可写、可热加载）。
 */
public final class SkillPackagePaths {

    public static final String MANIFEST_FILE_NAME = "skill.yml";
    /** Claude/DeepSeek 等 harness 导出的技能说明文件（frontmatter + 正文）。 */
    public static final String SKILL_MD_FILE_NAME = "SKILL.md";
    public static final String META_FILE_NAME = "skill-import-meta.json";

    private static final String RUNTIME_DIR_RELATIVE = "config/skills";
    /**
     * Skill ids become directory names and are later used by the script
     * runner.  Keep the grammar deliberately small: a package id must be one
     * path segment and must never be able to encode a parent/absolute path.
     */
    private static final Pattern SAFE_SKILL_ID =
            Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,63}");

    private SkillPackagePaths() {
    }

    /** 导入技能包根目录（jar 外，可写）。 */
    public static Path resolveRuntimeDir() {
        Path dir = RepoRootResolver.resolveRepoRoot().resolve(RUNTIME_DIR_RELATIVE);
        try {
            Files.createDirectories(dir);
        } catch (IOException ignored) {
            // 调用方写入时再处理失败
        }
        return dir;
    }

    /**
     * 解析技能包根目录：优先使用 Spring 配置 ai.skill.package-dir（绝对/相对路径均可），
     * 缺省回落到 config/skills。
     */
    public static Path resolveRoot(String configuredDir) {
        if (configuredDir != null && !configuredDir.trim().isEmpty()) {
            return Paths.get(configuredDir.trim()).toAbsolutePath().normalize();
        }
        return resolveRuntimeDir();
    }

    /** 单个导入技能包目录：<root>/<skillId>/ */
    public static Path skillDirIn(Path root, String skillId) {
        if (root == null) {
            throw new IllegalArgumentException("技能包根目录不能为空");
        }
        String safeId = requireSafeSkillId(skillId);
        Path normalizedRoot = root.toAbsolutePath().normalize();
        Path result = normalizedRoot.resolve(safeId).normalize();
        if (!result.startsWith(normalizedRoot) || result.equals(normalizedRoot)) {
            // Keep this invariant here as a second line of defence even if
            // callers already validated the id.
            throw new IllegalArgumentException("技能 ID 路径非法");
        }
        return result;
    }

    /** Validate and normalize an id received from a manifest or URL path. */
    public static String requireSafeSkillId(String skillId) {
        String value = skillId == null ? "" : skillId.trim();
        if (!SAFE_SKILL_ID.matcher(value).matches()
                || ".".equals(value) || "..".equals(value)) {
            throw new IllegalArgumentException(
                    "技能 ID 非法（仅允许单段字母、数字、点、下划线和连字符）");
        }
        return value;
    }
}
