package com.codeaudit.code_audit_backend.utils;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * 技能包路径：内置技能留在 classpath（resources/skills）；ZIP 导入的技能包安装到
 * jar 外 {@code config/skills/<skillId>/}（可写、可热加载），仿 {@link DifyDslPaths} 的运行时目录模式。
 */
public final class SkillPackagePaths {

    public static final String MANIFEST_FILE_NAME = "skill.yml";
    public static final String META_FILE_NAME = "skill-import-meta.json";

    private static final String RUNTIME_DIR_RELATIVE = "config/skills";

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
        return root.resolve(skillId);
    }
}
