package com.codeaudit.code_audit_backend.utils;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.Arrays;
import java.util.List;

/**
 * Dify DSL 路径：源模板留在 resources；项目/系统运行时副本写到 jar 外 {@code config/dify-dsl/}。
 */
public final class DifyDslPaths {

    public static final String DSL_FILE_NAME = "AI代码审计应用.yml";
    public static final String DSL_TEMPLATE_FILE_NAME = "AI代码审计应用.template.yml";
    public static final String DSL_SUPPLEMENT_FILE_NAME = "AI代码审计应用.supplement.yml";
    public static final String DSL_SUPPLEMENT_TEMPLATE_FILE_NAME = "AI代码审计应用.supplement.template.yml";

    /** 相对仓库/安装包根，或相对 backend/ 工作目录 */
    public static final String DEFAULT_DSL_RELATIVE_PATH = "src/main/resources/" + DSL_FILE_NAME;
    public static final String DEFAULT_DSL_TEMPLATE_RELATIVE_PATH = "src/main/resources/" + DSL_TEMPLATE_FILE_NAME;
    public static final String DEFAULT_DSL_SUPPLEMENT_RELATIVE_PATH = "src/main/resources/" + DSL_SUPPLEMENT_FILE_NAME;
    public static final String DEFAULT_DSL_SUPPLEMENT_TEMPLATE_RELATIVE_PATH =
            "src/main/resources/" + DSL_SUPPLEMENT_TEMPLATE_FILE_NAME;

    private static final String RUNTIME_DIR_RELATIVE = "config/dify-dsl";

    private DifyDslPaths() {
    }

    /** 运行时生成的项目/系统 DSL 目录（jar 外，可写）。 */
    public static Path resolveRuntimeDir() {
        Path dir = RepoRootResolver.resolveRepoRoot().resolve(RUNTIME_DIR_RELATIVE);
        try {
            Files.createDirectories(dir);
        } catch (IOException ignored) {
            // 调用方写入时再处理失败
        }
        return dir;
    }

    public static Path projectDslPath(long projectId) {
        return resolveRuntimeDir().resolve("AI代码审计应用.project-" + projectId + ".yml");
    }

    public static Path systemDslPath(long systemId) {
        return resolveRuntimeDir().resolve("AI代码审计应用.system-" + systemId + ".yml");
    }

    /**
     * 源 DSL。开发环境优先读 {@code backend/src/main/resources}，打包环境从 classpath
     * 解出到 jar 外的 {@code config/dify-dsl/}，避免生产环境依赖源码目录。
     */
    public static Path locateSourceDslFile() {
        return locateSourceFile(DSL_FILE_NAME, sourceDslCandidates());
    }

    public static Path locateSourceTemplateFile() {
        return locateSourceFile(DSL_TEMPLATE_FILE_NAME, sourceTemplateCandidates());
    }

    public static Path locateSupplementTemplateFile() {
        return locateSourceFile(DSL_SUPPLEMENT_TEMPLATE_FILE_NAME, sourceSupplementTemplateCandidates());
    }

    /** 已渲染的补码备用 DSL；不存在时返回 null（由调用方回退到 template + 占位符替换）。 */
    public static Path locateSupplementDslFile() {
        Path existing = firstExisting(sourceSupplementDslCandidates());
        if (existing != null) {
            return existing;
        }
        return extractClasspathResource(DSL_SUPPLEMENT_FILE_NAME, resolveRuntimeDir().resolve(DSL_SUPPLEMENT_FILE_NAME));
    }

    private static List<Path> sourceDslCandidates() {
        Path root = RepoRootResolver.resolveRepoRoot();
        Path cwd = Paths.get(System.getProperty("user.dir", ".")).toAbsolutePath().normalize();
        return Arrays.asList(
                resolveRuntimeDir().resolve(DSL_FILE_NAME),
                root.resolve(RUNTIME_DIR_RELATIVE).resolve(DSL_FILE_NAME),
                root.resolve("backend").resolve("src").resolve("main").resolve("resources").resolve(DSL_FILE_NAME),
                cwd.resolve(DEFAULT_DSL_RELATIVE_PATH),
                cwd.resolve("../" + DEFAULT_DSL_RELATIVE_PATH),
                cwd.resolve("../../" + DEFAULT_DSL_RELATIVE_PATH)
        );
    }

    private static List<Path> sourceTemplateCandidates() {
        Path root = RepoRootResolver.resolveRepoRoot();
        Path cwd = Paths.get(System.getProperty("user.dir", ".")).toAbsolutePath().normalize();
        return Arrays.asList(
                resolveRuntimeDir().resolve(DSL_TEMPLATE_FILE_NAME),
                root.resolve(RUNTIME_DIR_RELATIVE).resolve(DSL_TEMPLATE_FILE_NAME),
                root.resolve("backend").resolve("src").resolve("main").resolve("resources").resolve(DSL_TEMPLATE_FILE_NAME),
                cwd.resolve(DEFAULT_DSL_TEMPLATE_RELATIVE_PATH),
                cwd.resolve("../" + DEFAULT_DSL_TEMPLATE_RELATIVE_PATH),
                cwd.resolve("../../" + DEFAULT_DSL_TEMPLATE_RELATIVE_PATH)
        );
    }

    private static List<Path> sourceSupplementTemplateCandidates() {
        Path root = RepoRootResolver.resolveRepoRoot();
        Path cwd = Paths.get(System.getProperty("user.dir", ".")).toAbsolutePath().normalize();
        return Arrays.asList(
                resolveRuntimeDir().resolve(DSL_SUPPLEMENT_TEMPLATE_FILE_NAME),
                root.resolve(RUNTIME_DIR_RELATIVE).resolve(DSL_SUPPLEMENT_TEMPLATE_FILE_NAME),
                root.resolve("backend").resolve("src").resolve("main").resolve("resources")
                        .resolve(DSL_SUPPLEMENT_TEMPLATE_FILE_NAME),
                cwd.resolve(DEFAULT_DSL_SUPPLEMENT_TEMPLATE_RELATIVE_PATH),
                cwd.resolve("../" + DEFAULT_DSL_SUPPLEMENT_TEMPLATE_RELATIVE_PATH),
                cwd.resolve("../../" + DEFAULT_DSL_SUPPLEMENT_TEMPLATE_RELATIVE_PATH)
        );
    }

    private static List<Path> sourceSupplementDslCandidates() {
        Path root = RepoRootResolver.resolveRepoRoot();
        Path cwd = Paths.get(System.getProperty("user.dir", ".")).toAbsolutePath().normalize();
        return Arrays.asList(
                resolveRuntimeDir().resolve(DSL_SUPPLEMENT_FILE_NAME),
                root.resolve(RUNTIME_DIR_RELATIVE).resolve(DSL_SUPPLEMENT_FILE_NAME),
                root.resolve("backend").resolve("src").resolve("main").resolve("resources")
                        .resolve(DSL_SUPPLEMENT_FILE_NAME),
                cwd.resolve(DEFAULT_DSL_SUPPLEMENT_RELATIVE_PATH),
                cwd.resolve("../" + DEFAULT_DSL_SUPPLEMENT_RELATIVE_PATH),
                cwd.resolve("../../" + DEFAULT_DSL_SUPPLEMENT_RELATIVE_PATH)
        );
    }

    private static Path locateSourceFile(String resourceName, List<Path> candidates) {
        Path existing = firstExisting(candidates);
        if (existing != null) {
            return existing;
        }
        return extractClasspathResource(resourceName, resolveRuntimeDir().resolve(resourceName));
    }

    private static Path extractClasspathResource(String resourceName, Path target) {
        if (target == null) {
            return null;
        }
        try {
            if (Files.exists(target) && Files.isRegularFile(target)) {
                return target.normalize();
            }
            Files.createDirectories(target.getParent());
            InputStream in = openClasspathResource(resourceName);
            if (in == null) {
                return null;
            }
            try {
                Path tmp = target.resolveSibling(target.getFileName().toString() + ".tmp");
                Files.copy(in, tmp, StandardCopyOption.REPLACE_EXISTING);
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
                return target.normalize();
            } finally {
                try {
                    in.close();
                } catch (IOException ignored) {
                    // ignore
                }
            }
        } catch (IOException ignored) {
            return null;
        }
    }

    private static InputStream openClasspathResource(String resourceName) {
        InputStream in = DifyDslPaths.class.getResourceAsStream("/" + resourceName);
        if (in != null) {
            return in;
        }
        ClassLoader contextClassLoader = Thread.currentThread().getContextClassLoader();
        if (contextClassLoader != null) {
            in = contextClassLoader.getResourceAsStream(resourceName);
            if (in != null) {
                return in;
            }
        }
        ClassLoader classLoader = DifyDslPaths.class.getClassLoader();
        return classLoader != null ? classLoader.getResourceAsStream(resourceName) : null;
    }

    private static Path firstExisting(List<Path> candidates) {
        for (Path p : candidates) {
            if (p != null && Files.exists(p) && Files.isRegularFile(p)) {
                return p.normalize();
            }
        }
        return null;
    }
}
