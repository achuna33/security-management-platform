package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.scan.CallGraphClassNameResolver;
import org.springframework.util.StringUtils;

public final class ArtifactPathNormalizer {

    private ArtifactPathNormalizer() {
    }

    public static String normalize(String path) {
        return CallGraphClassNameResolver.normalizeEntryPath(path);
    }

    public static String toClassName(String path) {
        return CallGraphClassNameResolver.entryToClassName(path);
    }

    public static boolean isDependencyManifest(String path) {
        String name = normalize(path);
        if (!StringUtils.hasText(name)) {
            return false;
        }
        String lower = name.toLowerCase();
        return lower.endsWith("pom.xml")
                || lower.endsWith("build.gradle")
                || lower.endsWith("build.gradle.kts")
                || lower.endsWith("package.json")
                || lower.endsWith("package-lock.json")
                || lower.endsWith("npm-shrinkwrap.json")
                || lower.endsWith("yarn.lock")
                || lower.endsWith("pnpm-lock.yaml")
                || lower.endsWith("bun.lock")
                || (fileName(lower).startsWith("requirements") && lower.endsWith(".txt"))
                || lower.endsWith("poetry.lock")
                || lower.endsWith("pipfile.lock")
                || lower.endsWith("pipfile")
                || lower.endsWith("pyproject.toml")
                || lower.endsWith("composer.lock")
                || lower.endsWith("composer.json")
                || lower.endsWith("go.mod")
                || lower.endsWith("go.sum")
                || lower.endsWith("cargo.lock")
                || lower.endsWith("cargo.toml")
                || lower.endsWith("gemfile.lock")
                || lower.endsWith("gemfile")
                || lower.endsWith("packages.lock.json")
                || lower.endsWith("project.assets.json")
                || lower.endsWith("packages.config")
                || lower.endsWith("pubspec.lock")
                || lower.endsWith("podfile.lock")
                || lower.endsWith("ivy.xml")
                || lower.endsWith("build.sbt")
                || lower.endsWith(".sbt")
                || lower.endsWith("gradle.lockfile")
                || lower.endsWith("libs.versions.toml")
                || lower.endsWith("maven_install.json")
                || lower.endsWith("workspace")
                || lower.endsWith("workspace.bazel")
                || lower.endsWith("module.bazel")
                || lower.endsWith("lockfile.json")
                || lower.endsWith("dependency-lock.json")
                || lower.endsWith("dependencies-lock.json")
                || lower.endsWith("pom.lock.json")
                || (lower.contains("syft") && lower.endsWith(".json"))
                || lower.endsWith("cyclonedx.json")
                || lower.endsWith(".cdx.json")
                || lower.endsWith("bom.json")
                || lower.endsWith("sbom.json")
                || lower.endsWith(".csproj");
    }

    public static boolean isCodeEntry(String path) {
        String name = normalize(path);
        if (!StringUtils.hasText(name)) {
            return false;
        }
        String lower = name.toLowerCase();
        // M-P3：与制品清单收集口径一致（NestedArchiveEntryReader/ArtifactManifestService），
        // .php/.go 同为可扫描代码条目——否则 PHP 项目 diff 可见但增量计划丢弃变更文件
        // TODO-178：.jsp 进入扫描面（脚本级行检测；不做 JSP→Servlet 编译建模）
        return lower.endsWith(".java") || lower.endsWith(".class")
                || lower.endsWith(".php") || lower.endsWith(".go")
                || lower.endsWith(".jsp");
    }

    /** 会改变框架入口、Bean/代理绑定或反射注册结果的配置文件。 */
    public static boolean isCallGraphSemanticConfig(String path) {
        String name = normalize(path);
        if (!StringUtils.hasText(name)) {
            return false;
        }
        String lower = name.toLowerCase();
        String file = fileName(lower);
        return "application.properties".equals(file)
                || "application.yml".equals(file)
                || "application.yaml".equals(file)
                || file.startsWith("application-") && (file.endsWith(".properties")
                || file.endsWith(".yml") || file.endsWith(".yaml"))
                || lower.endsWith("spring.factories")
                || lower.endsWith("autoconfiguration.imports")
                || lower.endsWith("beans.xml")
                || lower.endsWith("web.xml")
                || lower.endsWith("struts.xml")
                || lower.endsWith("struts-plugin.xml")
                || lower.endsWith("reflect-config.json")
                || lower.endsWith("resource-config.json")
                || lower.endsWith("proxy-config.json")
                || lower.endsWith("serialization-config.json");
    }

    private static String fileName(String normalizedLowerPath) {
        int slash = normalizedLowerPath.lastIndexOf('/');
        return slash >= 0 ? normalizedLowerPath.substring(slash + 1) : normalizedLowerPath;
    }

    public static boolean pathsMatch(String vulnPath, String changedPath) {
        String a = normalize(vulnPath);
        String b = normalize(changedPath);
        if (!StringUtils.hasText(a) || !StringUtils.hasText(b)) {
            return false;
        }
        return a.equals(b) || a.endsWith("/" + b) || b.endsWith("/" + a);
    }
}
