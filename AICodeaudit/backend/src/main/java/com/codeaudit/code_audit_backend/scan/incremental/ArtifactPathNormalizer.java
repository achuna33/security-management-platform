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
                || lower.endsWith("yarn.lock")
                || lower.endsWith("gradle.lockfile")
                || lower.endsWith("go.mod")
                || lower.endsWith("go.sum");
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
