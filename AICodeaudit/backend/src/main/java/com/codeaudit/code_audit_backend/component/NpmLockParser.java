package com.codeaudit.code_audit_backend.component;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

@Component
@Slf4j
public class NpmLockParser {

    public List<ResolvedDependency> parse(byte[] lockBytes, String sourcePath) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (lockBytes == null || lockBytes.length == 0) {
            return deps;
        }
        try {
            JSONObject root = JSON.parseObject(new String(lockBytes, StandardCharsets.UTF_8));
            if (root == null) {
                return deps;
            }
            JSONObject packages = root.getJSONObject("packages");
            if (packages != null && !packages.isEmpty()) {
                parseLockV2(packages, sourcePath, deps);
                return deps;
            }
            JSONObject dependencies = root.getJSONObject("dependencies");
            if (dependencies != null) {
                parseLockV1(dependencies, sourcePath, deps, true);
            }
        } catch (Exception ex) {
            log.warn("Failed to parse package-lock.json {}: {}", sourcePath, ex.getMessage());
        }
        return deps;
    }

    private void parseLockV2(JSONObject packages, String sourcePath, List<ResolvedDependency> deps) {
        for (Map.Entry<String, Object> entry : packages.entrySet()) {
            String path = entry.getKey();
            if (!StringUtils.hasText(path) || "".equals(path)) {
                continue;
            }
            if (!(entry.getValue() instanceof JSONObject)) {
                continue;
            }
            JSONObject pkg = (JSONObject) entry.getValue();
            String version = pkg.getString("version");
            if (!StringUtils.hasText(version)) {
                continue;
            }
            String name = pkg.getString("name");
            if (!StringUtils.hasText(name)) {
                name = pathToPackageName(path);
            }
            if (!StringUtils.hasText(name)) {
                continue;
            }
            deps.add(buildNpmDep(name, version, sourcePath, isDirectLockPath(path)));
        }
    }

    private void parseLockV1(JSONObject node, String sourcePath, List<ResolvedDependency> deps, boolean direct) {
        for (Map.Entry<String, Object> entry : node.entrySet()) {
            String name = entry.getKey();
            if (!(entry.getValue() instanceof JSONObject)) {
                continue;
            }
            JSONObject pkg = (JSONObject) entry.getValue();
            String version = pkg.getString("version");
            if (StringUtils.hasText(version)) {
                deps.add(buildNpmDep(name, version, sourcePath, direct));
            }
            JSONObject nested = pkg.getJSONObject("dependencies");
            if (nested != null) {
                parseLockV1(nested, sourcePath, deps, false);
            }
        }
    }

    private ResolvedDependency buildNpmDep(String name, String version, String sourcePath, boolean direct) {
        boolean unresolved = PackageCoordinateNormalizer.isUnresolvedVersion(version);
        return ResolvedDependency.builder()
                .ecosystem("npm")
                .packageName(name.trim())
                .version(version.trim())
                .scope("runtime")
                .sourcePath(sourcePath)
                .direct(direct)
                .versionResolved(!unresolved)
                .resolutionConfidence(unresolved ? "unresolved" : "high")
                .resolutionSource("lock")
                .build();
    }

    static boolean isDirectLockPath(String path) {
        if (!StringUtils.hasText(path)) {
            return false;
        }
        String normalized = path.replace('\\', '/');
        if (!normalized.contains("node_modules/")) {
            return true;
        }
        return !normalized.contains("node_modules/node_modules/");
    }

    static String pathToPackageName(String path) {
        if (!StringUtils.hasText(path)) {
            return null;
        }
        String normalized = path.replace('\\', '/');
        int idx = normalized.lastIndexOf("node_modules/");
        if (idx < 0) {
            return normalized;
        }
        String tail = normalized.substring(idx + "node_modules/".length());
        if (tail.startsWith("@")) {
            int slash = tail.indexOf('/', 1);
            if (slash > 0 && slash + 1 < tail.length()) {
                return tail.substring(0, slash + 1) + tail.substring(slash + 1).split("/")[0];
            }
        }
        int slash = tail.indexOf('/');
        return slash > 0 ? tail.substring(0, slash) : tail;
    }
}
