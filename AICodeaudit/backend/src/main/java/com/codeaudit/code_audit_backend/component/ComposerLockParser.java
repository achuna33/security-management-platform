package com.codeaudit.code_audit_backend.component;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Component
@Slf4j
public class ComposerLockParser {

    public List<ResolvedDependency> parse(byte[] bytes, String sourcePath) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (bytes == null || bytes.length == 0) {
            return deps;
        }
        try {
            JSONObject root = JSON.parseObject(new String(bytes, StandardCharsets.UTF_8));
            if (root == null) {
                return deps;
            }
            Map<String, ResolvedDependency> deduped = new LinkedHashMap<String, ResolvedDependency>();
            collectPackages(root.getJSONArray("packages"), sourcePath, deduped, "runtime");
            collectPackages(root.getJSONArray("packages-dev"), sourcePath, deduped, "test");
            deps.addAll(deduped.values());
        } catch (Exception ex) {
            log.warn("Failed to parse composer.lock {}: {}", sourcePath, ex.getMessage());
        }
        return deps;
    }

    private void collectPackages(
            JSONArray packages,
            String sourcePath,
            Map<String, ResolvedDependency> deduped,
            String scope) {
        if (packages == null || packages.isEmpty()) {
            return;
        }
        for (int i = 0; i < packages.size(); i++) {
            JSONObject pkg = packages.getJSONObject(i);
            if (pkg == null) {
                continue;
            }
            String name = pkg.getString("name");
            String version = pkg.getString("version");
            if (!StringUtils.hasText(name) || !StringUtils.hasText(version)) {
                continue;
            }
            ResolvedDependency dep = DependencyBuilders.lock(
                    EcosystemNormalizer.PACKAGIST, name, normalizeVersion(version), sourcePath, true, scope);
            deduped.put(dep.dedupeKey(), dep);
        }
    }

    static String normalizeVersion(String version) {
        if (!StringUtils.hasText(version)) {
            return version;
        }
        String v = version.trim();
        if (v.startsWith("v") && v.length() > 1 && Character.isDigit(v.charAt(1))) {
            return v.substring(1);
        }
        return v;
    }
}
