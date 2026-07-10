package com.codeaudit.code_audit_backend.component;

import com.alibaba.fastjson2.JSON;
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
public class NuGetLockParser {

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
            JSONObject dependencies = root.getJSONObject("dependencies");
            if (dependencies != null) {
                for (String target : dependencies.keySet()) {
                    JSONObject targetDeps = dependencies.getJSONObject(target);
                    if (targetDeps == null) {
                        continue;
                    }
                    collectPackages(targetDeps, sourcePath, deduped);
                }
            }
            JSONObject packages = root.getJSONObject("packages");
            if (packages != null) {
                for (String packageId : packages.keySet()) {
                    JSONObject versions = packages.getJSONObject(packageId);
                    if (versions == null || versions.isEmpty()) {
                        continue;
                    }
                    String version = versions.keySet().iterator().next();
                    add(deduped, packageId, version, sourcePath, false);
                }
            }
            deps.addAll(deduped.values());
        } catch (Exception ex) {
            log.warn("Failed to parse packages.lock.json {}: {}", sourcePath, ex.getMessage());
        }
        return deps;
    }

    private void collectPackages(JSONObject section, String sourcePath, Map<String, ResolvedDependency> deduped) {
        for (String name : section.keySet()) {
            Object value = section.get(name);
            if (!(value instanceof JSONObject)) {
                continue;
            }
            JSONObject pkg = (JSONObject) value;
            String resolved = pkg.getString("resolved");
            if (!StringUtils.hasText(resolved)) {
                resolved = pkg.getString("version");
            }
            if (!StringUtils.hasText(name) || !StringUtils.hasText(resolved)) {
                continue;
            }
            boolean direct = "Direct".equalsIgnoreCase(pkg.getString("type"));
            add(deduped, name, resolved, sourcePath, direct);
        }
    }

    private void add(
            Map<String, ResolvedDependency> deduped,
            String name,
            String version,
            String sourcePath,
            boolean direct) {
        ResolvedDependency dep = DependencyBuilders.lock(
                EcosystemNormalizer.NUGET, name, version, sourcePath, direct, "runtime");
        deduped.put(dep.dedupeKey(), dep);
    }
}
