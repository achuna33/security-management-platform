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
public class PipfileLockParser {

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
            collectSection(root.getJSONObject("default"), sourcePath, deduped, "runtime");
            collectSection(root.getJSONObject("develop"), sourcePath, deduped, "test");
            deps.addAll(deduped.values());
        } catch (Exception ex) {
            log.warn("Failed to parse Pipfile.lock {}: {}", sourcePath, ex.getMessage());
        }
        return deps;
    }

    private void collectSection(
            JSONObject section,
            String sourcePath,
            Map<String, ResolvedDependency> deduped,
            String scope) {
        if (section == null || section.isEmpty()) {
            return;
        }
        for (String name : section.keySet()) {
            Object value = section.get(name);
            String version = null;
            if (value instanceof JSONObject) {
                version = ((JSONObject) value).getString("version");
            } else if (value instanceof String) {
                version = (String) value;
            }
            if (!StringUtils.hasText(name) || !StringUtils.hasText(version)) {
                continue;
            }
            ResolvedDependency dep = DependencyBuilders.lock(
                    EcosystemNormalizer.PYPI, name, stripVersionPrefix(version), sourcePath, true, scope);
            deduped.put(dep.dedupeKey(), dep);
        }
    }

    static String stripVersionPrefix(String version) {
        if (!StringUtils.hasText(version)) {
            return version;
        }
        String v = version.trim();
        return v.startsWith("==") ? v.substring(2).trim() : v;
    }
}
