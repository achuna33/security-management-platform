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

/**
 * 解析 .NET SDK {@code project.assets.json}（obj/ 目录下的 NuGet 还原资产文件）。
 */
@Component
@Slf4j
public class NuGetAssetsParser {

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
            JSONObject libraries = root.getJSONObject("libraries");
            if (libraries != null) {
                for (String key : libraries.keySet()) {
                    JSONObject meta = libraries.getJSONObject(key);
                    if (meta == null) {
                        continue;
                    }
                    String type = meta.getString("type");
                    if (StringUtils.hasText(type) && !"package".equalsIgnoreCase(type)
                            && !"project".equalsIgnoreCase(type)) {
                        continue;
                    }
                    parseLibraryKey(key, sourcePath, deduped);
                }
            }
            deps.addAll(deduped.values());
        } catch (Exception ex) {
            log.warn("Failed to parse project.assets.json {}: {}", sourcePath, ex.getMessage());
        }
        return deps;
    }

    private void parseLibraryKey(String key, String sourcePath, Map<String, ResolvedDependency> deduped) {
        if (!StringUtils.hasText(key)) {
            return;
        }
        int slash = key.lastIndexOf('/');
        if (slash <= 0 || slash >= key.length() - 1) {
            return;
        }
        String name = key.substring(0, slash);
        String version = key.substring(slash + 1);
        if (!StringUtils.hasText(name) || !StringUtils.hasText(version)) {
            return;
        }
        if (name.endsWith(".dll") || version.contains("\\")) {
            return;
        }
        ResolvedDependency dep = DependencyBuilders.lock(
                EcosystemNormalizer.NUGET, name, version, sourcePath, false, "runtime");
        deduped.put(dep.dedupeKey(), dep);
    }
}
