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

/**
 * 解析 Maven 锁文件 JSON：
 * <ul>
 *   <li>chains-project {@code lockfile.json}</li>
 *   <li>vandmo {@code dependency-lock.json} / {@code dependencies-lock.json}</li>
 *   <li>通用 {@code pom.lock.json}</li>
 * </ul>
 */
@Component
@Slf4j
public class MavenLockJsonParser {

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
            collectFromArray(root.getJSONArray("dependencies"), sourcePath, deduped);
            collectFromArray(root.getJSONArray("mavenPlugins"), sourcePath, deduped);
            collectFromArray(root.getJSONArray("mavenExtensions"), sourcePath, deduped);
            collectFromArray(root.getJSONArray("artifacts"), sourcePath, deduped);
            collectFromArray(root.getJSONArray("resolved"), sourcePath, deduped);
            collectVandmoLock(root, sourcePath, deduped);
            deps.addAll(deduped.values());
        } catch (Exception ex) {
            log.warn("Failed to parse Maven lock JSON {}: {}", sourcePath, ex.getMessage());
        }
        return deps;
    }

    private void collectVandmoLock(JSONObject root, String sourcePath, Map<String, ResolvedDependency> deduped) {
        JSONObject lock = root.getJSONObject("lock");
        if (lock != null) {
            collectFromArray(lock.getJSONArray("dependencies"), sourcePath, deduped);
        }
        JSONObject dependencyManagement = root.getJSONObject("dependencyManagement");
        if (dependencyManagement != null) {
            for (String key : dependencyManagement.keySet()) {
                JSONObject item = dependencyManagement.getJSONObject(key);
                if (item != null) {
                    addItem(item, sourcePath, deduped);
                }
            }
        }
    }

    private void collectFromArray(JSONArray array, String sourcePath, Map<String, ResolvedDependency> deduped) {
        if (array == null || array.isEmpty()) {
            return;
        }
        for (int i = 0; i < array.size(); i++) {
            Object item = array.get(i);
            if (item instanceof JSONObject) {
                addItem((JSONObject) item, sourcePath, deduped);
            } else if (item instanceof String) {
                addCoordinateString((String) item, sourcePath, deduped);
            }
        }
    }

    private void addItem(JSONObject item, String sourcePath, Map<String, ResolvedDependency> deduped) {
        if (item == null) {
            return;
        }
        String groupId = firstNonBlank(item.getString("groupId"), item.getString("group"));
        String artifactId = firstNonBlank(item.getString("artifactId"), item.getString("artifact"), item.getString("name"));
        String version = firstNonBlank(item.getString("version"), item.getString("resolvedVersion"));
        if (StringUtils.hasText(groupId) && StringUtils.hasText(artifactId)) {
            addMaven(groupId, artifactId, version, sourcePath, deduped);
            return;
        }
        String coordinate = item.getString("coordinate");
        if (StringUtils.hasText(coordinate)) {
            addCoordinateString(coordinate, sourcePath, deduped);
        }
        String purl = item.getString("purl");
        if (StringUtils.hasText(purl)) {
            ResolvedDependency fromPurl = PurlCoordinateParser.fromPurl(purl, sourcePath);
            if (fromPurl != null) {
                deduped.put(fromPurl.dedupeKey(), fromPurl);
            }
        }
    }

    private void addCoordinateString(String raw, String sourcePath, Map<String, ResolvedDependency> deduped) {
        if (!StringUtils.hasText(raw)) {
            return;
        }
        String[] parts = raw.trim().split(":");
        if (parts.length < 2) {
            return;
        }
        String groupId = parts[0];
        String artifactId = parts[1];
        String version = parts.length >= 3 ? parts[2] : null;
        addMaven(groupId, artifactId, version, sourcePath, deduped);
    }

    private void addMaven(
            String groupId,
            String artifactId,
            String version,
            String sourcePath,
            Map<String, ResolvedDependency> deduped) {
        String scope = "compile";
        boolean unresolved = PackageCoordinateNormalizer.isUnresolvedVersion(version);
        ResolvedDependency dep = PurlCoordinateParser.buildMaven(
                groupId, artifactId, version, sourcePath, unresolved ? "unresolved" : "high", "lock");
        if (dep == null) {
            return;
        }
        dep = ResolvedDependency.builder()
                .ecosystem(dep.getEcosystem())
                .packageName(dep.getPackageName())
                .version(dep.getVersion())
                .scope(scope)
                .sourcePath(sourcePath)
                .direct(false)
                .versionResolved(dep.isVersionResolved())
                .resolutionConfidence(dep.getResolutionConfidence())
                .resolutionSource("lock")
                .build();
        deduped.put(dep.dedupeKey(), dep);
    }

    private static String firstNonBlank(String... values) {
        if (values == null) {
            return null;
        }
        for (String value : values) {
            if (StringUtils.hasText(value)) {
                return value.trim();
            }
        }
        return null;
    }
}
