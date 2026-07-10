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
import java.util.regex.Pattern;

/**
 * 解析 Bun {@code bun.lock}（JSONC 文本锁文件，Bun 1.2+ 默认格式）。
 */
@Component
@Slf4j
public class BunLockParser {

    private static final Pattern JSONC_LINE_COMMENT = Pattern.compile("//[^\n\r]*");
    private static final Pattern JSONC_BLOCK_COMMENT = Pattern.compile("/\\*[\\s\\S]*?\\*/");

    public List<ResolvedDependency> parse(byte[] bytes, String sourcePath) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (bytes == null || bytes.length == 0) {
            return deps;
        }
        String raw = new String(bytes, StandardCharsets.UTF_8).trim();
        if (raw.startsWith("BUN")) {
            log.debug("Skipping binary bun.lockb at {}", sourcePath);
            return deps;
        }
        try {
            String json = stripJsonc(raw);
            JSONObject root = JSON.parseObject(json);
            if (root == null) {
                return deps;
            }
            Map<String, ResolvedDependency> deduped = new LinkedHashMap<String, ResolvedDependency>();
            collectPackagesObject(root.getJSONObject("packages"), sourcePath, deduped);
            collectPackagesArray(root.getJSONArray("packages"), sourcePath, deduped);
            deps.addAll(deduped.values());
        } catch (Exception ex) {
            log.warn("Failed to parse bun.lock {}: {}", sourcePath, ex.getMessage());
        }
        return deps;
    }

    private void collectPackagesObject(JSONObject packages, String sourcePath, Map<String, ResolvedDependency> deduped) {
        if (packages == null || packages.isEmpty()) {
            return;
        }
        for (String key : packages.keySet()) {
            Object value = packages.get(key);
            if (value instanceof JSONArray) {
                addFromAtRef(extractAtRef((JSONArray) value), sourcePath, deduped);
            } else if (value instanceof String) {
                addFromAtRef((String) value, sourcePath, deduped);
            } else if (StringUtils.hasText(key)) {
                addFromAtRef(key, sourcePath, deduped);
            }
        }
    }

    private void collectPackagesArray(JSONArray packages, String sourcePath, Map<String, ResolvedDependency> deduped) {
        if (packages == null || packages.isEmpty()) {
            return;
        }
        for (int i = 0; i < packages.size(); i++) {
            Object item = packages.get(i);
            if (item instanceof JSONArray) {
                addFromAtRef(extractAtRef((JSONArray) item), sourcePath, deduped);
            } else if (item instanceof String) {
                addFromAtRef((String) item, sourcePath, deduped);
            }
        }
    }

    private static String extractAtRef(JSONArray tuple) {
        if (tuple == null || tuple.isEmpty()) {
            return null;
        }
        Object first = tuple.get(0);
        return first != null ? String.valueOf(first) : null;
    }

    private void addFromAtRef(String atRef, String sourcePath, Map<String, ResolvedDependency> deduped) {
        PackageRef ref = parseAtRef(atRef);
        if (ref == null) {
            return;
        }
        ResolvedDependency dep = DependencyBuilders.lock(
                EcosystemNormalizer.NPM, ref.name, ref.version, sourcePath, false, "runtime");
        deduped.put(dep.dedupeKey(), dep);
    }

    static PackageRef parseAtRef(String atRef) {
        if (!StringUtils.hasText(atRef)) {
            return null;
        }
        String trimmed = atRef.trim();
        if (trimmed.contains("github") || trimmed.contains("git+") || trimmed.contains("file:")
                || trimmed.contains("link:") || trimmed.contains("workspace:")) {
            return null;
        }
        int at = trimmed.lastIndexOf('@');
        if (at <= 0) {
            return null;
        }
        String name = trimmed.substring(0, at);
        String version = trimmed.substring(at + 1);
        if (!StringUtils.hasText(name) || !StringUtils.hasText(version)) {
            return null;
        }
        if (!PackageJsonParser.looksLikeExactVersion(version)) {
            return null;
        }
        return new PackageRef(name, version);
    }

    static String stripJsonc(String content) {
        String withoutBlock = JSONC_BLOCK_COMMENT.matcher(content).replaceAll("");
        return JSONC_LINE_COMMENT.matcher(withoutBlock).replaceAll("");
    }

    static final class PackageRef {
        final String name;
        final String version;

        PackageRef(String name, String version) {
            this.name = name;
            this.version = version;
        }
    }
}
