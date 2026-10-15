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
public class PackageJsonParser {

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
            collectSection(root.getJSONObject("dependencies"), sourcePath, deduped, "runtime", true);
            collectSection(root.getJSONObject("optionalDependencies"), sourcePath, deduped, "runtime", true);
            collectSection(root.getJSONObject("devDependencies"), sourcePath, deduped, "test", true);
            collectSection(root.getJSONObject("peerDependencies"), sourcePath, deduped, "runtime", false);
            deps.addAll(deduped.values());
        } catch (Exception ex) {
            log.warn("Failed to parse package.json {}: {}", sourcePath, ex.getMessage());
        }
        return deps;
    }

    /**
     * node_modules 内已安装包自身份：根级 name+version 是安装事实（精确版本），
     * 不再解析其 dependencies 声明段（传递依赖 range 声明是噪声）。
     */
    public List<ResolvedDependency> parseSelfIdentity(byte[] bytes, String sourcePath) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (bytes == null || bytes.length == 0) {
            return deps;
        }
        try {
            JSONObject root = JSON.parseObject(new String(bytes, StandardCharsets.UTF_8));
            if (root == null) {
                return deps;
            }
            String name = root.getString("name");
            String version = root.getString("version");
            if (StringUtils.hasText(name) && StringUtils.hasText(version)
                    && looksLikeExactVersion(version)) {
                deps.add(DependencyBuilders.installed(
                        EcosystemNormalizer.NPM, name, version.trim(), sourcePath));
            }
        } catch (Exception ex) {
            log.debug("Failed to read installed package.json identity {}: {}", sourcePath, ex.getMessage());
        }
        return deps;
    }

    private void collectSection(
            JSONObject section,
            String sourcePath,
            Map<String, ResolvedDependency> deduped,
            String scope,
            boolean requireExactVersion) {
        if (section == null || section.isEmpty()) {
            return;
        }
        for (String name : section.keySet()) {
            String version = section.getString(name);
            if (!StringUtils.hasText(name) || !StringUtils.hasText(version)) {
                continue;
            }
            String trimmed = version.trim();
            if (requireExactVersion && !looksLikeExactVersion(trimmed)) {
                continue;
            }
            ResolvedDependency dep = DependencyBuilders.manifest(
                    EcosystemNormalizer.NPM, name, trimmed, sourcePath, true, scope);
            deduped.put(dep.dedupeKey(), dep);
        }
    }

    static boolean looksLikeExactVersion(String version) {
        if (!StringUtils.hasText(version)) {
            return false;
        }
        String v = version.trim();
        if (v.startsWith("file:") || v.startsWith("link:") || v.startsWith("workspace:")
                || v.startsWith("npm:") || v.startsWith("git") || v.startsWith("http")) {
            return false;
        }
        return v.matches("^[0-9].*") || v.matches("^v[0-9].*");
    }
}
