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
 * 解析 CycloneDX JSON SBOM（{@code *.cdx.json} / {@code bom.json}）。
 */
@Component
@Slf4j
public class CycloneDxJsonParser {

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
            JSONArray components = root.getJSONArray("components");
            if (components != null) {
                for (int i = 0; i < components.size(); i++) {
                    JSONObject component = components.getJSONObject(i);
                    if (component != null) {
                        addComponent(component, sourcePath, deduped);
                    }
                }
            }
            deps.addAll(deduped.values());
        } catch (Exception ex) {
            log.warn("Failed to parse CycloneDX JSON {}: {}", sourcePath, ex.getMessage());
        }
        return deps;
    }

    private void addComponent(JSONObject component, String sourcePath, Map<String, ResolvedDependency> deduped) {
        String purl = component.getString("purl");
        if (StringUtils.hasText(purl)) {
            ResolvedDependency fromPurl = PurlCoordinateParser.fromPurl(purl, sourcePath);
            if (fromPurl != null) {
                deduped.put(fromPurl.dedupeKey(), fromPurl);
                return;
            }
        }
        String type = component.getString("type");
        String name = component.getString("name");
        String version = component.getString("version");
        String group = component.getString("group");
        if ("library".equalsIgnoreCase(type) || "application".equalsIgnoreCase(type) || type == null) {
            if (StringUtils.hasText(group) && StringUtils.hasText(name)) {
                ResolvedDependency dep = PurlCoordinateParser.buildMaven(group, name, version, sourcePath, "high", "sbom");
                if (dep != null) {
                    deduped.put(dep.dedupeKey(), dep);
                }
            } else if (StringUtils.hasText(name) && !name.contains(":")) {
                boolean unresolved = PackageCoordinateNormalizer.isUnresolvedVersion(version);
                ResolvedDependency dep = ResolvedDependency.builder()
                        .ecosystem("npm")
                        .packageName(name.trim())
                        .version(StringUtils.hasText(version) ? version.trim() : null)
                        .scope("runtime")
                        .sourcePath(sourcePath)
                        .direct(false)
                        .versionResolved(!unresolved && StringUtils.hasText(version))
                        .resolutionConfidence(unresolved ? "unresolved" : "high")
                        .resolutionSource("sbom")
                        .build();
                deduped.put(dep.dedupeKey(), dep);
            }
        }
    }
}
