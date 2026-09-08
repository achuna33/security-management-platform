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
 * 解析 Anchore Syft JSON SBOM（{@code syft-json} 格式）。
 */
@Component
@Slf4j
public class SyftJsonParser {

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
            JSONArray artifacts = root.getJSONArray("artifacts");
            if (artifacts != null) {
                for (int i = 0; i < artifacts.size(); i++) {
                    JSONObject artifact = artifacts.getJSONObject(i);
                    if (artifact != null) {
                        addSyftArtifact(artifact, sourcePath, deduped);
                    }
                }
            }
            deps.addAll(deduped.values());
        } catch (Exception ex) {
            log.warn("Failed to parse Syft JSON {}: {}", sourcePath, ex.getMessage());
        }
        return deps;
    }

    private void addSyftArtifact(JSONObject artifact, String sourcePath, Map<String, ResolvedDependency> deduped) {
        String purl = artifact.getString("purl");
        if (StringUtils.hasText(purl)) {
            ResolvedDependency fromPurl = PurlCoordinateParser.fromPurl(purl, sourcePath);
            if (fromPurl != null) {
                deduped.put(fromPurl.dedupeKey(), fromPurl);
                return;
            }
        }
        String type = artifact.getString("type");
        if (type != null && (type.contains("npm") || "javascript".equalsIgnoreCase(type))) {
            addNpm(artifact, sourcePath, deduped);
            return;
        }
        if (type != null && (type.contains("python") || "pypi".equalsIgnoreCase(type))) {
            addSimple(EcosystemNormalizer.PYPI, artifact, sourcePath, deduped);
            return;
        }
        if (type != null && ("php".equalsIgnoreCase(type) || "composer".equalsIgnoreCase(type))) {
            addSimple(EcosystemNormalizer.PACKAGIST, artifact, sourcePath, deduped);
            return;
        }
        if (type != null && ("go-module".equalsIgnoreCase(type) || "golang".equalsIgnoreCase(type))) {
            addSimple(EcosystemNormalizer.GO, artifact, sourcePath, deduped);
            return;
        }
        if (type != null && ("rust-crate".equalsIgnoreCase(type) || "cargo".equalsIgnoreCase(type))) {
            addSimple(EcosystemNormalizer.CRATES_IO, artifact, sourcePath, deduped);
            return;
        }
        if (type != null && ("gem".equalsIgnoreCase(type) || "ruby".equalsIgnoreCase(type))) {
            addSimple(EcosystemNormalizer.RUBYGEMS, artifact, sourcePath, deduped);
            return;
        }
        if (type != null && ("nuget".equalsIgnoreCase(type) || "dotnet".equalsIgnoreCase(type))) {
            addSimple(EcosystemNormalizer.NUGET, artifact, sourcePath, deduped);
            return;
        }
        addJavaArchive(artifact, sourcePath, deduped);
    }

    private void addSimple(
            String ecosystem,
            JSONObject artifact,
            String sourcePath,
            Map<String, ResolvedDependency> deduped) {
        String name = artifact.getString("name");
        String version = artifact.getString("version");
        ResolvedDependency dep = PurlCoordinateParser.buildNamed(
                ecosystem, name, version, sourcePath, "high", "sbom", "runtime");
        if (dep != null) {
            deduped.put(dep.dedupeKey(), dep);
        }
    }

    private void addJavaArchive(JSONObject artifact, String sourcePath, Map<String, ResolvedDependency> deduped) {
        JSONObject metadata = artifact.getJSONObject("metadata");
        String groupId = null;
        String artifactId = artifact.getString("name");
        String version = artifact.getString("version");
        if (metadata != null) {
            JSONObject pom = metadata.getJSONObject("pomProperties");
            if (pom != null) {
                groupId = pom.getString("groupId");
                if (StringUtils.hasText(pom.getString("artifactId"))) {
                    artifactId = pom.getString("artifactId");
                }
                if (StringUtils.hasText(pom.getString("version"))) {
                    version = pom.getString("version");
                }
            }
            if (!StringUtils.hasText(groupId)) {
                groupId = metadata.getString("groupId");
            }
        }
        if (StringUtils.hasText(groupId) && StringUtils.hasText(artifactId)) {
            ResolvedDependency dep = PurlCoordinateParser.buildMaven(
                    groupId, artifactId, version, sourcePath, "high", "sbom");
            if (dep != null) {
                deduped.put(dep.dedupeKey(), dep);
            }
        }
    }

    private void addNpm(JSONObject artifact, String sourcePath, Map<String, ResolvedDependency> deduped) {
        String name = artifact.getString("name");
        String version = artifact.getString("version");
        if (!StringUtils.hasText(name)) {
            return;
        }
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
