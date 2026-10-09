package com.codeaudit.code_audit_backend.audit.ai.skill.chatctx;

import com.codeaudit.code_audit_backend.component.ComponentScanQueryService;
import com.codeaudit.code_audit_backend.component.MavenPomParser;
import com.codeaudit.code_audit_backend.component.ResolvedDependency;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipFile;
import java.util.zip.ZipEntry;

/**
 * 数据域 dependencies：项目依赖清单与组件漏洞。
 * <p>
 * 数据优先级：项目最近一次成功 SCA 扫描快照（ComponentScanQueryService，含漏洞/可达性）→
 * 无扫描数据时回退源码制品清单文件解析（复用 scan-orch 清单解析器，仅提取坐标，不做漏洞匹配）。
 * 自限成本：最多解析 MAX_MANIFESTS 份清单、单清单 MAX_MANIFEST_BYTES 字节。
 */
@Component
@Slf4j
public class DependenciesContextProvider implements ProjectContextProvider {

    static final String KEY = "dependencies";

    /** 依赖目录类路径黑名单（清单文件不可能是依赖目录内容）。 */
    private static final Set<String> SKIP_DIR_PREFIXES = new HashSet<>(Arrays.asList(
            "node_modules/", "vendor/", "target/", ".git/", "bin/", "obj/", "dist/", "build/"));
    private static final int MAX_MANIFESTS = 20;
    private static final long MAX_MANIFEST_BYTES = 512L * 1024;
    private static final int MAX_COMPONENTS_RENDER = 120;

    private final ComponentScanQueryService componentScanQueryService;
    private final ProjectConfigService projectConfigService;
    private final ProjectArtifactLocator artifactLocator;

    /** 清单解析器统一签名（scan-orch 全部清单解析器共用 parse(byte[], String)）。 */
    @FunctionalInterface
    private interface ManifestParser {
        List<ResolvedDependency> parse(byte[] bytes, String sourcePath) throws Exception;
    }

    /** 清单文件名（小写）→ 解析器；带通配键（requirements.txt / *.csproj）由 manifestNameOf 归一。 */
    private static final Map<String, ManifestParser> MANIFEST_PARSERS = buildParserMap();

    private static Map<String, ManifestParser> buildParserMap() {
        Map<String, ManifestParser> map = new LinkedHashMap<>();
        map.put("pom.xml", (b, s) -> new MavenPomParser().parse(b, s));
        map.put("package.json", (b, s) -> new com.codeaudit.code_audit_backend.component.PackageJsonParser().parse(b, s));
        map.put("package-lock.json", (b, s) -> new com.codeaudit.code_audit_backend.component.NpmLockParser().parse(b, s));
        map.put("npm-shrinkwrap.json", (b, s) -> new com.codeaudit.code_audit_backend.component.NpmLockParser().parse(b, s));
        map.put("yarn.lock", (b, s) -> new com.codeaudit.code_audit_backend.component.YarnLockParser().parse(b, s));
        map.put("pnpm-lock.yaml", (b, s) -> new com.codeaudit.code_audit_backend.component.PnpmLockParser().parse(b, s));
        map.put("go.mod", (b, s) -> new com.codeaudit.code_audit_backend.component.GoModParser().parse(b, s));
        map.put("go.sum", (b, s) -> new com.codeaudit.code_audit_backend.component.GoSumParser().parse(b, s));
        map.put("cargo.toml", (b, s) -> new com.codeaudit.code_audit_backend.component.CargoTomlParser().parse(b, s));
        map.put("cargo.lock", (b, s) -> new com.codeaudit.code_audit_backend.component.CargoLockParser().parse(b, s));
        map.put("composer.json", (b, s) -> new com.codeaudit.code_audit_backend.component.ComposerJsonParser().parse(b, s));
        map.put("composer.lock", (b, s) -> new com.codeaudit.code_audit_backend.component.ComposerLockParser().parse(b, s));
        map.put("gemfile", (b, s) -> new com.codeaudit.code_audit_backend.component.GemfileParser().parse(b, s));
        map.put("gemfile.lock", (b, s) -> new com.codeaudit.code_audit_backend.component.GemfileLockParser().parse(b, s));
        map.put("pipfile", (b, s) -> new com.codeaudit.code_audit_backend.component.PipfileParser().parse(b, s));
        map.put("pipfile.lock", (b, s) -> new com.codeaudit.code_audit_backend.component.PipfileLockParser().parse(b, s));
        map.put("poetry.lock", (b, s) -> new com.codeaudit.code_audit_backend.component.PoetryLockParser().parse(b, s));
        map.put("pyproject.toml", (b, s) -> new com.codeaudit.code_audit_backend.component.PyprojectTomlParser().parse(b, s));
        map.put("requirements.txt", (b, s) -> new com.codeaudit.code_audit_backend.component.RequirementsTxtParser().parse(b, s));
        map.put("*.csproj", (b, s) -> new com.codeaudit.code_audit_backend.component.CsProjParser().parse(b, s));
        map.put("packages.lock.json", (b, s) -> new com.codeaudit.code_audit_backend.component.NuGetLockParser().parse(b, s));
        map.put("packages.config", (b, s) -> new com.codeaudit.code_audit_backend.component.PackagesConfigParser().parse(b, s));
        map.put("build.gradle", (b, s) -> new com.codeaudit.code_audit_backend.component.GradleBuildParser(new MavenPomParser()).parse(b, s));
        map.put("build.gradle.kts", (b, s) -> new com.codeaudit.code_audit_backend.component.GradleBuildParser(new MavenPomParser()).parse(b, s));
        return map;
    }

    public DependenciesContextProvider(ComponentScanQueryService componentScanQueryService,
                                       ProjectConfigService projectConfigService,
                                       ProjectArtifactLocator artifactLocator) {
        this.componentScanQueryService = componentScanQueryService;
        this.projectConfigService = projectConfigService;
        this.artifactLocator = artifactLocator;
    }

    @Override
    public String key() {
        return KEY;
    }

    @Override
    public String description() {
        return "项目依赖清单与组件漏洞（SCA 扫描快照优先，无扫描时回退源码清单文件解析）";
    }

    @Override
    public ProjectContextPiece build(ProjectContextRequest request) {
        Long projectId = request.getProjectId();
        ProjectContextPiece sca = tryScaSnapshot(projectId);
        if (sca != null) {
            return sca;
        }
        return tryManifestFallback(projectId);
    }

    /** SCA 扫描快照：有组件数据时渲染（含漏洞/可达性）。 */
    @SuppressWarnings("unchecked")
    private ProjectContextPiece tryScaSnapshot(Long projectId) {
        try {
            Map<String, Object> scan = componentScanQueryService.getProjectComponentScan(projectId, null);
            if (scan == null) {
                return null;
            }
            List<Map<String, Object>> components =
                    (List<Map<String, Object>>) scan.getOrDefault("components", new ArrayList<>());
            if (components.isEmpty()) {
                return null;
            }
            int total = asInt(scan.get("total"), components.size());
            int vulnerable = asInt(scan.get("vulnerableCount"), 0);
            int vulnCount = asInt(scan.get("vulnCount"), 0);
            StringBuilder md = new StringBuilder();
            md.append("依赖总数 ").append(total)
                    .append("（含漏洞组件 ").append(vulnerable).append("，漏洞发现 ").append(vulnCount).append(" 条）。\n\n");
            md.append("| 生态 | 组件 | 版本 | 范围 | 直接 | 漏洞数 | 可达 |\n|---|---|---|---|---|---|---|\n");
            List<Map<String, Object>> dataComponents = new ArrayList<>();
            int rendered = 0;
            for (Map<String, Object> row : components) {
                String eco = str(row.get("ecosystem"));
                String pkg = str(row.get("packageName"));
                String ver = str(row.get("version"));
                dataComponents.add(compactComponent(row));
                if (rendered++ < MAX_COMPONENTS_RENDER) {
                    md.append("| ").append(nullSafe(eco)).append(" | ").append(nullSafe(pkg))
                            .append(" | ").append(nullSafe(ver))
                            .append(" | ").append(nullSafe(str(row.get("scope"))))
                            .append(" | ").append(Boolean.TRUE.equals(row.get("direct")) ? "是" : "否")
                            .append(" | ").append(asInt(row.get("vulnCount"), 0))
                            .append(" | ").append(reachableLabel(row.get("reachable")))
                            .append(" |\n");
                }
            }
            if (rendered > MAX_COMPONENTS_RENDER) {
                md.append("\n（仅列出前 ").append(MAX_COMPONENTS_RENDER).append(" 个组件，共 ").append(rendered).append(" 个）");
            }
            Map<String, Object> data = new LinkedHashMap<>();
            data.put("source", "sca-scan");
            data.put("taskId", scan.get("taskId"));
            data.put("total", total);
            data.put("vulnerableCount", vulnerable);
            data.put("vulnCount", vulnCount);
            data.put("components", dataComponents);
            return ProjectContextPiece.builder()
                    .key(KEY).sourceLabel("SCA 扫描快照（taskId=" + scan.get("taskId") + "）")
                    .markdown(md.toString()).dataMap(data)
                    .truncated(rendered > MAX_COMPONENTS_RENDER)
                    .build();
        } catch (Exception e) {
            log.warn("dependencies 数据域 SCA 快照构建失败 projectId={}: {}", projectId, e.getMessage());
            return null;
        }
    }

    /** 回退：源码制品内清单文件解析（仅坐标，无漏洞匹配）。 */
    private ProjectContextPiece tryManifestFallback(Long projectId) {
        try {
            ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
            if (config == null) {
                return null;
            }
            ProjectArtifactLocator.LocatedArtifact artifact = artifactLocator.locate(config.getFileUuid());
            if (artifact == null) {
                return null;
            }
            final List<ManifestHit> hits = new ArrayList<>();
            if ("dir".equals(artifact.getKind())) {
                collectManifestsFromDir(artifact.getPath(), artifact.getPath(), hits);
            } else {
                collectManifestsFromZip(artifact.getPath(), hits);
            }
            if (hits.isEmpty()) {
                return null;
            }
            Map<String, ResolvedDependency> dedup = new LinkedHashMap<>();
            List<String> parsedFiles = new ArrayList<>();
            for (ManifestHit hit : hits) {
                parsedFiles.add(hit.entryName);
                try {
                    List<ResolvedDependency> deps = MANIFEST_PARSERS.get(hit.manifestName)
                            .parse(hit.bytes, hit.entryName);
                    if (deps != null) {
                        for (ResolvedDependency dep : deps) {
                            if (dep != null && dep.getPackageName() != null) {
                                dedup.put(dep.dedupeKey(), dep);
                            }
                        }
                    }
                } catch (Exception e) {
                    log.debug("清单解析失败 {} projectId={}: {}", hit.entryName, projectId, e.getMessage());
                }
            }
            if (dedup.isEmpty()) {
                return null;
            }
            StringBuilder md = new StringBuilder();
            md.append("未找到 SCA 扫描数据，以下清单由源码制品直接解析（").append(dedup.size())
                    .append(" 个依赖，未做漏洞匹配）。\n清单文件：")
                    .append(String.join("、", parsedFiles)).append("\n\n");
            md.append("| 生态 | 组件 | 版本 | 来源清单 |\n|---|---|---|---|\n");
            List<Map<String, Object>> dataComponents = new ArrayList<>();
            int rendered = 0;
            for (ResolvedDependency dep : dedup.values()) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("ecosystem", dep.getEcosystem());
                row.put("packageName", dep.getPackageName());
                row.put("version", dep.getVersion());
                row.put("direct", dep.isDirect());
                dataComponents.add(row);
                if (rendered++ < MAX_COMPONENTS_RENDER) {
                    md.append("| ").append(nullSafe(dep.getEcosystem()))
                            .append(" | ").append(nullSafe(dep.getPackageName()))
                            .append(" | ").append(nullSafe(dep.getVersion()))
                            .append(" | ").append(nullSafe(lastSegment(dep.getSourcePath())))
                            .append(" |\n");
                }
            }
            if (rendered > MAX_COMPONENTS_RENDER) {
                md.append("\n（仅列出前 ").append(MAX_COMPONENTS_RENDER).append(" 个，共 ").append(rendered).append(" 个）");
            }
            Map<String, Object> data = new LinkedHashMap<>();
            data.put("source", "manifest-parse");
            data.put("total", dedup.size());
            data.put("manifests", parsedFiles);
            data.put("components", dataComponents);
            return ProjectContextPiece.builder()
                    .key(KEY).sourceLabel("源码清单文件解析（未经漏洞匹配）")
                    .markdown(md.toString()).dataMap(data)
                    .truncated(rendered > MAX_COMPONENTS_RENDER)
                    .build();
        } catch (Exception e) {
            log.warn("dependencies 数据域清单回退构建失败 projectId={}: {}", projectId, e.getMessage());
            return null;
        }
    }

    private static final class ManifestHit {
        final String manifestName;
        final String entryName;
        final byte[] bytes;

        ManifestHit(String manifestName, String entryName, byte[] bytes) {
            this.manifestName = manifestName;
            this.entryName = entryName;
            this.bytes = bytes;
        }
    }

    private void collectManifestsFromZip(Path zipPath, List<ManifestHit> hits) throws IOException {
        try (ZipFile zip = new ZipFile(zipPath.toFile())) {
            java.util.Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements() && hits.size() < MAX_MANIFESTS) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory() || entry.getSize() > MAX_MANIFEST_BYTES) {
                    continue;
                }
                String name = entry.getName().replace('\\', '/');
                if (isSkippedPath(name)) {
                    continue;
                }
                String manifestName = manifestNameOf(name);
                if (manifestName == null) {
                    continue;
                }
                try (InputStream in = zip.getInputStream(entry)) {
                    hits.add(new ManifestHit(manifestName, name, readCapped(in, (int) MAX_MANIFEST_BYTES)));
                }
            }
        }
    }

    private void collectManifestsFromDir(Path root, Path current, List<ManifestHit> hits) throws IOException {
        if (hits.size() >= MAX_MANIFESTS) {
            return;
        }
        try (java.nio.file.DirectoryStream<Path> stream = Files.newDirectoryStream(current)) {
            for (Path child : stream) {
                if (hits.size() >= MAX_MANIFESTS) {
                    return;
                }
                String rel = root.relativize(child).toString().replace('\\', '/');
                if (isSkippedPath(rel)) {
                    continue;
                }
                if (Files.isDirectory(child)) {
                    collectManifestsFromDir(root, child, hits);
                } else if (Files.size(child) <= MAX_MANIFEST_BYTES) {
                    String manifestName = manifestNameOf(child.getFileName().toString());
                    if (manifestName != null) {
                        hits.add(new ManifestHit(manifestName, rel, Files.readAllBytes(child)));
                    }
                }
            }
        }
    }

    /** requirements*.txt / *.csproj 等通配清单名归一到解析器键。 */
    static String manifestNameOf(String pathName) {
        String base = lastSegment(pathName);
        String lower = base.toLowerCase(Locale.ROOT);
        if (MANIFEST_PARSERS.containsKey(lower)) {
            return lower;
        }
        if (lower.startsWith("requirements") && lower.endsWith(".txt")) {
            return "requirements.txt";
        }
        if (lower.endsWith(".csproj")) {
            return "*.csproj";
        }
        return null;
    }

    private static boolean isSkippedPath(String rel) {
        if (rel == null || rel.isEmpty() || rel.startsWith("__MACOSX") || rel.startsWith(".")) {
            return true;
        }
        for (String prefix : SKIP_DIR_PREFIXES) {
            if (rel.startsWith(prefix) || rel.contains("/" + prefix)) {
                return true;
            }
        }
        return false;
    }

    private static Map<String, Object> compactComponent(Map<String, Object> row) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ecosystem", row.get("ecosystem"));
        out.put("packageName", row.get("packageName"));
        out.put("version", row.get("version"));
        out.put("direct", row.get("direct"));
        out.put("vulnCount", row.get("vulnCount"));
        out.put("reachable", row.get("reachable"));
        return out;
    }

    private static byte[] readCapped(InputStream in, int maxBytes) throws IOException {
        java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        int read;
        while ((read = in.read(chunk)) != -1 && buffer.size() < maxBytes) {
            buffer.write(chunk, 0, Math.min(read, maxBytes - buffer.size()));
        }
        return buffer.toByteArray();
    }

    private static String reachableLabel(Object reachable) {
        if (reachable == null) {
            return "未知";
        }
        return Boolean.TRUE.equals(reachable) ? "可达" : "不可达";
    }

    private static String nullSafe(Object value) {
        return value != null ? String.valueOf(value) : "-";
    }

    private static String str(Object value) {
        return value != null ? String.valueOf(value) : null;
    }

    private static String lastSegment(String path) {
        if (path == null) {
            return null;
        }
        int idx = Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\'));
        return idx >= 0 ? path.substring(idx + 1) : path;
    }

    private static int asInt(Object value, int fallback) {
        if (value instanceof Number) {
            return ((Number) value).intValue();
        }
        return fallback;
    }
}
