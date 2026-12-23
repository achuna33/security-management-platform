package com.codeaudit.code_audit_backend.audit.ai.skill.chatctx;

import com.codeaudit.code_audit_backend.component.ComponentScanQueryService;
import com.codeaudit.code_audit_backend.component.MavenPomParser;
import com.codeaudit.code_audit_backend.component.MavenPomResolver;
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
import com.codeaudit.code_audit_backend.utils.archive.ArchiveZips;

/**
 * 数据域 dependencies：项目依赖清单与组件漏洞。
 * <p>
 * 数据优先级：项目最近一次成功 SCA 扫描快照（ComponentScanQueryService，含漏洞/可达性）→
 * 无扫描数据时回退源码制品清单文件解析（复用 scan-orch 清单解析器，仅提取坐标，不做漏洞匹配）。
 * Maven 清单带 scanRoot 走父 POM/BOM 版本解析链（制品内 → Nexus 私服 → Maven Central 官方仓库，
 * 见 {@link MavenPomResolver}），BOM 补全的版本标注 resolutionSource=bom，供下游区分版本口径。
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
    private final MavenPomResolver mavenPomResolver;
    /** 带 BOM 解析链的 pom 解析器（与 manifestParsers 内 pom 条目同源，供 scanRoot 三参解析）。 */
    private final MavenPomParser pomParser;

    /** 清单解析器统一签名（scan-orch 全部清单解析器共用 parse(byte[], String)）。 */
    @FunctionalInterface
    private interface ManifestParser {
        List<ResolvedDependency> parse(byte[] bytes, String sourcePath) throws Exception;
    }

    /** 清单文件名（小写）→ 解析器；带通配键（requirements.txt / *.csproj）由 manifestNameOf 归一。 */
    private final Map<String, ManifestParser> manifestParsers;

    private Map<String, ManifestParser> buildParserMap() {
        Map<String, ManifestParser> map = new LinkedHashMap<>();
        map.put("pom.xml", (b, s) -> pomParser.parse(b, s));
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
        map.put("build.gradle", (b, s) -> new com.codeaudit.code_audit_backend.component.GradleBuildParser(pomParser).parse(b, s));
        map.put("build.gradle.kts", (b, s) -> new com.codeaudit.code_audit_backend.component.GradleBuildParser(pomParser).parse(b, s));
        return map;
    }

    public DependenciesContextProvider(ComponentScanQueryService componentScanQueryService,
                                       ProjectConfigService projectConfigService,
                                       ProjectArtifactLocator artifactLocator,
                                       MavenPomResolver mavenPomResolver) {
        this.componentScanQueryService = componentScanQueryService;
        this.projectConfigService = projectConfigService;
        this.artifactLocator = artifactLocator;
        this.mavenPomResolver = mavenPomResolver;
        this.pomParser = new MavenPomParser(mavenPomResolver);
        this.manifestParsers = buildParserMap();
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

    /** 回退：源码制品内清单文件解析（仅坐标，无漏洞匹配）。
     * Maven 清单以制品根为 scanRoot 走父 POM/BOM 解析链（制品内 → Nexus → Maven Central）。 */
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
            Path scanRoot;
            Path tempDir = null;
            try {
                if ("dir".equals(artifact.getKind())) {
                    scanRoot = artifact.getPath();
                } else {
                    // zip 制品解压到临时目录：pom 的 relativePath 父 POM 与本地依赖解析需要真实目录结构
                    tempDir = java.nio.file.Files.createTempDirectory("chatctx-deps-");
                    extractZipSafely(artifact.getPath(), tempDir);
                    scanRoot = tempDir;
                }
                return parseManifests(scanRoot, projectId);
            } finally {
                if (tempDir != null) {
                    deleteRecursively(tempDir);
                }
            }
        } catch (Exception e) {
            log.warn("dependencies 数据域清单回退构建失败 projectId={}: {}", projectId, e.getMessage());
            return null;
        }
    }

    /** 从目录（制品根）收集清单并解析；统计版本口径（声明/BOM 解析/未声明）。 */
    private ProjectContextPiece parseManifests(Path scanRoot, Long projectId) throws IOException {
        final List<ManifestHit> hits = new ArrayList<>();
        collectManifestsFromDir(scanRoot, scanRoot, hits);
        if (hits.isEmpty()) {
            return null;
        }
        final Path root = scanRoot;
        Map<String, ResolvedDependency> dedup = new LinkedHashMap<>();
        List<String> parsedFiles = new ArrayList<>();
        for (ManifestHit hit : hits) {
            parsedFiles.add(hit.entryName);
            try {
                List<ResolvedDependency> deps = "pom.xml".equals(hit.manifestName)
                        ? pomParser.parse(hit.bytes, hit.entryName, root)
                        : manifestParsers.get(hit.manifestName).parse(hit.bytes, hit.entryName);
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
        int declared = 0;
        int bomResolved = 0;
        int unresolved = 0;
        List<String> unresolvedNames = new ArrayList<>();
        for (ResolvedDependency dep : dedup.values()) {
            if (!dep.isVersionResolved() || dep.getVersion() == null) {
                unresolved++;
                unresolvedNames.add(dep.getPackageName());
            } else if ("bom".equals(dep.getResolutionSource())) {
                bomResolved++;
            } else {
                declared++;
            }
        }
        StringBuilder md = new StringBuilder();
        md.append("未找到 SCA 扫描数据，以下清单由源码制品直接解析（").append(dedup.size())
                .append(" 个依赖，未做漏洞匹配）。\n清单文件：")
                .append(String.join("、", parsedFiles)).append('\n');
        md.append("版本口径：版本声明 ").append(declared)
                .append(" / BOM 解析 ").append(bomResolved)
                .append("（父 POM/BOM，Nexus 私服优先、失败回退 Maven Central）")
                .append(" / 未声明 ").append(unresolved).append("（无法精确匹配，不代表安全）。\n\n");
        md.append("| 生态 | 组件 | 版本 | 版本解析 | 来源清单 |\n|---|---|---|---|---|\n");
        List<Map<String, Object>> dataComponents = new ArrayList<>();
        int rendered = 0;
        for (ResolvedDependency dep : dedup.values()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("ecosystem", dep.getEcosystem());
            row.put("packageName", dep.getPackageName());
            row.put("version", dep.getVersion());
            row.put("direct", dep.isDirect());
            row.put("scope", dep.getScope());
            row.put("sourcePath", dep.getSourcePath());
            row.put("versionResolved", dep.isVersionResolved());
            row.put("resolutionSource", dep.getResolutionSource());
            dataComponents.add(row);
            if (rendered++ < MAX_COMPONENTS_RENDER) {
                md.append("| ").append(nullSafe(dep.getEcosystem()))
                        .append(" | ").append(nullSafe(dep.getPackageName()))
                        .append(" | ").append(dep.getVersion() != null ? dep.getVersion() : "未声明")
                        .append(" | ").append(versionResolutionLabel(dep))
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
        data.put("declaredCount", declared);
        data.put("bomResolvedCount", bomResolved);
        data.put("unresolvedCount", unresolved);
        data.put("unresolvedComponents", unresolvedNames);
        data.put("components", dataComponents);
        return ProjectContextPiece.builder()
                .key(KEY).sourceLabel("源码清单文件解析（未经漏洞匹配，Maven BOM 版本解析已启用）")
                .markdown(md.toString()).dataMap(data)
                .truncated(rendered > MAX_COMPONENTS_RENDER)
                .build();
    }

    private static String versionResolutionLabel(ResolvedDependency dep) {
        if (dep.getVersion() == null || !dep.isVersionResolved()) {
            return "未声明";
        }
        return "bom".equals(dep.getResolutionSource()) ? "BOM 解析" : "声明";
    }

    /** zip-slip 防护解压：条目名必须是根内相对路径。 */
    private static void extractZipSafely(Path zipPath, Path target) throws IOException {
        java.nio.file.Path resolvedTarget = target.toAbsolutePath().normalize();
        try (ZipFile zip = ArchiveZips.open(zipPath.toFile())) {
            java.util.Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName().replace('\\', '/');
                if (name.isEmpty() || name.startsWith("/") || name.contains("..")) {
                    continue;
                }
                java.nio.file.Path dest = resolvedTarget.resolve(name).normalize();
                if (!dest.startsWith(resolvedTarget)) {
                    continue;
                }
                if (entry.isDirectory()) {
                    Files.createDirectories(dest);
                } else {
                    Files.createDirectories(dest.getParent());
                    try (InputStream in = zip.getInputStream(entry)) {
                        Files.copy(in, dest, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                    }
                }
            }
        }
    }

    private static void deleteRecursively(Path dir) {
        try {
            Files.walk(dir)
                    .sorted(java.util.Comparator.reverseOrder())
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (IOException ignored) {
                            // 临时目录清理失败不影响主流程
                        }
                    });
        } catch (IOException e) {
            log.debug("临时目录清理失败 {}: {}", dir, e.getMessage());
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
    String manifestNameOf(String pathName) {
        String base = lastSegment(pathName);
        String lower = base.toLowerCase(Locale.ROOT);
        if (manifestParsers.containsKey(lower)) {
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
        out.put("scope", row.get("scope"));
        out.put("versionResolved", row.get("versionResolved"));
        out.put("resolutionSource", row.get("resolutionSource"));
        out.put("vulnCount", row.get("vulnCount"));
        out.put("reachable", row.get("reachable"));
        return out;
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
