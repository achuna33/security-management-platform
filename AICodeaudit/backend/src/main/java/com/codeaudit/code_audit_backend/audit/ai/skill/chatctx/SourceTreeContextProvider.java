package com.codeaudit.code_audit_backend.audit.ai.skill.chatctx;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.DirectoryStream;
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
import java.util.TreeMap;
import java.util.zip.ZipFile;
import java.util.zip.ZipEntry;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveZips;

/**
 * 数据域 source-tree：项目源码结构概要——目录树摘要 + 文件类型统计 + 关键文件清单。
 * 让对话模型了解项目「长什么样」而无须读全量代码。自限成本：最多遍历 MAX_ENTRIES 个条目。
 */
@Component
@Slf4j
public class SourceTreeContextProvider implements ProjectContextProvider {

    static final String KEY = "source-tree";

    private static final int MAX_ENTRIES = 3000;
    private static final int MAX_TOP_DIRS = 12;
    private static final int MAX_EXT_STATS = 10;
    private static final Set<String> SKIP_DIR_PREFIXES = new HashSet<>(Arrays.asList(
            "node_modules/", "vendor/", "target/", ".git/", "dist/", "build/"));
    /** 任何深度都值得列出的关键文件（清单/构建/部署）。 */
    private static final Set<String> NOTABLE_LOWER = new HashSet<>(Arrays.asList(
            "pom.xml", "package.json", "go.mod", "cargo.toml", "cargo.lock", "requirements.txt",
            "pyproject.toml", "composer.json", "composer.lock", "gemfile", "gemfile.lock",
            "build.gradle", "build.gradle.kts", "build.sbt", "packages.config", "packages.lock.json",
            "dockerfile", "docker-compose.yml", "docker-compose.yaml", "makefile", "readme.md"));

    private final ProjectConfigService projectConfigService;
    private final ProjectArtifactLocator artifactLocator;

    public SourceTreeContextProvider(ProjectConfigService projectConfigService,
                                     ProjectArtifactLocator artifactLocator) {
        this.projectConfigService = projectConfigService;
        this.artifactLocator = artifactLocator;
    }

    @Override
    public String key() {
        return KEY;
    }

    @Override
    public String description() {
        return "项目源码结构概要（目录树摘要 + 文件类型统计 + 关键文件清单）";
    }

    @Override
    public ProjectContextPiece build(ProjectContextRequest request) {
        Long projectId = request.getProjectId();
        try {
            ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
            if (config == null) {
                return null;
            }
            ProjectArtifactLocator.LocatedArtifact artifact = artifactLocator.locate(config.getFileUuid());
            if (artifact == null) {
                return null;
            }
            final List<String> files = new ArrayList<>();
            final boolean[] truncated = {false};
            if ("dir".equals(artifact.getKind())) {
                collectDir(artifact.getPath(), artifact.getPath(), files, truncated);
            } else {
                collectZip(artifact.getPath(), files, truncated);
            }
            if (files.isEmpty()) {
                return null;
            }
            Map<String, Integer> byExt = new TreeMap<>();
            Map<String, Integer> topDirs = new TreeMap<>();
            List<String> notable = new ArrayList<>();
            for (String rel : files) {
                String base = rel.contains("/") ? rel.substring(rel.lastIndexOf('/') + 1) : rel;
                String lower = base.toLowerCase(Locale.ROOT);
                int dot = base.lastIndexOf('.');
                String ext = dot > 0 ? base.substring(dot + 1).toLowerCase(Locale.ROOT) : "(无扩展名)";
                byExt.merge(ext, 1, Integer::sum);
                String topDir = rel.contains("/") ? rel.substring(0, rel.indexOf('/')) : "(根)";
                topDirs.merge(topDir, 1, Integer::sum);
                if (NOTABLE_LOWER.contains(lower) && notable.size() < 30) {
                    notable.add(rel);
                }
            }
            StringBuilder md = new StringBuilder();
            md.append("源码条目 ").append(files.size()).append(" 个文件")
                    .append(truncated[0] ? "（超过遍历上限，已截断）" : "").append("。\n\n");
            md.append("**顶层目录**：");
            int dirCount = 0;
            for (Map.Entry<String, Integer> e : sortByValueDesc(topDirs)) {
                if (dirCount++ >= MAX_TOP_DIRS) {
                    md.append(" …");
                    break;
                }
                md.append(dirCount > 1 ? "、" : "").append(e.getKey()).append("(").append(e.getValue()).append(")");
            }
            md.append("\n\n**文件类型分布**：");
            int extCount = 0;
            for (Map.Entry<String, Integer> e : sortByValueDesc(byExt)) {
                if (extCount++ >= MAX_EXT_STATS) {
                    break;
                }
                md.append(extCount > 1 ? "、" : "").append(e.getKey()).append("×").append(e.getValue());
            }
            if (!notable.isEmpty()) {
                md.append("\n\n**关键文件**：\n");
                for (String file : notable) {
                    md.append("- ").append(file).append('\n');
                }
            }
            Map<String, Object> data = new LinkedHashMap<>();
            data.put("totalFiles", files.size());
            data.put("truncated", truncated[0]);
            data.put("byExtension", byExt);
            data.put("topLevelDirs", topDirs);
            data.put("notableFiles", notable);
            return ProjectContextPiece.builder()
                    .key(KEY).sourceLabel("源码制品结构遍历")
                    .markdown(md.toString()).dataMap(data)
                    .truncated(truncated[0])
                    .build();
        } catch (Exception e) {
            log.warn("source-tree 数据域构建失败 projectId={}: {}", projectId, e.getMessage());
            return null;
        }
    }

    private void collectZip(Path zipPath, List<String> files, boolean[] truncated) throws IOException {
        try (ZipFile zip = ArchiveZips.open(zipPath.toFile())) {
            java.util.Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory()) {
                    continue;
                }
                String name = entry.getName().replace('\\', '/');
                if (isSkipped(name)) {
                    continue;
                }
                if (files.size() >= MAX_ENTRIES) {
                    truncated[0] = true;
                    return;
                }
                files.add(name);
            }
        }
    }

    private void collectDir(Path root, Path current, List<String> files, boolean[] truncated) throws IOException {
        if (files.size() >= MAX_ENTRIES) {
            truncated[0] = true;
            return;
        }
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(current)) {
            for (Path child : stream) {
                if (files.size() >= MAX_ENTRIES) {
                    truncated[0] = true;
                    return;
                }
                String rel = root.relativize(child).toString().replace('\\', '/');
                if (isSkipped(rel)) {
                    continue;
                }
                if (Files.isDirectory(child)) {
                    collectDir(root, child, files, truncated);
                } else {
                    files.add(rel);
                }
            }
        }
    }

    private static boolean isSkipped(String rel) {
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

    private static <V extends Comparable<? super V>> List<Map.Entry<String, V>> sortByValueDesc(Map<String, V> map) {
        List<Map.Entry<String, V>> list = new ArrayList<>(map.entrySet());
        list.sort((a, b) -> b.getValue().compareTo(a.getValue()));
        return list;
    }
}
