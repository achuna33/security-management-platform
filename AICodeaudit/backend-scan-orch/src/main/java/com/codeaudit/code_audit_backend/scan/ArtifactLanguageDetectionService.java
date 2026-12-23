package com.codeaudit.code_audit_backend.scan;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveZips;

/**
 * M3/TODO-098：制品语言事实探测（提交时轻量执行，不做完整解包）。
 *
 * <p>背景：引擎调度此前只看用户声明的项目语言单值（AnalysisEngineLanguageSupport 一语言一引擎），
 * polyglot 项目（PHP 后端 + web/ 子目录 Vue 前端）的非主语言部分 100% 漏扫——
 * buildadmin（项目 63）实测 133 个 Vue 文件零覆盖。本服务按制品内容产出语言事实，
 * 供编排层 fan-out 次语言引擎任务。
 *
 * <p>判定口径与 PhpProjectDetector 对齐（manifest 优先，文件数兜底）：
 * manifest 存在（任意深度 ≤{@link #MAX_MANIFEST_DEPTH}，跳过依赖/构建产物目录）即认定该语言；
 * 否则源文件数 ≥{@link #FILE_COUNT_THRESHOLD} 认定。manifest 位置同时透出（供 SCA 与前端目录识别）。
 */
@Service
@Slf4j
public class ArtifactLanguageDetectionService {

    /** manifest 递归深度帽（web/、packages 子包等一层嵌套场景）。 */
    static final int MAX_MANIFEST_DEPTH = 3;
    /** 无 manifest 时按源文件数判定的阈值（对齐 PhpProjectDetector 的 ≥5 并留裕量）。 */
    static final int FILE_COUNT_THRESHOLD = 5;

    private static final Set<String> SKIP_DIR_SEGMENTS = new LinkedHashSet<String>(java.util.Arrays.asList(
            "node_modules", "vendor", "dist", "target", "build", "out", ".git", ".idea", "__pycache__",
            "venv", ".venv"));

    /** 语言 → manifest 文件名（命中即认定语言）。 */
    private static final Map<String, Set<String>> LANGUAGE_MANIFESTS;
    /** 语言 → 源文件扩展名（小写，含点）。 */
    private static final Map<String, Set<String>> LANGUAGE_EXTENSIONS;

    static {
        LANGUAGE_MANIFESTS = new LinkedHashMap<String, Set<String>>();
        LANGUAGE_MANIFESTS.put("php", setOf("composer.json", "composer.lock"));
        LANGUAGE_MANIFESTS.put("javascript", setOf("package.json"));
        LANGUAGE_MANIFESTS.put("go", setOf("go.mod", "go.sum"));
        LANGUAGE_MANIFESTS.put("java", setOf("pom.xml", "build.gradle", "build.gradle.kts"));
        LANGUAGE_MANIFESTS.put("csharp", setOf());
        LANGUAGE_MANIFESTS.put("python", setOf("requirements.txt", "pyproject.toml", "setup.py", "Pipfile"));
        LANGUAGE_MANIFESTS.put("cpp", setOf("CMakeLists.txt", "Makefile", "meson.build", "conanfile.txt", "conanfile.py", "Makefile.am", "configure.ac"));

        LANGUAGE_EXTENSIONS = new LinkedHashMap<String, Set<String>>();
        LANGUAGE_EXTENSIONS.put("php", setOf(".php"));
        LANGUAGE_EXTENSIONS.put("javascript", setOf(".js", ".mjs", ".cjs", ".ts", ".tsx", ".vue"));
        LANGUAGE_EXTENSIONS.put("go", setOf(".go"));
        LANGUAGE_EXTENSIONS.put("java", setOf(".java"));
        LANGUAGE_EXTENSIONS.put("csharp", setOf(".cs"));
        LANGUAGE_EXTENSIONS.put("python", setOf(".py"));
        LANGUAGE_EXTENSIONS.put("cpp", setOf(".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx"));
    }

    private static Set<String> setOf(String... values) {
        return new LinkedHashSet<String>(java.util.Arrays.asList(values));
    }

    /** 探测结果：认定的语言集合 + 命中的 manifest 相对路径（按语言分组）+ lockfile 是否存在。 */
    public static final class DetectionResult {
        private final Set<String> languages = new LinkedHashSet<String>();
        private final Map<String, Set<String>> manifestsByLanguage = new LinkedHashMap<String, Set<String>>();
        private boolean lockfilePresent;

        public Set<String> getLanguages() {
            return languages;
        }

        public Set<String> manifestsOf(String language) {
            Set<String> paths = manifestsByLanguage.get(language);
            return paths != null ? java.util.Collections.unmodifiableSet(paths)
                    : new LinkedHashSet<String>();
        }

        public boolean isLockfilePresent() {
            return lockfilePresent;
        }

        private void recordManifest(String language, String relativePath, boolean lockfile) {
            languages.add(language);
            Set<String> paths = manifestsByLanguage.get(language);
            if (paths == null) {
                paths = new LinkedHashSet<String>();
                manifestsByLanguage.put(language, paths);
            }
            paths.add(relativePath);
            if (lockfile) {
                lockfilePresent = true;
            }
        }
    }

    /**
     * 探测制品语言事实。zip 制品读 entry 表（不解包）；目录制品限定深度遍历。
     * 任何 IO 异常都返回空结果（探测失败不阻塞扫描提交——fan-out 是增强而非前置条件）。
     */
    public DetectionResult detect(Path artifactPath) {
        DetectionResult result = new DetectionResult();
        if (artifactPath == null || !Files.exists(artifactPath)) {
            return result;
        }
        Path normalized = artifactPath.toAbsolutePath().normalize();
        String name = normalized.getFileName() != null ? normalized.getFileName().toString() : "";
        try {
            if (name.toLowerCase().endsWith(".zip") || name.toLowerCase().endsWith(".jar")
                    || name.toLowerCase().endsWith(".war")) {
                detectZip(normalized, result);
            } else if (Files.isDirectory(normalized)) {
                detectDirectory(normalized, normalized, 0, result);
            }
        } catch (Exception e) {
            log.warn("[PolyglotDetect] 制品语言探测失败（忽略，不影响扫描）path={} reason={}",
                    normalized, e.getMessage());
            return new DetectionResult();
        }
        return result;
    }

    private void detectZip(Path zipPath, DetectionResult result) throws IOException {
        Map<String, Long> fileCounts = new LinkedHashMap<String, Long>();
        try (ZipFile zip = ArchiveZips.open(zipPath.toFile())) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory()) {
                    continue;
                }
                consumeEntry(entry.getName(), fileCounts, result);
            }
        }
        applyFileCountThreshold(fileCounts, result);
    }

    private void detectDirectory(Path root, Path current, int depth, DetectionResult result) throws IOException {
        if (depth > MAX_MANIFEST_DEPTH + 2) {
            return;
        }
        try (java.nio.file.DirectoryStream<Path> stream = Files.newDirectoryStream(current)) {
            for (Path child : stream) {
                String segment = child.getFileName().toString();
                if (Files.isDirectory(child)) {
                    if (SKIP_DIR_SEGMENTS.contains(segment)) {
                        continue;
                    }
                    detectDirectory(root, child, depth + 1, result);
                } else {
                    String relative = root.relativize(child.toAbsolutePath().normalize()).toString()
                            .replace('\\', '/');
                    Map<String, Long> sink = new LinkedHashMap<String, Long>();
                    consumeEntry(relative, sink, result);
                    applyFileCountThreshold(sink, result);
                }
            }
        }
    }

    /** 逐 entry 累计：manifest 命中语言 + 源文件计数。 */
    private void consumeEntry(String entryName, Map<String, Long> fileCounts, DetectionResult result) {
        String normalized = entryName.replace('\\', '/');
        if (normalized.startsWith("__MACOSX/") || normalized.contains("/__MACOSX/")) {
            return;
        }
        String[] segments = normalized.split("/");
        for (String segment : segments) {
            if (SKIP_DIR_SEGMENTS.contains(segment)) {
                return; // 依赖/构建产物目录内的文件与 manifest 均不参与判定
            }
        }
        String fileName = segments.length > 0 ? segments[segments.length - 1] : normalized;
        String lower = fileName.toLowerCase();
        // 子目录深度限制仅约束 manifest（web/package.json 合法，深层嵌包不计）
        int depth = segments.length - 1;
        for (Map.Entry<String, Set<String>> languageEntry : LANGUAGE_MANIFESTS.entrySet()) {
            if (languageEntry.getValue().contains(lower) && depth <= MAX_MANIFEST_DEPTH) {
                boolean lockfile = lower.endsWith(".lock") || "package-lock.json".equals(lower)
                        || "go.sum".equals(lower);
                result.recordManifest(languageEntry.getKey(), normalized, lockfile);
            }
        }
        // csharp 无统一 manifest 名（*.csproj/sln 任意命名）
        if (depth <= MAX_MANIFEST_DEPTH && (lower.endsWith(".csproj") || lower.endsWith(".sln"))) {
            result.recordManifest("csharp", normalized, false);
        }
        int dot = fileName.lastIndexOf('.');
        if (dot >= 0) {
            String extension = lower.substring(dot);
            for (Map.Entry<String, Set<String>> languageEntry : LANGUAGE_EXTENSIONS.entrySet()) {
                if (languageEntry.getValue().contains(extension)) {
                    Long count = fileCounts.get(languageEntry.getKey());
                    fileCounts.put(languageEntry.getKey(), count == null ? 1L : count + 1L);
                }
            }
        }
    }

    private void applyFileCountThreshold(Map<String, Long> fileCounts, DetectionResult result) {
        for (Map.Entry<String, Long> entry : fileCounts.entrySet()) {
            if (entry.getValue() >= FILE_COUNT_THRESHOLD) {
                result.getLanguages().add(entry.getKey());
            }
        }
    }
}
