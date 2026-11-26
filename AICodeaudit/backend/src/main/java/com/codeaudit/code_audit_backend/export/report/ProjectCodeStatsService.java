package com.codeaudit.code_audit_backend.export.report;

import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.time.Duration;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 项目代码规模统计：导出报告时从项目代码包现算源文件数与行数。
 *
 * <p>口径（报告「口径说明」同步披露）：按项目语言识别源文件扩展名；行数是物理行（以换行符
 * 切分），总行数含空行与注释，非空行是至少含一个非空白字符的行；测试代码计入；依赖与构建
 * 产物目录（node_modules、vendor、target 等）、压缩产物（*.min.js）不计入。</p>
 *
 * <p>读取是流式的，内存占用与代码包大小无关；设有解压总量与文件数上限，超限即停并标记不完整。
 * 结果按代码包缓存，同一项目重复导出不重复计算。</p>
 */
@Slf4j
@Service
public class ProjectCodeStatsService {

    /** 解压后源码总量上限（2 GB）：防压缩炸弹，也防超大仓库拖垮一次导出。测试可调低。 */
    long maxSourceBytes = 2L * 1024 * 1024 * 1024;
    /** 源文件数上限：防条目数异常的代码包。测试可调低。 */
    int maxSourceFiles = 300_000;

    private static final String JAVA_EXTENSIONS = "java,kt,scala,groovy";

    private static final Map<String, Set<String>> SOURCE_EXTENSIONS = buildExtensions();
    private static final Set<String> ALL_SOURCE_EXTENSIONS = merge(
            SOURCE_EXTENSIONS.get(LanguageCodes.JAVA), SOURCE_EXTENSIONS.get(LanguageCodes.GO),
            SOURCE_EXTENSIONS.get(LanguageCodes.PHP), SOURCE_EXTENSIONS.get(LanguageCodes.JAVASCRIPT),
            SOURCE_EXTENSIONS.get(LanguageCodes.CSHARP), SOURCE_EXTENSIONS.get(LanguageCodes.PYTHON),
            SOURCE_EXTENSIONS.get(LanguageCodes.CPP));
    /** 依赖与构建产物目录（路径中任一段命中即排除，不区分大小写）。 */
    private static final Set<String> EXCLUDED_DIRECTORIES = merge(".git", ".svn", ".hg", ".gradle",
            "node_modules", "bower_components", "vendor", "target", "build", "dist", "__pycache__");
    /** 压缩产物与声明文件的后缀（不区分大小写）。 */
    private static final String[] EXCLUDED_FILE_SUFFIXES = {".min.js", "-min.js"};

    private final Cache<String, ProjectCodeStats> cache = Caffeine.newBuilder()
            .maximumSize(32)
            .expireAfterWrite(Duration.ofHours(1))
            .build();

    @Value("${uploadFilePath}")
    private String uploadFilePath;

    /** 统计项目代码包的代码规模。language 决定按哪组扩展名识别源文件；fileUuid 是项目代码包。 */
    public ProjectCodeStats measure(String language, String fileUuid) {
        String normalizedLanguage = LanguageCodes.normalize(language);
        if (LanguageCodes.JAVA_BYTECODE.equals(normalizedLanguage)) {
            return ProjectCodeStats.unavailable("字节码制品不含源码，不统计代码行数");
        }
        if (fileUuid == null || fileUuid.trim().isEmpty()) {
            return ProjectCodeStats.unavailable("未找到项目代码包");
        }
        String key = fileUuid.trim() + "|" + normalizedLanguage;
        return cache.get(key, ignored -> measureNow(normalizedLanguage, fileUuid.trim()));
    }

    private ProjectCodeStats measureNow(String language, String fileUuid) {
        Set<String> extensions = extensionsFor(language);
        Counter counter = new Counter();
        try (ProjectArchiveSession session = ProjectArchiveSession.open(uploadFilePath, fileUuid, null)) {
            boolean archiveReady = session.forEachEntry(
                    name -> !counter.exceeded() && isSourceEntry(name, extensions),
                    (name, in) -> counter.absorb(name, in));
            if (!archiveReady) {
                return ProjectCodeStats.unavailable("项目代码包不存在或无法读取");
            }
        } catch (Exception e) {
            log.warn("代码规模统计失败 fileUuid={}：{}", fileUuid, e.getMessage());
            return ProjectCodeStats.unavailable("项目代码包读取失败");
        }
        return counter.toStats();
    }

    static Set<String> extensionsFor(String language) {
        Set<String> extensions = SOURCE_EXTENSIONS.get(language);
        return extensions != null ? extensions : ALL_SOURCE_EXTENSIONS;
    }

    /** 条目是否为该语言的源文件：扩展名命中，且不在排除目录、不是压缩产物。 */
    static boolean isSourceEntry(String entryName, Set<String> extensions) {
        String lower = entryName.toLowerCase(Locale.ROOT);
        int dot = lower.lastIndexOf('.');
        if (dot < 0 || dot == lower.length() - 1 || !extensions.contains(lower.substring(dot + 1))) {
            return false;
        }
        for (String suffix : EXCLUDED_FILE_SUFFIXES) {
            if (lower.endsWith(suffix)) {
                return false;
            }
        }
        for (String segment : lower.split("/")) {
            if (EXCLUDED_DIRECTORIES.contains(segment)) {
                return false;
            }
        }
        return true;
    }

    /**
     * 统计一个文本流的行数，返回 [总行数, 非空行数, 字节数]。行以 '\n' 切分；末尾没有换行符的
     * 最后一行也计入。只逐字节判断空白，不依赖文件编码。
     */
    static long[] countLines(InputStream in) throws IOException {
        long total = 0;
        long nonBlank = 0;
        long bytes = 0;
        boolean lineHasContent = false;
        boolean lineHasBytes = false;
        byte[] buffer = new byte[64 * 1024];
        int read;
        while ((read = in.read(buffer)) != -1) {
            bytes += read;
            for (int i = 0; i < read; i++) {
                byte b = buffer[i];
                if (b == '\n') {
                    total++;
                    if (lineHasContent) {
                        nonBlank++;
                    }
                    lineHasContent = false;
                    lineHasBytes = false;
                } else {
                    lineHasBytes = true;
                    if (b != '\r' && b != ' ' && b != '\t' && b != '\f' && b != 0) {
                        lineHasContent = true;
                    }
                }
            }
        }
        if (lineHasBytes) {
            total++;
            if (lineHasContent) {
                nonBlank++;
            }
        }
        return new long[]{total, nonBlank, bytes};
    }

    private static Map<String, Set<String>> buildExtensions() {
        Map<String, Set<String>> map = new HashMap<String, Set<String>>();
        Set<String> java = set(JAVA_EXTENSIONS);
        map.put(LanguageCodes.JAVA, java);
        map.put(LanguageCodes.JAVA_SOURCE, java);
        map.put(LanguageCodes.GO, set("go"));
        map.put(LanguageCodes.PHP, set("php,phtml"));
        map.put(LanguageCodes.JAVASCRIPT, set("js,mjs,cjs,jsx,ts,tsx,vue"));
        map.put(LanguageCodes.CSHARP, set("cs"));
        map.put(LanguageCodes.PYTHON, set("py"));
        map.put(LanguageCodes.CPP, set("c,cc,cpp,cxx,h,hh,hpp,hxx"));
        return map;
    }

    private static Set<String> set(String csv) {
        return new HashSet<String>(Arrays.asList(csv.split(",")));
    }

    @SafeVarargs
    private static Set<String> merge(Set<String>... sets) {
        Set<String> merged = new LinkedHashSet<String>();
        for (Set<String> set : sets) {
            merged.addAll(set);
        }
        return merged;
    }

    private static Set<String> merge(String... values) {
        return new HashSet<String>(Arrays.asList(values));
    }

    /** 累加器：逐文件累加行数并执行读取上限。 */
    private final class Counter {
        private long files;
        private long totalLines;
        private long nonBlankLines;
        private long bytes;
        private boolean truncated;

        boolean exceeded() {
            return truncated;
        }

        void absorb(String name, InputStream in) {
            try {
                long[] counted = countLines(in);
                files++;
                totalLines += counted[0];
                nonBlankLines += counted[1];
                bytes += counted[2];
                if (files >= maxSourceFiles || bytes > maxSourceBytes) {
                    truncated = true;
                }
            } catch (IOException e) {
                // 单个条目损坏不影响整体，跳过
                log.debug("代码规模统计跳过损坏条目 {}：{}", name, e.getMessage());
            }
        }

        ProjectCodeStats toStats() {
            return new ProjectCodeStats(true, null, files, totalLines, nonBlankLines, bytes, truncated);
        }
    }
}
