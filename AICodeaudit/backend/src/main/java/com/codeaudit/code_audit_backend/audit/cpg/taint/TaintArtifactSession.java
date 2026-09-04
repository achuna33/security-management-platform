package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.service.ClassDecompileCacheService;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveEntryUtils;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveReadHandle;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveResolver;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;

/**
 * 单次污点追踪扫描的制品会话：共享 ZipFile 与类级 ParseResult 缓存，避免重复 IO/反编译/解析。
 */
public final class TaintArtifactSession implements AutoCloseable {

    private static final int MAX_CLASS_ENTRY_BYTES = 50 * 1024 * 1024;

    public static final class ClassSource {
        public final String fullCode;
        public final CodeParser.ParseResult parseResult;

        ClassSource(String fullCode, CodeParser.ParseResult parseResult) {
            this.fullCode = fullCode;
            this.parseResult = parseResult;
        }
    }

    private final ArchiveReadHandle handle;
    private final ZipFile zipFile;
    private final CodeParser parser;
    private final String artifactKey;
    private final ClassDecompileCacheService classDecompileCacheService;
    private final Map<String, ClassSource> cacheByFqn = new ConcurrentHashMap<String, ClassSource>();
    private final Map<String, Boolean> missingByFqn = new ConcurrentHashMap<String, Boolean>();
    /** L8：zip 条目索引（会话建立时一次构建），避免每个类加载都全量遍历条目。 */
    private final Map<String, ZipEntry> entryIndex = new HashMap<String, ZipEntry>();
    /** L8：伴生内部类索引（外部类路径 → 该类及内部类条目），替代逐类全表扫描。 */
    private final Map<String, List<ZipEntry>> companionIndex = new HashMap<String, List<ZipEntry>>();
    private List<String> nestedArchiveEntryNames;

    private TaintArtifactSession(ArchiveReadHandle handle,
                                 ZipFile zipFile,
                                 String artifactKey,
                                 ClassDecompileCacheService classDecompileCacheService) {
        this.handle = handle;
        this.zipFile = zipFile;
        this.parser = new DefaultCodeParser();
        this.artifactKey = artifactKey;
        this.classDecompileCacheService = classDecompileCacheService;
        buildEntryIndexes();
    }

    /** L8：一次遍历建立条目索引与伴生类索引（外层路径为键，含外部类自身）。 */
    private void buildEntryIndexes() {
        Enumeration<? extends ZipEntry> entries = zipFile.entries();
        while (entries.hasMoreElements()) {
            ZipEntry entry = entries.nextElement();
            if (entry.isDirectory()) {
                continue;
            }
            String normalized = ArchiveEntryUtils.normalizeEntryPath(entry.getName());
            entryIndex.put(normalized, entry);
            String outer = outerClassPathOf(normalized);
            if (outer != null) {
                companionIndex.computeIfAbsent(outer, k -> new ArrayList<ZipEntry>()).add(entry);
            }
        }
    }

    /** .class 条目的外部类路径（去 .class 后缀、截 '$'）；非 class 条目返回 null。 */
    private static String outerClassPathOf(String normalizedEntryName) {
        int extensionIndex = normalizedEntryName.lastIndexOf(".class");
        if (extensionIndex < 0) {
            return null;
        }
        String classPath = normalizedEntryName.substring(0, extensionIndex);
        int innerSeparator = classPath.indexOf('$');
        return innerSeparator >= 0 ? classPath.substring(0, innerSeparator) : classPath;
    }

    /** 索引优先的条目查找；索引未命中时回退到兼容后缀匹配（语义同 ArchiveEntryUtils.findZipEntry）。 */
    private ZipEntry findEntry(String path) {
        ZipEntry indexed = entryIndex.get(ArchiveEntryUtils.normalizeEntryPath(path));
        return indexed != null ? indexed : ArchiveEntryUtils.findZipEntry(zipFile, path);
    }

    public static TaintArtifactSession open(String uploadFilePath,
                                            String filename,
                                            ClassDecompileCacheService classDecompileCacheService) throws IOException {
        Path filePath = Paths.get(uploadFilePath, filename);
        ArchiveReadHandle handle = ArchiveResolver.resolveForRead(filePath);
        try {
            // M7 修复：new ZipFile 抛异常时必须关闭 handle（可能持有解压临时目录），否则资源泄漏
            ZipFile zipFile = new ZipFile(handle.getEffectivePath().toFile());
            return new TaintArtifactSession(handle, zipFile, filename, classDecompileCacheService);
        } catch (IOException openFailure) {
            handle.close();
            throw openFailure;
        } catch (RuntimeException openFailure) {
            handle.close();
            throw openFailure;
        }
    }

    /**
     * @param methodLogicalEntry 方法逻辑键，如 {@code com.example.Foo.bar}
     * @return 类源码与 AST；找不到类文件时返回 {@code null}
     */
    public ClassSource loadForMethodEntry(String methodLogicalEntry) throws IOException {
        if (methodLogicalEntry == null || methodLogicalEntry.isEmpty()) {
            return null;
        }
        int lastDotIdx = methodLogicalEntry.lastIndexOf('.');
        if (lastDotIdx <= 0) {
            return null;
        }
        String fqn = methodLogicalEntry.substring(0, lastDotIdx);
        ClassSource cached = cacheByFqn.get(fqn);
        if (cached != null) {
            return cached;
        }
        if (missingByFqn.containsKey(fqn)) {
            return null;
        }

        synchronized (zipFile) {
            cached = cacheByFqn.get(fqn);
            if (cached != null) {
                return cached;
            }
            if (missingByFqn.containsKey(fqn)) {
                return null;
            }

            String basePath = fqn.replace('.', '/');
            ClassArtifactContent content = loadTopLevelContent(basePath);
            if (content == null) {
                content = loadNestedArchiveContent(basePath);
            }
            if (content == null) {
                missingByFqn.put(fqn, Boolean.TRUE);
                return null;
            }

            String fullCode = content.javaSource
                    ? new String(content.bytes, StandardCharsets.UTF_8)
                    : classDecompileCacheService.getOrDecompile(
                            artifactKey, content.entryName, content.bytes, content.companionClasses);
            CodeParser.ParseResult parseResult = parser.parseSourceCode(fullCode);
            ClassSource source = new ClassSource(fullCode, parseResult);
            cacheByFqn.put(fqn, source);
            return source;
        }
    }

    private ClassArtifactContent loadTopLevelContent(String classRelPath) throws IOException {
        ZipEntry sourceEntry = findEntry(classRelPath + ".java");
        if (sourceEntry != null) {
            try (InputStream inputStream = zipFile.getInputStream(sourceEntry)) {
                return new ClassArtifactContent(
                        readEntryBytes(inputStream), true, sourceEntry.getName(),
                        Collections.<String, byte[]>emptyMap());
            }
        }

        ZipEntry classEntry = findEntry(classRelPath + ".class");
        if (classEntry == null) {
            classEntry = findEntry(
                    "BOOT-INF/classes/" + classRelPath + ".class");
        }
        if (classEntry == null) {
            return null;
        }
        try (InputStream inputStream = zipFile.getInputStream(classEntry)) {
            return new ClassArtifactContent(
                    readEntryBytes(inputStream), false, classEntry.getName(),
                    loadTopLevelCompanionClasses(classEntry.getName()));
        }
    }

    private Map<String, byte[]> loadTopLevelCompanionClasses(String targetEntryName) throws IOException {
        // L8：伴生类从索引取（精确外部类路径 + 目录前缀后缀两种口径），不再全表遍历
        String targetOuter = outerClassPathOf(ArchiveEntryUtils.normalizeEntryPath(targetEntryName));
        if (targetOuter == null) {
            return Collections.emptyMap();
        }
        List<ZipEntry> candidates = new ArrayList<ZipEntry>();
        List<ZipEntry> exact = companionIndex.get(targetOuter);
        if (exact != null) {
            candidates.addAll(exact);
        }
        for (Map.Entry<String, List<ZipEntry>> indexed : companionIndex.entrySet()) {
            if (!indexed.getKey().equals(targetOuter) && indexed.getKey().endsWith("/" + targetOuter)) {
                candidates.addAll(indexed.getValue());
            }
        }
        Map<String, byte[]> companions = new HashMap<String, byte[]>();
        for (ZipEntry entry : candidates) {
            if (!isCompanionClass(entry.getName(), targetEntryName)) {
                continue;
            }
            try (InputStream inputStream = zipFile.getInputStream(entry)) {
                companions.put(entry.getName(), readEntryBytes(inputStream));
            }
        }
        return companions;
    }

    private ClassArtifactContent loadNestedArchiveContent(String classRelPath) throws IOException {
        for (String nestedArchiveName : getNestedArchiveEntryNames()) {
            ZipEntry nestedArchive = zipFile.getEntry(nestedArchiveName);
            if (nestedArchive == null) {
                continue;
            }
            try (InputStream nestedInput = zipFile.getInputStream(nestedArchive)) {
                ClassArtifactContent content = findInNestedArchive(nestedInput, classRelPath);
                if (content != null) {
                    return content;
                }
            }
        }
        return null;
    }

    private List<String> getNestedArchiveEntryNames() {
        if (nestedArchiveEntryNames != null) {
            return nestedArchiveEntryNames;
        }
        // L8：复用条目索引，不再重复遍历 zipFile.entries()
        List<String> names = new ArrayList<String>();
        for (Map.Entry<String, ZipEntry> indexed : entryIndex.entrySet()) {
            String lower = indexed.getKey().toLowerCase(Locale.ROOT);
            if (lower.endsWith(".jar") || lower.endsWith(".war")) {
                names.add(indexed.getValue().getName());
            }
        }
        nestedArchiveEntryNames = Collections.unmodifiableList(names);
        return nestedArchiveEntryNames;
    }

    private static ClassArtifactContent findInNestedArchive(
            InputStream nestedInput, String classRelPath) throws IOException {
        String expectedClass = classRelPath + ".class";
        String expectedJava = classRelPath + ".java";
        byte[] classBytes = null;
        String classEntryName = null;
        byte[] javaBytes = null;
        String javaEntryName = null;
        Map<String, byte[]> companions = new HashMap<String, byte[]>();

        try (ZipInputStream zis = new ZipInputStream(nestedInput)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                if (entry.isDirectory()) {
                    zis.closeEntry();
                    continue;
                }
                String name = ArchiveEntryUtils.normalizeEntryPath(entry.getName());
                if (matchesPath(name, expectedJava)) {
                    byte[] candidate = readEntryBytes(zis);
                    if (javaEntryName == null || name.length() < javaEntryName.length()) {
                        javaBytes = candidate;
                        javaEntryName = name;
                    }
                } else if (matchesPath(name, expectedClass)) {
                    byte[] candidate = readEntryBytes(zis);
                    if (classEntryName == null || name.length() < classEntryName.length()) {
                        classBytes = candidate;
                        classEntryName = name;
                    }
                } else if (isCompanionForClassPath(name, classRelPath)) {
                    companions.put(name, readEntryBytes(zis));
                }
                zis.closeEntry();
            }
        }

        if (javaBytes != null) {
            return new ClassArtifactContent(
                    javaBytes, true, javaEntryName, Collections.<String, byte[]>emptyMap());
        }
        if (classBytes != null) {
            return new ClassArtifactContent(classBytes, false, classEntryName, companions);
        }
        return null;
    }

    private static boolean matchesPath(String entryName, String expectedPath) {
        return entryName.equals(expectedPath) || entryName.endsWith("/" + expectedPath);
    }

    private static boolean isCompanionForClassPath(String entryName, String classRelPath) {
        return isCompanionClass(entryName, classRelPath + ".class");
    }

    private static boolean isCompanionClass(String entryName, String targetEntryName) {
        String normalizedTarget = ArchiveEntryUtils.normalizeEntryPath(targetEntryName);
        int extensionIndex = normalizedTarget.lastIndexOf(".class");
        if (extensionIndex < 0) {
            return false;
        }
        String classPath = normalizedTarget.substring(0, extensionIndex);
        int innerSeparator = classPath.indexOf('$');
        String outerPath = innerSeparator >= 0 ? classPath.substring(0, innerSeparator) : classPath;
        String normalizedEntry = ArchiveEntryUtils.normalizeEntryPath(entryName);
        if (!normalizedEntry.endsWith(".class") || normalizedEntry.equals(normalizedTarget)) {
            return false;
        }
        String candidateClass = normalizedEntry.substring(
                0, normalizedEntry.length() - ".class".length());
        return candidateClass.equals(outerPath)
                || candidateClass.startsWith(outerPath + "$")
                || candidateClass.endsWith("/" + outerPath)
                || candidateClass.contains("/" + outerPath + "$");
    }

    private static byte[] readEntryBytes(InputStream inputStream) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int total = 0;
        int read;
        while ((read = inputStream.read(buffer)) != -1) {
            total += read;
            if (total > MAX_CLASS_ENTRY_BYTES) {
                throw new IOException("class entry exceeds max size: " + MAX_CLASS_ENTRY_BYTES);
            }
            output.write(buffer, 0, read);
        }
        return output.toByteArray();
    }

    private static final class ClassArtifactContent {
        final byte[] bytes;
        final boolean javaSource;
        final String entryName;
        final Map<String, byte[]> companionClasses;

        ClassArtifactContent(byte[] bytes,
                             boolean javaSource,
                             String entryName,
                             Map<String, byte[]> companionClasses) {
            this.bytes = bytes;
            this.javaSource = javaSource;
            this.entryName = entryName;
            this.companionClasses = companionClasses;
        }
    }

    @Override
    public void close() throws IOException {
        try {
            zipFile.close();
        } finally {
            handle.close();
        }
    }
}
