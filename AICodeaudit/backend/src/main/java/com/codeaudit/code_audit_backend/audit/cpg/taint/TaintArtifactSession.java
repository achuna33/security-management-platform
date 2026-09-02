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
    }

    public static TaintArtifactSession open(String uploadFilePath,
                                            String filename,
                                            ClassDecompileCacheService classDecompileCacheService) throws IOException {
        Path filePath = Paths.get(uploadFilePath, filename);
        ArchiveReadHandle handle = ArchiveResolver.resolveForRead(filePath);
        ZipFile zipFile = new ZipFile(handle.getEffectivePath().toFile());
        return new TaintArtifactSession(handle, zipFile, filename, classDecompileCacheService);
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
        ZipEntry sourceEntry = ArchiveEntryUtils.findZipEntry(zipFile, classRelPath + ".java");
        if (sourceEntry != null) {
            try (InputStream inputStream = zipFile.getInputStream(sourceEntry)) {
                return new ClassArtifactContent(
                        readEntryBytes(inputStream), true, sourceEntry.getName(),
                        Collections.<String, byte[]>emptyMap());
            }
        }

        ZipEntry classEntry = ArchiveEntryUtils.findZipEntry(zipFile, classRelPath + ".class");
        if (classEntry == null) {
            classEntry = ArchiveEntryUtils.findZipEntry(
                    zipFile, "BOOT-INF/classes/" + classRelPath + ".class");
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
        Map<String, byte[]> companions = new HashMap<String, byte[]>();
        Enumeration<? extends ZipEntry> entries = zipFile.entries();
        while (entries.hasMoreElements()) {
            ZipEntry entry = entries.nextElement();
            if (entry.isDirectory() || !isCompanionClass(entry.getName(), targetEntryName)) {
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
        List<String> names = new ArrayList<String>();
        Enumeration<? extends ZipEntry> entries = zipFile.entries();
        while (entries.hasMoreElements()) {
            ZipEntry entry = entries.nextElement();
            if (entry.isDirectory()) {
                continue;
            }
            String lower = entry.getName().toLowerCase(Locale.ROOT);
            if (lower.endsWith(".jar") || lower.endsWith(".war")) {
                names.add(entry.getName());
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
