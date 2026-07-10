package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.service.ClassDecompileCacheService;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveEntryUtils;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveReadHandle;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveResolver;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * 单次污点追踪扫描的制品会话：共享 ZipFile 与类级 ParseResult 缓存，避免重复 IO/反编译/解析。
 */
public final class TaintArtifactSession implements AutoCloseable {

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
            String javaPath = basePath + ".java";
            String classPath = basePath + ".class";
            String springBootClassPath = "BOOT-INF/classes/" + classPath;

            ZipEntry zipEntry = ArchiveEntryUtils.findZipEntry(zipFile, javaPath);
            boolean isSourceFile = (zipEntry != null);
            if (!isSourceFile) {
                zipEntry = ArchiveEntryUtils.findZipEntry(zipFile, classPath);
                if (zipEntry == null) {
                    zipEntry = ArchiveEntryUtils.findZipEntry(zipFile, springBootClassPath);
                }
            }

            if (zipEntry == null) {
                missingByFqn.put(fqn, Boolean.TRUE);
                return null;
            }

            try (InputStream is = zipFile.getInputStream(zipEntry)) {
                byte[] fileBytes = ArchiveEntryUtils.readAllBytes(is);
                String fullCode = isSourceFile
                        ? new String(fileBytes, StandardCharsets.UTF_8)
                        : classDecompileCacheService.getOrDecompile(artifactKey, zipEntry.getName(), fileBytes);
                CodeParser.ParseResult parseResult = parser.parseSourceCode(fullCode);
                ClassSource source = new ClassSource(fullCode, parseResult);
                cacheByFqn.put(fqn, source);
                return source;
            }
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
