package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.controller.FileUploadController;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveEntryUtils;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveReadHandle;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveResolver;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveTypeUtil;
import lombok.Getter;
import lombok.extern.slf4j.Slf4j;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.ArrayList;
import java.util.concurrent.ConcurrentHashMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * 批量 AI 审计期间复用同一 ZIP 与类级反编译/解析缓存，避免每条漏洞重复打开 jar 并反编译相同类。
 */
@Slf4j
public class ProjectArchiveSession implements AutoCloseable {

    @Getter
    private final String fileUuid;
    private final ArchiveReadHandle archiveHandle;
    private final ZipFile zipFile;
    private final CodeParser parser;
    private final Object zipLock = new Object();
    private final ConcurrentHashMap<String, ClassParseCache> classCache = new ConcurrentHashMap<>();
    /** 加载失败的类，避免 ConcurrentHashMap 不能存 null 导致重复 IO */
    private final java.util.Set<String> failedClasses = ConcurrentHashMap.newKeySet();

    private ProjectArchiveSession(String fileUuid, ArchiveReadHandle archiveHandle, ZipFile zipFile, CodeParser parser) {
        this.fileUuid = fileUuid;
        this.archiveHandle = archiveHandle;
        this.zipFile = zipFile;
        this.parser = parser;
    }

    /**
     * 打开项目代码包会话；非 ZIP 容器时返回仅含 fileUuid 的不可用会话（调用方应回退逐条打开逻辑）。
     */
    public static ProjectArchiveSession open(String uploadFilePath, String fileUuid, CodeParser parser) {
        if (fileUuid == null || fileUuid.trim().isEmpty()) {
            return new ProjectArchiveSession(fileUuid, null, null, parser != null ? parser : new DefaultCodeParser());
        }
        String filePath = Paths.get(uploadFilePath, fileUuid).toString();
        if (!ArchiveTypeUtil.isZipContainer(ArchiveTypeUtil.detectByFilename(fileUuid))) {
            return new ProjectArchiveSession(fileUuid, null, null, parser != null ? parser : new DefaultCodeParser());
        }
        CodeParser effectiveParser = parser != null ? parser : new DefaultCodeParser();
        try {
            ArchiveReadHandle handle = ArchiveResolver.resolveForRead(Paths.get(filePath));
            ZipFile zip = new ZipFile(handle.getEffectivePath().toFile());
            log.info("ProjectArchiveSession 已打开 fileUuid={} path={}", fileUuid, handle.getEffectivePath());
            return new ProjectArchiveSession(fileUuid, handle, zip, effectiveParser);
        } catch (Exception e) {
            log.warn("ProjectArchiveSession 打开失败 fileUuid={}: {}", fileUuid, e.getMessage());
            return new ProjectArchiveSession(fileUuid, null, null, effectiveParser);
        }
    }

    public boolean isZipReady() {
        return zipFile != null;
    }

    @Getter
    public static final class MethodResolveResult {
        private final String resolvedClassName;
        private final String methodBlock;

        MethodResolveResult(String resolvedClassName, String methodBlock) {
            this.resolvedClassName = resolvedClassName;
            this.methodBlock = methodBlock;
        }
    }

    /**
     * 按链上逻辑签名解析 methodBlock（类级缓存，ZIP 读取串行化）。
     */
    public MethodResolveResult resolveMethodBlock(String logicalSignature) {
        if (logicalSignature == null || logicalSignature.isEmpty()) {
            return new MethodResolveResult(null, null);
        }
        if (!isZipReady()) {
            return new MethodResolveResult(null, null);
        }
        String classFqn = classFqnFromSignature(logicalSignature);
        if (classFqn == null) {
            return new MethodResolveResult(null, null);
        }
        ClassParseCache cache = classCache.get(classFqn);
        if (cache == null && !failedClasses.contains(classFqn)) {
            synchronized (zipLock) {
                cache = classCache.get(classFqn);
                if (cache == null && !failedClasses.contains(classFqn)) {
                    ClassParseCache loaded = loadClassFromZip(classFqn);
                    if (loaded != null) {
                        classCache.put(classFqn, loaded);
                        cache = loaded;
                    } else {
                        failedClasses.add(classFqn);
                    }
                }
            }
        }
        if (cache == null) {
            return new MethodResolveResult(classFqn, null);
        }
        String block = lookupMethodBlock(cache, logicalSignature);
        return new MethodResolveResult(cache.resolvedClassName, block);
    }

    private static String lookupMethodBlock(ClassParseCache cache, String logicalSignature) {
        if (cache == null || logicalSignature == null) {
            return null;
        }
        for (String key : CallChainSignatureNormalizer.lookupKeys(logicalSignature)) {
            String block = cache.methodBlocksByJni.get(key);
            if (block != null && !block.isEmpty()) {
                return block;
            }
        }
        return null;
    }

    public List<CallChainFrame> extractFrames(List<String> stainClassTrack) {
        List<CallChainFrame> frames = new java.util.ArrayList<>();
        if (stainClassTrack == null || stainClassTrack.isEmpty()) {
            return frames;
        }
        int index = 0;
        for (String sign : stainClassTrack) {
            MethodResolveResult resolved = resolveMethodBlock(sign);
            String className = resolved.getResolvedClassName() != null
                    ? resolved.getResolvedClassName()
                    : classFqnFromSignature(sign);
            String methodBlock = resolved.getMethodBlock();
            frames.add(CallChainFrame.builder()
                    .logicalSignature(sign)
                    .className(className)
                    .methodName(extractMethodFromSignature(sign))
                    .fullCode(methodBlock != null && !methodBlock.isEmpty())
                    .methodBlock(methodBlock)
                    .index(index++)
                    .build());
        }
        return frames;
    }

    public int getCachedClassCount() {
        return classCache.size();
    }

    @Override
    public void close() {
        if (zipFile != null) {
            try {
                zipFile.close();
            } catch (Exception e) {
                log.warn("关闭 ZipFile 失败 fileUuid={}: {}", fileUuid, e.getMessage());
            }
        }
        if (archiveHandle != null) {
            try {
                archiveHandle.close();
            } catch (Exception e) {
                log.warn("关闭 ArchiveReadHandle 失败 fileUuid={}: {}", fileUuid, e.getMessage());
            }
        }
        int cached = classCache.size();
        classCache.clear();
        log.info("ProjectArchiveSession 已关闭 fileUuid={} cachedClasses={}", fileUuid, cached);
    }

    private ClassParseCache loadClassFromZip(String classFqn) {
        String classRelPath = classFqn.replace('.', '/');
        try {
            ZipEntry zipEntry = ArchiveEntryUtils.findZipEntry(zipFile, classRelPath + ".class");
            boolean isJavaSource = false;
            if (zipEntry == null) {
                zipEntry = ArchiveEntryUtils.findZipEntry(zipFile, classRelPath + ".java");
                isJavaSource = (zipEntry != null);
            }
            if (zipEntry == null) {
                return null;
            }
            byte[] classBytes;
            try (java.io.InputStream inputStream = zipFile.getInputStream(zipEntry)) {
                classBytes = ArchiveEntryUtils.readAllBytes(inputStream);
            }
            String fullCode = isJavaSource
                    ? new String(classBytes, StandardCharsets.UTF_8)
                    : FileUploadController.decompileClassFile(classBytes, classFqn);
            CodeParser.ParseResult parseResult = parser.parseSourceCode(fullCode);
            String resolvedClassName = parseResult.getClassName() != null ? parseResult.getClassName() : classFqn;
            String packageName = extractPackageName(resolvedClassName);
            Map<String, String> blocks = new HashMap<>();
            if (parseResult.getMethods() != null) {
                for (CodeParser.MethodInfo methodinfo : parseResult.getMethods()) {
                    if (methodinfo.getMethodBlock() == null || methodinfo.getMethodBlock().isEmpty()) {
                        continue;
                    }
                    for (String key : CallChainSignatureUtils.indexKeysForMethod(
                            resolvedClassName, methodinfo, packageName)) {
                        blocks.put(key, methodinfo.getMethodBlock());
                    }
                    String primary = CallChainSignatureUtils.generateFullJvmKey(
                            resolvedClassName,
                            methodinfo.getName(),
                            paramTypesFromMethod(methodinfo),
                            methodinfo.getReturnType());
                    registerConstructorAliases(blocks, resolvedClassName, methodinfo.getName(),
                            primary, methodinfo.getMethodBlock());
                }
            }
            return new ClassParseCache(resolvedClassName, Collections.unmodifiableMap(blocks));
        } catch (Exception e) {
            log.warn("加载类失败 classFqn={} fileUuid={}: {}", classFqn, fileUuid, e.getMessage());
            return null;
        }
    }

    private static java.util.List<String> paramTypesFromMethod(CodeParser.MethodInfo methodinfo) {
        java.util.List<String> paramTypes = new java.util.ArrayList<>();
        if (methodinfo.getParameters() != null) {
            for (CodeParser.ParameterInfo p : methodinfo.getParameters()) {
                if (p != null && p.getType() != null) {
                    paramTypes.add(p.getType());
                }
            }
        }
        return paramTypes;
    }

    static void registerConstructorAliases(Map<String, String> blocks, String classFqn,
                                                    String methodName, String jniSignature, String methodBlock) {
        if ("<init>".equals(methodName)) {
            int paren = jniSignature.indexOf('(');
            if (paren > 0) {
                String params = jniSignature.substring(paren);
                String emptyMethodForm = classFqn + "." + params;
                blocks.putIfAbsent(emptyMethodForm, methodBlock);
                String simple = classFqn.substring(classFqn.lastIndexOf('.') + 1);
                if (!simple.isEmpty()) {
                    blocks.putIfAbsent(classFqn + "." + simple + params, methodBlock);
                }
            }
        }
    }

    private static final class ClassParseCache {
        final String resolvedClassName;
        final Map<String, String> methodBlocksByJni;

        ClassParseCache(String resolvedClassName, Map<String, String> methodBlocksByJni) {
            this.resolvedClassName = resolvedClassName;
            this.methodBlocksByJni = methodBlocksByJni;
        }
    }

    static String extractPackageName(String classFqn) {
        if (classFqn == null) {
            return "";
        }
        int lastDot = classFqn.lastIndexOf('.');
        return lastDot > 0 ? classFqn.substring(0, lastDot) : "";
    }

    static String classFqnFromSignature(String sig) {
        if (sig == null || !sig.contains(".")) {
            return null;
        }
        int lastDot = sig.lastIndexOf('.');
        int paren = sig.indexOf('(');
        if (paren > lastDot) {
            return sig.substring(0, lastDot);
        }
        return null;
    }

    static String extractMethodFromSignature(String sig) {
        if (sig == null) {
            return "";
        }
        int lastDot = sig.lastIndexOf('.');
        int paren = sig.indexOf('(');
        if (lastDot >= 0 && paren > lastDot) {
            return sig.substring(lastDot + 1, paren);
        }
        return sig;
    }
}
