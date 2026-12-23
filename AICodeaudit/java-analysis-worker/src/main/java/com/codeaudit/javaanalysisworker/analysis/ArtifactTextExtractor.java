package com.codeaudit.javaanalysisworker.analysis;

import com.codeaudit.javaanalysisworker.dto.AnalysisRequest;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.FieldVisitor;
import org.objectweb.asm.Handle;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipException;
import java.util.zip.ZipInputStream;

import static com.codeaudit.javaanalysisworker.common.ZipEntryCharsets.ZIP_ENTRY_NAMES;

@Component
public class ArtifactTextExtractor {

    private static final String OPTION_SCAN_COMPONENT_VULNERABILITIES = "scanComponentVulnerabilities";
    private static final String[] DEPENDENCY_PATH_PREFIXES = new String[] {
            "BOOT-INF/lib/",
            "WEB-INF/lib/",
            "lib/",
            "libs/",
            "target/dependency/",
            ".m2/",
            "node_modules/",
            "vendor/"
    };

    @Value("${java-analysis-worker.max-text-file-bytes:524288}")
    private int maxTextFileBytes = 524288;

    @Value("${java-analysis-worker.max-text-files:5000}")
    private int maxTextFiles = 5000;

    @Value("${java-analysis-worker.max-retained-source-bytes:33554432}")
    private long maxRetainedSourceBytes = 33554432L;

    @Value("${java-analysis-worker.max-class-file-bytes:8388608}")
    private int maxClassFileBytes = 8388608;

    @Value("${java-analysis-worker.max-class-files:20000}")
    private int maxClassFiles = 20000;

    @Value("${java-analysis-worker.max-jvm-methods:200000}")
    private int maxJvmMethods = 200000;

    @Value("${java-analysis-worker.max-archive-entries:50000}")
    private int maxArchiveEntries = 50000;

    @Value("${java-analysis-worker.max-nested-archives:512}")
    private int maxNestedArchives = 512;

    @Value("${java-analysis-worker.max-nested-archive-bytes:67108864}")
    private int maxNestedArchiveBytes = 67108864;

    @Value("${java-analysis-worker.max-nested-archive-depth:3}")
    private int maxNestedArchiveDepth = 3;

    public List<TextArtifact> extract(AnalysisRequest request) throws IOException {
        return extract(request, CancellationSignal.NONE);
    }

    public List<TextArtifact> extract(AnalysisRequest request, CancellationSignal cancellationSignal) throws IOException {
        return extractDetailed(request, cancellationSignal).getTextArtifacts();
    }

    public ArtifactExtractionResult extractDetailed(AnalysisRequest request) throws IOException {
        return extractDetailed(request, CancellationSignal.NONE);
    }

    public ArtifactExtractionResult extractDetailed(AnalysisRequest request,
                                                     CancellationSignal cancellationSignal) throws IOException {
        ArtifactExtractionResult result = new ArtifactExtractionResult();
        ScanContext context = new ScanContext();
        if (request == null) {
            return result;
        }
        context.includeDependencyCode = shouldIncludeDependencyCode(request);
        applyComponentIgnoreOptions(request, context);
        extractInlineArtifacts(request, result, context);
        if (!result.getTextArtifacts().isEmpty()) {
            return result;
        }
        if (!StringUtils.hasText(request.getArtifactPath())) {
            result.addWarning(
                    "ANALYSIS_ARTIFACT_MISSING",
                    "未提供待扫描制品路径",
                    "MATERIALIZE_ARTIFACT",
                    null);
            return result;
        }
        ensureNotCancelled(cancellationSignal);
        Path path = Paths.get(request.getArtifactPath()).toAbsolutePath().normalize();
        if (!Files.exists(path)) {
            result.addWarning(
                    "ANALYSIS_ARTIFACT_MISSING",
                    "待扫描制品不存在: " + path,
                    "MATERIALIZE_ARTIFACT",
                    path.toString());
            return result;
        }
        if (Files.isDirectory(path)) {
            extractDirectory(path, result, context, cancellationSignal);
            return result;
        }
        if (isArchive(path.getFileName().toString())) {
            scanArchiveFile(path, result, context, true, cancellationSignal);
            return result;
        }
        if (isClassEntry(path.getFileName().toString())) {
            inspectClassFile(path, path.getFileName().toString(), path.getParent(), result, context, cancellationSignal);
            return result;
        }
        if (isTextEntry(path.getFileName().toString())) {
            addTextFile(path, path.getFileName().toString(), result, context, cancellationSignal);
        }
        return result;
    }

    private void extractInlineArtifacts(AnalysisRequest request,
                                        ArtifactExtractionResult result,
                                        ScanContext context) {
        Map<String, Object> options = request.getAnalyzerOptions();
        if (options == null) {
            return;
        }
        Object raw = options.get("inlineTextArtifacts");
        if (!(raw instanceof List)) {
            return;
        }
        int index = 1;
        for (Object item : (List<?>) raw) {
            if (result.getTextArtifacts().size() >= Math.max(1, maxTextFiles)) {
                warnTextLimit(result, context);
                break;
            }
            TextArtifact artifact = toInlineArtifact(item, index, result);
            if (artifact != null) {
                result.addTextArtifact(artifact);
                index++;
            }
        }
    }

    private TextArtifact toInlineArtifact(Object item, int index, ArtifactExtractionResult result) {
        if (item instanceof String) {
            return inlineTextArtifact("Inline" + index + ".java", (String) item, result);
        }
        if (!(item instanceof Map)) {
            return null;
        }
        Map<?, ?> map = (Map<?, ?>) item;
        String path = text(map.get("path"));
        if (!StringUtils.hasText(path)) {
            path = "Inline" + index + ".java";
        }
        Object lines = map.get("lines");
        if (lines instanceof List) {
            List<String> values = new ArrayList<String>();
            for (Object line : (List<?>) lines) {
                values.add(line == null ? "" : String.valueOf(line));
            }
            return inlineTextArtifact(path, String.join("\n", values), result);
        }
        String content = text(map.get("content"));
        if (!StringUtils.hasText(content)) {
            content = text(map.get("text"));
        }
        if (!StringUtils.hasText(content)) {
            return null;
        }
        return inlineTextArtifact(path, content, result);
    }

    private TextArtifact inlineTextArtifact(String path, String text, ArtifactExtractionResult result) {
        byte[] bytes = text != null ? text.getBytes(StandardCharsets.UTF_8) : new byte[0];
        int limit = Math.max(1, maxTextFileBytes);
        if (bytes.length > limit) {
            result.markScanTruncated();
            result.addWarning(
                    "ANALYSIS_ARTIFACT_TRUNCATED",
                    "文本制品超过单文件上限 " + limit + " bytes，内容已截断",
                    "MATERIALIZE_ARTIFACT",
                    path);
            bytes = Arrays.copyOf(bytes, limit);
        }
        return new TextArtifact(path, splitLines(new String(bytes, StandardCharsets.UTF_8)));
    }

    private void extractDirectory(Path root,
                                  ArtifactExtractionResult result,
                                  ScanContext context,
                                  CancellationSignal cancellationSignal) throws IOException {
        try (java.util.stream.Stream<Path> stream = Files.walk(root)) {
            Iterator<Path> iterator = stream
                    .filter(Files::isRegularFile)
                    .sorted()
                    .iterator();
            while (iterator.hasNext()) {
                ensureNotCancelled(cancellationSignal);
                Path file = iterator.next();
                String relative = root.relativize(file).toString().replace('\\', '/');
                if (isIgnoredComponentPath(relative, context)) {
                    continue;
                }
                if (!context.includeDependencyCode && isDependencyPath(relative)) {
                    continue;
                }
                String name = file.getFileName().toString();
                if (isTextEntry(name)) {
                    addTextFile(file, relative, result, context, cancellationSignal);
                } else if (isClassEntry(name)) {
                    inspectClassFile(file, relative, root, result, context, cancellationSignal);
                } else if (isArchive(name) && context.includeDependencyCode) {
                    scanArchiveFile(file, result, context, false, cancellationSignal);
                }
            }
        }
    }

    private void addTextFile(Path file,
                             String logicalPath,
                             ArtifactExtractionResult result,
                             ScanContext context,
                             CancellationSignal cancellationSignal) throws IOException {
        if (result.getTextArtifacts().size() >= Math.max(1, maxTextFiles)) {
            warnTextLimit(result, context);
            return;
        }
        LimitedBytes content;
        try (InputStream input = Files.newInputStream(file)) {
            content = readLimited(input, maxTextFileBytes, cancellationSignal);
        }
        if (content.truncated) {
            result.markScanTruncated();
            result.addWarning(
                    "ANALYSIS_ARTIFACT_TRUNCATED",
                    "文本制品超过单文件上限 " + Math.max(1, maxTextFileBytes) + " bytes，内容已截断",
                    "MATERIALIZE_ARTIFACT",
                    logicalPath);
        }
        result.addTextArtifact(sourceArtifact(logicalPath, content.bytes, !content.truncated, result, context));
    }

    private void inspectClassFile(Path file,
                                  String logicalPath,
                                  Path directoryRoot,
                                  ArtifactExtractionResult result,
                                  ScanContext context,
                                  CancellationSignal cancellationSignal) throws IOException {
        if (!canReadClass(result, context)) {
            return;
        }
        LimitedBytes content;
        try (InputStream input = Files.newInputStream(file)) {
            content = readLimited(input, maxClassFileBytes, cancellationSignal);
        }
        if (content.truncated) {
            warnClassTruncated(result, logicalPath);
            return;
        }
        String className = inspectClass(content.bytes, logicalPath, result);
        if (StringUtils.hasText(className) && directoryRoot != null) {
            result.addClasspathEntry(resolveDirectoryClasspathRoot(directoryRoot, file, className).toString());
        }
    }

    private void scanArchiveFile(Path archive,
                                 ArtifactExtractionResult result,
                                 ScanContext context,
                                 boolean collectText,
                                 CancellationSignal cancellationSignal) throws IOException {
        String archiveId = archive.toAbsolutePath().normalize().toString();
        result.incrementArchiveCount();
        int entries;
        try (InputStream input = Files.newInputStream(archive)) {
            entries = scanArchive(input, archiveId, 0, collectText, result, context, cancellationSignal);
        } catch (ZipException e) {
            result.addWarning(
                    "ANALYSIS_ARTIFACT_CORRUPTED",
                    "无法读取压缩制品: " + e.getMessage(),
                    "MATERIALIZE_ARTIFACT",
                    archiveId);
            return;
        }
        if (entries == 0 && Files.size(archive) > 0) {
            result.addWarning(
                    "ANALYSIS_ARTIFACT_CORRUPTED",
                    "压缩制品中未读取到有效条目",
                    "MATERIALIZE_ARTIFACT",
                    archiveId);
        }
    }

    private int scanArchive(InputStream input,
                            String archiveId,
                            int depth,
                            boolean collectText,
                            ArtifactExtractionResult result,
                            ScanContext context,
                            CancellationSignal cancellationSignal) throws IOException {
        int entries = 0;
        try (ZipInputStream zip = new ZipInputStream(input, ZIP_ENTRY_NAMES)) {
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                ensureNotCancelled(cancellationSignal);
                if (entries >= Math.max(1, maxArchiveEntries)) {
                    result.markScanTruncated();
                    result.addWarning(
                            "ARCHIVE_ENTRY_LIMIT_REACHED",
                            "压缩制品条目数达到上限 " + Math.max(1, maxArchiveEntries) + "，剩余条目未扫描",
                            "MATERIALIZE_ARTIFACT",
                            archiveId);
                    break;
                }
                entries++;
                result.incrementScannedEntryCount();
                if (entry.isDirectory()) {
                    continue;
                }
                String entryName = entry.getName().replace('\\', '/');
                if (isIgnoredComponentPath(entryName, context)) {
                    zip.closeEntry();
                    continue;
                }
                if (!context.includeDependencyCode && isDependencyPath(entryName)) {
                    zip.closeEntry();
                    continue;
                }
                String logicalPath = archiveId + "!/" + entryName;
                if (collectText && isTextEntry(entryName)) {
                    addTextEntry(entryName, logicalPath, depth == 0, zip, result, context, cancellationSignal);
                } else if (isClassEntry(entryName)) {
                    addClassEntry(entryName, logicalPath, archiveId, zip, result, context, cancellationSignal);
                } else if (isArchive(entryName) && context.includeDependencyCode) {
                    scanNestedArchive(entryName, logicalPath, depth, zip, result, context, cancellationSignal);
                }
            }
        }
        return entries;
    }

    private void addTextEntry(String entryName,
                              String logicalPath,
                              boolean sourceAddressable,
                              ZipInputStream zip,
                              ArtifactExtractionResult result,
                              ScanContext context,
                              CancellationSignal cancellationSignal) throws IOException {
        if (result.getTextArtifacts().size() >= Math.max(1, maxTextFiles)) {
            warnTextLimit(result, context);
            return;
        }
        LimitedBytes content = readLimited(zip, maxTextFileBytes, cancellationSignal);
        if (content.truncated) {
            result.markScanTruncated();
            result.addWarning(
                    "ANALYSIS_ARTIFACT_TRUNCATED",
                    "压缩包内文本超过单文件上限 " + Math.max(1, maxTextFileBytes) + " bytes，内容已截断",
                    "MATERIALIZE_ARTIFACT",
                    logicalPath);
        }
        result.addTextArtifact(sourceArtifact(entryName, content.bytes, !content.truncated && sourceAddressable, result, context));
    }

    private TextArtifact sourceArtifact(String path, byte[] bytes, boolean complete,
                                        ArtifactExtractionResult result, ScanContext context) {
        if (complete && path.endsWith(".java")) {
            long limit = Math.min(33554432L, Math.max(0, maxRetainedSourceBytes));
            if (context.retainedSourceBytes + bytes.length <= limit) {
                context.retainedSourceBytes += bytes.length;
                return new TextArtifact(path, bytes, true);
            }
            if (!context.sourceRetentionWarningAdded) {
                result.addWarning("JAVA_SOURCE_BYTES_RETENTION_LIMIT", "原始源码字节保留达到上限，规则行视图仍保留",
                        "SOURCE_CALL_GRAPH", null);
                context.sourceRetentionWarningAdded = true;
            }
        }
        return new TextArtifact(path, splitLines(new String(bytes, StandardCharsets.UTF_8)));
    }

    private void addClassEntry(String entryName,
                               String logicalPath,
                               String archiveId,
                               ZipInputStream zip,
                               ArtifactExtractionResult result,
                               ScanContext context,
                               CancellationSignal cancellationSignal) throws IOException {
        if (!canReadClass(result, context)) {
            return;
        }
        LimitedBytes content = readLimited(zip, maxClassFileBytes, cancellationSignal);
        if (content.truncated) {
            warnClassTruncated(result, logicalPath);
            return;
        }
        String className = inspectClass(content.bytes, logicalPath, result);
        if (StringUtils.hasText(className)) {
            result.addClasspathEntry(resolveArchiveClasspathRoot(archiveId, entryName));
        }
    }

    private void scanNestedArchive(String entryName,
                                   String logicalPath,
                                   int depth,
                                   ZipInputStream zip,
                                   ArtifactExtractionResult result,
                                   ScanContext context,
                                   CancellationSignal cancellationSignal) throws IOException {
        if (depth >= Math.max(0, maxNestedArchiveDepth)) {
            result.markScanTruncated();
            result.addWarning(
                    "NESTED_ARCHIVE_DEPTH_REACHED",
                    "嵌套压缩包深度达到上限 " + Math.max(0, maxNestedArchiveDepth),
                    "RESOLVE_CLASSPATH",
                    logicalPath);
            return;
        }
        if (result.getNestedArchiveCount() >= Math.max(1, maxNestedArchives)) {
            result.markScanTruncated();
            if (!context.nestedArchiveLimitWarningAdded) {
                result.addWarning(
                        "NESTED_ARCHIVE_LIMIT_REACHED",
                        "嵌套压缩包数量达到上限 " + Math.max(1, maxNestedArchives),
                        "RESOLVE_CLASSPATH",
                        logicalPath);
                context.nestedArchiveLimitWarningAdded = true;
            }
            return;
        }
        LimitedBytes content = readLimited(zip, maxNestedArchiveBytes, cancellationSignal);
        if (content.truncated) {
            result.markScanTruncated();
            result.addWarning(
                    "NESTED_ARCHIVE_TRUNCATED",
                    "嵌套压缩包超过上限 " + Math.max(1, maxNestedArchiveBytes) + " bytes，未建立索引",
                    "RESOLVE_CLASSPATH",
                    logicalPath);
            return;
        }
        result.incrementArchiveCount();
        result.incrementNestedArchiveCount();
        result.addClasspathEntry(logicalPath);
        int entries = scanArchive(
                new ByteArrayInputStream(content.bytes),
                logicalPath,
                depth + 1,
                false,
                result,
                context,
                cancellationSignal);
        if (entries == 0 && content.bytes.length > 0) {
            result.addWarning(
                    "ANALYSIS_ARTIFACT_CORRUPTED",
                    "嵌套压缩包中未读取到有效条目",
                    "RESOLVE_CLASSPATH",
                    logicalPath);
        }
    }

    private String inspectClass(byte[] bytecode,
                                String logicalPath,
                                ArtifactExtractionResult result) {
        try {
            ClassReader reader = new ClassReader(bytecode);
            String className = toClassName(reader.getClassName());
            result.addClass(className, bytecode, logicalPath);
            reader.accept(new ClassVisitor(Opcodes.ASM9) {
                @Override
                public void visit(int version,
                                  int access,
                                  String name,
                                  String signature,
                                  String superName,
                                  String[] interfaces) {
                    addClassParent(result, className, superName);
                    if (interfaces != null) {
                        for (String interfaceName : interfaces) {
                            addClassParent(result, className, interfaceName);
                        }
                    }
                }

                @Override
                public FieldVisitor visitField(int access,
                                               String name,
                                               String descriptor,
                                               String signature,
                                               Object value) {
                    addDescriptorTypes(result, descriptor);
                    return null;
                }

                @Override
                public MethodVisitor visitMethod(int access,
                                                 String name,
                                                 String descriptor,
                                                 String signature,
                                                 String[] exceptions) {
                    result.addJvmMethodSignature(className + "#" + name + descriptor, maxJvmMethods);
                    addDescriptorTypes(result, descriptor);
                    if (exceptions != null) {
                        for (String exception : exceptions) {
                            addInternalName(result, exception);
                        }
                    }
                    return new MethodVisitor(Opcodes.ASM9) {
                        private int currentLine = -1;

                        @Override
                        public void visitLineNumber(int line, org.objectweb.asm.Label start) {
                            currentLine = line;
                        }

                        @Override
                        public void visitTypeInsn(int opcode, String type) {
                            addInternalName(result, type);
                        }

                        @Override
                        public void visitFieldInsn(int opcode, String owner, String name, String fieldDescriptor) {
                            addInternalName(result, owner);
                            addDescriptorTypes(result, fieldDescriptor);
                        }

                        @Override
                        public void visitMethodInsn(int opcode,
                                                    String owner,
                                                    String methodName,
                                                    String methodDescriptor,
                                                    boolean isInterface) {
                            addInternalName(result, owner);
                            addDescriptorTypes(result, methodDescriptor);
                            result.addJvmInvocationSite(new JvmInvocationSite(
                                    className,
                                    name,
                                    descriptor,
                                    currentLine,
                                    opcode,
                                    toClassName(owner),
                                    methodName,
                                    methodDescriptor,
                                    isInterface), maxJvmMethods);
                        }

                        @Override
                        public void visitInvokeDynamicInsn(String invokedName,
                                                          String invokedDescriptor,
                                                          Handle bootstrapMethodHandle,
                                                          Object... bootstrapMethodArguments) {
                            addDescriptorTypes(result, invokedDescriptor);
                            if (bootstrapMethodHandle != null) {
                                addInternalName(result, bootstrapMethodHandle.getOwner());
                                addDescriptorTypes(result, bootstrapMethodHandle.getDesc());
                            }
                            if (bootstrapMethodArguments != null) {
                                for (Object argument : bootstrapMethodArguments) {
                                    addBootstrapArgument(result, argument);
                                }
                            }
                        }

                        @Override
                        public void visitLdcInsn(Object value) {
                            if (value instanceof Type) {
                                addType(result, (Type) value);
                            }
                        }

                        @Override
                        public void visitMultiANewArrayInsn(String descriptor, int dimensions) {
                            addDescriptorTypes(result, descriptor);
                        }

                        @Override
                        public void visitTryCatchBlock(org.objectweb.asm.Label start,
                                                       org.objectweb.asm.Label end,
                                                       org.objectweb.asm.Label handler,
                                                       String type) {
                            addInternalName(result, type);
                        }
                    };
                }
            }, ClassReader.SKIP_FRAMES);
            return className;
        } catch (RuntimeException e) {
            result.addWarning(
                    "ANALYSIS_CLASS_CORRUPTED",
                    "无法解析 class 文件: " + e.getMessage(),
                    "RESOLVE_CLASSPATH",
                    logicalPath);
            return null;
        }
    }

    private void addType(ArtifactExtractionResult result, Type type) {
        if (type == null) {
            return;
        }
        if (type.getSort() == Type.ARRAY) {
            addType(result, type.getElementType());
        } else if (type.getSort() == Type.OBJECT) {
            result.addReferencedClass(type.getClassName());
        }
    }

    private void addDescriptorTypes(ArtifactExtractionResult result, String descriptor) {
        if (!StringUtils.hasText(descriptor)) {
            return;
        }
        Type type = Type.getType(descriptor);
        if (type.getSort() == Type.METHOD) {
            for (Type argument : type.getArgumentTypes()) {
                addType(result, argument);
            }
            addType(result, type.getReturnType());
        } else {
            addType(result, type);
        }
    }

    private void addBootstrapArgument(ArtifactExtractionResult result, Object argument) {
        if (argument instanceof Type) {
            addType(result, (Type) argument);
        } else if (argument instanceof Handle) {
            Handle handle = (Handle) argument;
            addInternalName(result, handle.getOwner());
            addDescriptorTypes(result, handle.getDesc());
        }
    }

    private void addInternalName(ArtifactExtractionResult result, String internalName) {
        if (StringUtils.hasText(internalName)) {
            result.addReferencedClass(toClassName(internalName));
        }
    }

    private void addClassParent(ArtifactExtractionResult result, String className, String internalName) {
        if (StringUtils.hasText(internalName)) {
            result.addClassParent(className, toClassName(internalName));
        }
    }

    private Path resolveDirectoryClasspathRoot(Path scanRoot, Path classFile, String className) {
        String suffix = className.replace('.', '/') + ".class";
        String relative = scanRoot.relativize(classFile).toString().replace('\\', '/');
        if (!relative.endsWith(suffix)) {
            return scanRoot.toAbsolutePath().normalize();
        }
        String prefix = relative.substring(0, relative.length() - suffix.length());
        return StringUtils.hasText(prefix)
                ? scanRoot.resolve(prefix).toAbsolutePath().normalize()
                : scanRoot.toAbsolutePath().normalize();
    }

    private String resolveArchiveClasspathRoot(String archiveId, String entryName) {
        String normalized = entryName.replace('\\', '/');
        if (normalized.startsWith("BOOT-INF/classes/")) {
            return archiveId + "!/BOOT-INF/classes";
        }
        if (normalized.startsWith("WEB-INF/classes/")) {
            return archiveId + "!/WEB-INF/classes";
        }
        return archiveId;
    }

    private LimitedBytes readLimited(InputStream input,
                                     int configuredLimit,
                                     CancellationSignal cancellationSignal) throws IOException {
        int limit = Math.max(1, configuredLimit);
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(limit, 8192));
        byte[] buffer = new byte[8192];
        int total = 0;
        boolean truncated = false;
        int read;
        while ((read = input.read(buffer)) != -1) {
            ensureNotCancelled(cancellationSignal);
            int writable = Math.min(read, Math.max(0, limit - total));
            if (writable > 0) {
                out.write(buffer, 0, writable);
                total += writable;
            }
            if (writable < read || total >= limit) {
                int extra = writable < read ? 1 : input.read();
                truncated = extra != -1;
                break;
            }
        }
        return new LimitedBytes(out.toByteArray(), truncated);
    }

    private boolean canReadClass(ArtifactExtractionResult result, ScanContext context) {
        if (result.getClassFileCount() < Math.max(1, maxClassFiles)) {
            return true;
        }
        result.markScanTruncated();
        if (!context.classFileLimitWarningAdded) {
            result.addWarning(
                    "CLASS_FILE_LIMIT_REACHED",
                    "class 文件数量达到上限 " + Math.max(1, maxClassFiles) + "，剩余字节码未建立索引",
                    "RESOLVE_CLASSPATH",
                    null);
            context.classFileLimitWarningAdded = true;
        }
        return false;
    }

    private void warnTextLimit(ArtifactExtractionResult result, ScanContext context) {
        result.markScanTruncated();
        if (!context.textFileLimitWarningAdded) {
            result.addWarning(
                    "TEXT_FILE_LIMIT_REACHED",
                    "文本文件数量达到上限 " + Math.max(1, maxTextFiles) + "，剩余文本未扫描",
                    "MATERIALIZE_ARTIFACT",
                    null);
            context.textFileLimitWarningAdded = true;
        }
    }

    private void warnClassTruncated(ArtifactExtractionResult result, String path) {
        result.markScanTruncated();
        result.addWarning(
                "ANALYSIS_CLASS_TRUNCATED",
                "class 文件超过单文件上限 " + Math.max(1, maxClassFileBytes) + " bytes，未建立索引",
                "RESOLVE_CLASSPATH",
                path);
    }

    private String text(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private boolean shouldIncludeDependencyCode(AnalysisRequest request) {
        if (request == null || request.getAnalyzerOptions() == null) {
            return false;
        }
        // scanDependencies = 编排端派生值（analyzeDependencyCode 单独决定，与 SCA 开关独立），
        // 存在即权威；兼容只发 scanComponentVulnerabilities 原始值的旧编排端
        Object derived = request.getAnalyzerOptions().get("scanDependencies");
        if (derived != null) {
            if (derived instanceof Boolean) {
                return ((Boolean) derived).booleanValue();
            }
            return "true".equalsIgnoreCase(String.valueOf(derived));
        }
        Object raw = request.getAnalyzerOptions().get(OPTION_SCAN_COMPONENT_VULNERABILITIES);
        if (raw == null) {
            return false;
        }
        if (raw instanceof Boolean) {
            return ((Boolean) raw).booleanValue();
        }
        return "true".equalsIgnoreCase(String.valueOf(raw));
    }

    /** 解析 orchestrator 下发的组件忽略名单（黑名单前缀 + jar 主干）与解压黑名单前缀。 */
    private void applyComponentIgnoreOptions(AnalysisRequest request, ScanContext context) {
        if (request == null || request.getAnalyzerOptions() == null) {
            return;
        }
        Object blacklist = request.getAnalyzerOptions().get("unzipFileBlacklist");
        if (blacklist instanceof String && StringUtils.hasText((String) blacklist)) {
            String[] parts = ((String) blacklist).split("[,;\\r\\n]+");
            for (String part : parts) {
                if (StringUtils.hasText(part)) {
                    String prefix = part.trim().replace('\\', '/');
                    if (prefix.endsWith("/") || prefix.isEmpty()) {
                        context.componentIgnorePrefixes.add(prefix);
                    }
                }
            }
        }
        Object stems = request.getAnalyzerOptions().get("componentIgnoreJarStems");
        if (stems instanceof List) {
            for (Object item : (List<?>) stems) {
                if (item != null && StringUtils.hasText(String.valueOf(item))) {
                    context.componentIgnoreJarStems.add(String.valueOf(item).trim());
                }
            }
        }
        // 依赖白名单模式：CUSTOM 时忽略名单让位于白名单规则
        Object mode = request.getAnalyzerOptions().get("dependencyScanMode");
        if ("CUSTOM".equalsIgnoreCase(String.valueOf(mode))) {
            context.dependencyCustomMode = true;
            Object patterns = request.getAnalyzerOptions().get("dependencyCustomPatterns");
            if (patterns instanceof String && StringUtils.hasText((String) patterns)) {
                for (String rawLine : ((String) patterns).split("\\r?\\n")) {
                    String line = rawLine.trim();
                    if (!line.isEmpty() && !line.startsWith("#")) {
                        context.dependencyCustomPatterns.add(line);
                    }
                }
            }
        }
    }

    /** 依赖条目白名单匹配：任一规则命中（* 为任意字符序列，子串语义）。 */
    private boolean matchesDependencyCustomPatterns(String path, ScanContext context) {
        if (context.dependencyCustomPatterns.isEmpty()) {
            return false;
        }
        String normalized = path.trim().replace('\\', '/');
        for (String rule : context.dependencyCustomPatterns) {
            if (wildcardSubstringMatch(normalized, rule)) {
                return true;
            }
        }
        return false;
    }

    /** {@code *} → 任意字符序列；规则不含锚定（子串语义，等价首尾隐式 *）。 */
    private static boolean wildcardSubstringMatch(String text, String rule) {
        String[] parts = rule.split("\\*", -1);
        int from = 0;
        for (int i = 0; i < parts.length; i++) {
            if (parts[i].isEmpty()) {
                continue;
            }
            int idx = text.indexOf(parts[i], from);
            if (idx < 0) {
                return false;
            }
            from = idx + parts[i].length();
        }
        return true;
    }

    /** 组件忽略名单命中：目录前缀或归档文件名主干（jar/war/ear）；CUSTOM 白名单模式改为白名单不匹配判定。 */
    private boolean isIgnoredComponentPath(String path, ScanContext context) {
        if (!StringUtils.hasText(path)) {
            return false;
        }
        if (context.dependencyCustomMode) {
            // 白名单模式：依赖条目不匹配任一规则即跳过（空规则=依赖全排除）；非依赖条目不受影响
            return !matchesDependencyCustomPatterns(path, context);
        }
        if (context.componentIgnorePrefixes.isEmpty() && context.componentIgnoreJarStems.isEmpty()) {
            return false;
        }
        String normalized = path.trim().replace('\\', '/');
        while (normalized.startsWith("/")) {
            normalized = normalized.substring(1);
        }
        for (String prefix : context.componentIgnorePrefixes) {
            if (normalized.startsWith(prefix)
                    || normalized.contains("/" + prefix)
                    || normalized.contains("!/" + prefix)
                    || normalized.contains("!" + prefix)) {
                return true;
            }
        }
        return isIgnoredArchiveName(normalized, context);
    }

    /** 路径尾段归档文件名是否命中 jar 主干（{stem}.jar 精确或 {stem}-数字版本）。 */
    private boolean isIgnoredArchiveName(String normalizedPath, ScanContext context) {
        if (context.componentIgnoreJarStems.isEmpty()) {
            return false;
        }
        String head = normalizedPath.contains("!")
                ? normalizedPath.substring(0, normalizedPath.indexOf('!')) : normalizedPath;
        int slash = head.lastIndexOf('/');
        String fileName = slash >= 0 ? head.substring(slash + 1) : head;
        String lower = fileName.toLowerCase(Locale.ROOT);
        String[] extensions = {".jar", ".war", ".ear"};
        for (String stem : context.componentIgnoreJarStems) {
            String lowerStem = stem.toLowerCase(Locale.ROOT);
            for (String ext : extensions) {
                if (lower.equals(lowerStem + ext)) {
                    return true;
                }
                if (lower.startsWith(lowerStem + "-") && lower.endsWith(ext)) {
                    String middle = lower.substring(lowerStem.length() + 1, lower.length() - ext.length());
                    if (!middle.isEmpty() && Character.isDigit(middle.charAt(0))) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private boolean isDependencyPath(String path) {
        if (!StringUtils.hasText(path)) {
            return false;
        }
        String normalized = path.trim().replace('\\', '/');
        while (normalized.startsWith("/")) {
            normalized = normalized.substring(1);
        }
        for (String prefix : DEPENDENCY_PATH_PREFIXES) {
            if (normalized.startsWith(prefix)
                    || normalized.contains("/" + prefix)
                    || normalized.contains("!/" + prefix)
                    || normalized.contains("!" + prefix)) {
                return true;
            }
        }
        return false;
    }

    private List<String> splitLines(String text) {
        String[] lines = text == null ? new String[0] : text.split("\\R", -1);
        return new ArrayList<String>(Arrays.asList(lines));
    }

    private boolean isArchive(String name) {
        String normalized = name.toLowerCase(Locale.ROOT);
        return normalized.endsWith(".zip") || normalized.endsWith(".jar") || normalized.endsWith(".war");
    }

    private boolean isClassEntry(String name) {
        return name.toLowerCase(Locale.ROOT).endsWith(".class");
    }

    private boolean isTextEntry(String name) {
        String normalized = name.toLowerCase(Locale.ROOT);
        return normalized.endsWith(".java")
                || normalized.endsWith(".kt")
                || normalized.endsWith(".xml")
                || normalized.endsWith(".jsp")
                || normalized.endsWith(".jspx")
                || normalized.endsWith(".properties")
                || normalized.endsWith(".yml")
                || normalized.endsWith(".yaml")
                || normalized.endsWith(".sql");
    }

    private String toClassName(String internalName) {
        return internalName == null ? null : internalName.replace('/', '.');
    }

    private void ensureNotCancelled(CancellationSignal cancellationSignal) {
        if (cancellationSignal != null && cancellationSignal.isCancelled()) {
            throw new AnalysisCancelledException();
        }
    }

    private static final class LimitedBytes {
        private final byte[] bytes;
        private final boolean truncated;

        private LimitedBytes(byte[] bytes, boolean truncated) {
            this.bytes = bytes;
            this.truncated = truncated;
        }
    }

    private static final class ScanContext {
        private long retainedSourceBytes;
        private boolean sourceRetentionWarningAdded;
        private boolean includeDependencyCode;
        private boolean textFileLimitWarningAdded;
        private boolean classFileLimitWarningAdded;
        private boolean nestedArchiveLimitWarningAdded;
        /** 组件忽略名单目录前缀（含用户解压黑名单，orchestrator 任务冻结下发）。 */
        private final List<String> componentIgnorePrefixes = new ArrayList<String>();
        /** 组件忽略名单 jar 名主干（Maven artifactId）。 */
        private final List<String> componentIgnoreJarStems = new ArrayList<String>();
        /** 依赖白名单模式（CUSTOM=只扫匹配规则的依赖条目）。 */
        private boolean dependencyCustomMode;
        /** CUSTOM 白名单规则（每行一条，* 为任意字符序列通配）。 */
        private final List<String> dependencyCustomPatterns = new ArrayList<String>();
    }
}
