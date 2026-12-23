package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.controller.FileUploadController;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveEntryUtils;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveReadHandle;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveResolver;
import lombok.Getter;
import lombok.extern.slf4j.Slf4j;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BiConsumer;
import java.util.function.Predicate;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import static com.codeaudit.code_audit_backend.utils.archive.ZipEntryCharsets.ZIP_ENTRY_NAMES;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveZips;

/**
 * 批量 AI 审计期间复用同一 ZIP 与类级反编译/解析缓存，避免每条漏洞重复打开 jar 并反编译相同类。
 */
@Slf4j
public class ProjectArchiveSession implements AutoCloseable {

    private static final int MAX_CLASS_ENTRY_BYTES = 256 * 1024 * 1024;
    /** XML / 文本资源补码单文件上限。 */
    private static final int MAX_TEXT_RESOURCE_BYTES = 512 * 1024;
    /** Go 源文件直接交给 AI 复核时的单文件上限。 */
    private static final int MAX_GO_SOURCE_BYTES = 8 * 1024 * 1024;
    private static final Pattern GO_FUNCTION_DECLARATION = Pattern.compile(
            "(?m)^[\\t ]*func[\\t ]+(?:(\\([^\\r\\n]*\\))[\\t ]*)?"
                    + "([A-Za-z_][A-Za-z0-9_]*)(?:\\[[^\\r\\n]*\\])?[\\t ]*\\(");

    @Getter
    private final String fileUuid;
    private final ArchiveReadHandle archiveHandle;
    private final ZipFile zipFile;
    private final CodeParser parser;
    private final Object zipLock = new Object();
    private final ConcurrentHashMap<String, ClassParseCache> classCache = new ConcurrentHashMap<>();
    /** Go 源文件函数声明缓存(entryPath → 声明列表),消除补码多轮的逐条目全文扫描(对齐 classCache 思路)。 */
    private final ConcurrentHashMap<String, List<GoFunctionDecl>> goDeclCache = new ConcurrentHashMap<>();
    /** 加载失败的类，避免 ConcurrentHashMap 不能存 null 导致重复 IO */
    private final java.util.Set<String> failedClasses = ConcurrentHashMap.newKeySet();
    /** 首次查找依赖类时缓存外层归档中的嵌套 JAR/WAR 名称。 */
    private List<String> nestedArchiveEntryNames;
    /**
     * TODO-121 S1：类 simple name → 归档条目路径索引（懒构建一次）。
     * 模型猜错包路径导致精确 FQN/文件路径未命中时，按类名 basename 模糊回退用。
     */
    private volatile Map<String, List<String>> classBasenameIndex;
    private String boundArtifactRef;
    @Getter
    private Long boundProjectId;
    @Getter
    private Long boundSnapshotId;
    @Getter
    private String boundFactsDigest;
    @Getter
    private String boundInventoryVersion;
    @Getter
    private String boundExtractorVersion;
    private ArchiveSourceIdentity sourceIdentity;
    private volatile boolean closed;
    private volatile List<com.codeaudit.code_audit_backend.audit.ai.evidence.SourceMethodBoundary> methodBoundaries = java.util.Collections.emptyList();

    private ProjectArchiveSession(String fileUuid, ArchiveReadHandle archiveHandle, ZipFile zipFile, CodeParser parser) {
        this.fileUuid = fileUuid;
        this.archiveHandle = archiveHandle;
        this.zipFile = zipFile;
        this.parser = parser;
    }

    /**
     * 打开项目代码包会话；无法解析为 ZIP/JAR 容器时返回仅含 fileUuid 的不可用会话。
     */
    public static ProjectArchiveSession open(String uploadFilePath, String fileUuid, CodeParser parser) {
        if (fileUuid == null || fileUuid.trim().isEmpty()) {
            return new ProjectArchiveSession(fileUuid, null, null, parser != null ? parser : new DefaultCodeParser());
        }
        Path resolvedPath = resolveArtifactPath(uploadFilePath, fileUuid);
        if (resolvedPath == null || !Files.isRegularFile(resolvedPath)) {
            return new ProjectArchiveSession(fileUuid, null, null, parser != null ? parser : new DefaultCodeParser());
        }
        CodeParser effectiveParser = parser != null ? parser : new DefaultCodeParser();
        ArchiveReadHandle openedHandle = null;
        try {
            ArchiveSourceIdentity.FileState original = null;
            try {
                original = ArchiveSourceIdentity.captureFile(resolvedPath);
            } catch (IOException ignored) {
            }
            ArchiveReadHandle handle = ArchiveResolver.resolveForRead(resolvedPath);
            openedHandle = handle;
            ArchiveSourceIdentity identity = null;
            try {
                identity = ArchiveSourceIdentity.capture(handle, original);
            } catch (IOException ignored) {
            }
            ZipFile zip = ArchiveZips.open(handle.getEffectivePath().toFile());
            log.info("ProjectArchiveSession 已打开 fileUuid={} path={}", fileUuid, handle.getEffectivePath());
            ProjectArchiveSession session = new ProjectArchiveSession(fileUuid, handle, zip, effectiveParser);
            session.sourceIdentity = identity;
            return session;
        } catch (Exception e) {
            if (openedHandle != null) {
                try { openedHandle.close(); } catch (IOException ignored) { }
            }
            log.warn("ProjectArchiveSession 打开失败 fileUuid={}: {}", fileUuid, e.getMessage());
            return new ProjectArchiveSession(fileUuid, null, null, effectiveParser);
        }
    }

    public static ProjectArchiveSession openSnapshot(
            com.codeaudit.code_audit_backend.audit.ai.evidence.AuditRunContext context, CodeParser parser)
            throws IOException {
        return openSnapshot(context, parser, java.util.Collections.emptyList());
    }

    public static ProjectArchiveSession openSnapshot(
            com.codeaudit.code_audit_backend.audit.ai.evidence.AuditRunContext context, CodeParser parser,
            List<com.codeaudit.code_audit_backend.audit.ai.evidence.SourceMethodBoundary> boundaries) throws IOException {
        context.fingerprint();
        Path path = Paths.get(context.getArtifactRef()).toAbsolutePath().normalize();
        if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, java.nio.file.LinkOption.NOFOLLOW_LINKS)
                || Files.size(path) > 256L * 1024 * 1024) {
            throw new IOException("SNAPSHOT_INTEGRITY_ERROR");
        }
        java.security.MessageDigest digest;
        try {
            digest = java.security.MessageDigest.getInstance("SHA-256");
        } catch (java.security.NoSuchAlgorithmException exception) {
            throw new IllegalStateException(exception);
        }
        try (InputStream input = Files.newInputStream(path, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
            byte[] buffer = new byte[8192];
            int count;
            long total = 0;
            while ((count = input.read(buffer)) != -1) {
                total += count;
                if (total > 256L * 1024 * 1024) {
                    throw new IOException("SNAPSHOT_SIZE_LIMIT");
                }
                digest.update(buffer, 0, count);
            }
        }
        StringBuilder hex = new StringBuilder();
        for (byte value : digest.digest()) {
            hex.append(String.format(Locale.ROOT, "%02x", value & 0xff));
        }
        if (!hex.toString().equals(context.getArtifactSha256())) {
            throw new IOException("SNAPSHOT_INTEGRITY_ERROR");
        }
        ProjectArchiveSession session = open(path.getParent().toString(), path.getFileName().toString(), parser);
        if (!session.isZipReady()) {
            session.close();
            throw new IOException("SNAPSHOT_ARCHIVE_UNAVAILABLE");
        }
        try {
            ArchiveSourceIdentity identity = session.verifySourceIdentity();
            if (!path.toString().equals(identity.getArtifactRef())
                    || !context.getArtifactSha256().equals(identity.getArtifactSha256())) {
                throw new IOException("SNAPSHOT_INTEGRITY_ERROR");
            }
        } catch (IOException exception) {
            session.close();
            throw exception;
        }
        session.boundArtifactRef = context.getArtifactRef();
        session.boundProjectId = context.getProjectId();
        session.boundSnapshotId = context.getSnapshotId();
        session.boundFactsDigest = context.getFactsDigest();
        session.boundInventoryVersion = context.getInventoryVersion();
        session.boundExtractorVersion = context.getExtractorVersion();
        session.methodBoundaries = java.util.Collections.unmodifiableList(new java.util.ArrayList<>(boundaries));
        return session;
    }

    /** 会话上可累积的方法边界事实上限（与 SourceMethodBoundary.fromFacts 的单批上限一致）。 */
    static final int MAX_ATTACHED_METHOD_BOUNDARIES = 50000;

    /**
     * 追加方法边界事实（worker-boundary/2）。审计单元链路经 {@link #openSnapshot} 带快照边界；
     * 缺陷审计用的普通归档会话不带，PHP / Python / JS 等非 Java 帧因此拿不到「完整方法」回执——
     * {@code SourceMethodResolver} 对非 Java 文件只认边界事实，没有就回 METHOD_BOUNDARY_FACTS_MISSING，
     * 帧恒为「取码范围 WINDOW、完整方法交付 false」，编排器随之恒判 CODE_EXTENT_UNPROVEN。
     * 调用方从 finding 的调用图包络（{@code workerGraph.nodes[].sourceBoundary}）取出事实后挂到会话上，
     * 后续 {@link #readEntryMethod} 一并参与匹配。每条事实在使用时仍按源文件 sha256 校验：
     * 陈旧或对不上的事实会被拒绝，不会被当成完整方法交付。累积超上限后忽略新事实（只影响能否拿到回执，
     * 不影响正确性：拿不到就照旧按窗口取码）。
     */
    public synchronized void attachMethodBoundaries(
            List<com.codeaudit.code_audit_backend.audit.ai.evidence.SourceMethodBoundary> extra) {
        if (extra == null || extra.isEmpty()) {
            return;
        }
        java.util.Set<com.codeaudit.code_audit_backend.audit.ai.evidence.SourceMethodBoundary> merged =
                new java.util.LinkedHashSet<com.codeaudit.code_audit_backend.audit.ai.evidence.SourceMethodBoundary>(
                        methodBoundaries);
        for (com.codeaudit.code_audit_backend.audit.ai.evidence.SourceMethodBoundary boundary : extra) {
            if (boundary == null || merged.size() >= MAX_ATTACHED_METHOD_BOUNDARIES) {
                continue;
            }
            merged.add(boundary);
        }
        methodBoundaries = java.util.Collections.unmodifiableList(
                new java.util.ArrayList<>(merged));
    }

    /** 当前会话可见的方法边界事实（快照边界 + 追加的边界），只读。 */
    public synchronized List<com.codeaudit.code_audit_backend.audit.ai.evidence.SourceMethodBoundary> getMethodBoundaries() {
        return methodBoundaries;
    }

    /**
     * ProjectConfig 历史数据有时只保存 UUID，不带上传文件扩展名；显示调用栈接口会按实际上传制品解析，
     * AI 审计也必须使用同一实际文件。
     */
    private static Path resolveArtifactPath(String uploadFilePath, String fileUuid) {
        Path exact = Paths.get(uploadFilePath, fileUuid);
        if (Files.isRegularFile(exact)) {
            return exact;
        }
        Path root = Paths.get(uploadFilePath);
        if (!Files.isDirectory(root)) {
            return null;
        }
        final String prefix = fileUuid.endsWith(".") ? fileUuid : fileUuid + ".";
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(root)) {
            for (Path candidate : stream) {
                if (Files.isRegularFile(candidate)
                        && candidate.getFileName().toString().startsWith(prefix)) {
                    return candidate;
                }
            }
        } catch (Exception ignored) {
            // 打开阶段统一回退为不可用会话，由调用方处理缺少代码包。
        }
        return null;
    }

    /** 归档 zip 条目枚举（受 zipLock 串行化；预加载 Service 查找用——backend 包 patrol 消费）。 */
    public java.util.Enumeration<? extends java.util.zip.ZipEntry> zipEntries() {
        if (zipFile == null) {
            return java.util.Collections.emptyEnumeration();
        }
        synchronized (zipLock) {
            return zipFile.entries();
        }
    }

    public boolean isZipReady() {
        return zipFile != null;
    }

    public ArchiveSourceIdentity verifySourceIdentity() throws IOException {
        if (closed || sourceIdentity == null || zipFile == null) throw new IOException("ARCHIVE_SOURCE_UNBOUND");
        sourceIdentity.verify();
        return sourceIdentity;
    }

    /**
     * 判断 hint 是否像类 FQN（无方法、无 JNI 描述符）。
     * 例：{@code com.xq.tmall.util.OrderUtil}；可带可选 {@code .java} 后缀。
     */
    public static boolean looksLikeClassFqnHint(String hint) {
        if (hint == null) {
            return false;
        }
        String h = hint.trim();
        if (h.isEmpty() || looksLikeXmlResourceHint(h)) {
            return false;
        }
        if (h.indexOf('(') >= 0) {
            return false;
        }
        if (h.indexOf('/') >= 0 || h.indexOf('\\') >= 0) {
            return false;
        }
        if (h.toLowerCase(Locale.ROOT).endsWith(".java")) {
            h = h.substring(0, h.length() - 5);
        }
        return h.matches("[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_$]*)+");
    }

    public static String normalizeClassFqnHint(String hint) {
        if (hint == null) {
            return null;
        }
        String h = hint.trim();
        if (h.toLowerCase(Locale.ROOT).endsWith(".java")) {
            h = h.substring(0, h.length() - 5);
        }
        return h;
    }

    /**
     * 按类 FQN 回传完整源码（.java）或反编译结果（.class）。
     * 用于模型只点名类、未给具体 JNI 方法的补码请求。
     */
    public TextResourceResult loadClassSource(String classHint) {
        if (!isZipReady() || !looksLikeClassFqnHint(classHint)) {
            return null;
        }
        String classFqn = normalizeClassFqnHint(classHint);
        synchronized (zipLock) {
            try {
                String classRelPath = classFqn.replace('.', '/');
                ArchiveClassContent classContent = loadTopLevelClassContent(classRelPath);
                if (classContent == null) {
                    String enclosing = enclosingTopLevelClassRelPath(classRelPath);
                    if (enclosing != null) {
                        classContent = loadTopLevelClassContent(enclosing);
                    }
                }
                if (classContent == null) {
                    classContent = loadNestedArchiveClassContent(classRelPath);
                }
                if (classContent == null) {
                    String enclosing = enclosingTopLevelClassRelPath(classRelPath);
                    if (enclosing != null) {
                        classContent = loadNestedArchiveClassContent(enclosing);
                    }
                }
                if (classContent == null) {
                    return null;
                }
                String fullCode = classContent.javaSource
                        ? new String(classContent.bytes, StandardCharsets.UTF_8)
                        : FileUploadController.decompileClassFile(
                                classContent.bytes,
                                classContent.entryName,
                                classContent.companionClasses);
                if (fullCode == null || fullCode.trim().isEmpty()) {
                    return null;
                }
                String entryPath = classContent.entryName != null
                        ? ArchiveEntryUtils.normalizeEntryPath(classContent.entryName)
                        : classFqn.replace('.', '/') + (classContent.javaSource ? ".java" : ".class");
                return new TextResourceResult(entryPath, fullCode);
            } catch (Exception e) {
                log.warn("读取类源码失败 classHint={} fileUuid={}: {}", classHint, fileUuid, e.getMessage());
                return null;
            }
        }
    }

    /**
     * TODO-121 S1：按类名 basename 模糊检索归档条目。
     * 精确 FQN/文件路径未命中后调用（模型猜错包路径的纠正回退）：返回文件名为
     * {@code <simpleName>.java/.class} 的条目路径（.java 优先，其余按索引序），最多 maxHits 条；
     * 会话不可用或无命中返回空表。
     */
    public List<String> fuzzyFindClassSourceEntries(String simpleName, int maxHits) {
        if (!isZipReady() || simpleName == null || simpleName.trim().isEmpty() || maxHits <= 0) {
            return Collections.emptyList();
        }
        List<String> hits = classBasenameIndex().get(simpleName.trim());
        if ((hits == null || hits.isEmpty()) && simpleName.indexOf('$') >= 0) {
            // G19（2026-11-07）：嵌套类点名回退——Outer$Inner 无独立源码文件（栖身 Outer.java），
            // basename 索引天然查不到；回退按外层类名查顶层文件（P119 HostReactor$UpdateTask
            // 补码失败致 SQLi 复核滞留的根因）。整类源码回传后模型可自行定位内部类。
            String outer = simpleName.trim();
            int depth = 0;
            while (outer.indexOf('$') >= 0 && depth < 4) {
                outer = outer.substring(0, outer.indexOf('$'));
                hits = classBasenameIndex().get(outer);
                depth++;
            }
        }
        if (hits == null || hits.isEmpty()) {
            return Collections.emptyList();
        }
        List<String> javaFirst = new ArrayList<>(hits.size());
        for (String p : hits) {
            if (p.endsWith(".java")) {
                javaFirst.add(p);
            }
        }
        for (String p : hits) {
            if (!p.endsWith(".java")) {
                javaFirst.add(p);
            }
        }
        return javaFirst.size() <= maxHits ? javaFirst : new ArrayList<>(javaFirst.subList(0, maxHits));
    }

    /**
     * TODO-121 S1：按条目路径读取整类源码（.java 直读；.class 复用既有顶层类反编译管线）。
     */
    public TextResourceResult loadClassSourceByEntry(String entryName) {
        if (!isZipReady() || entryName == null || entryName.trim().isEmpty()) {
            return null;
        }
        synchronized (zipLock) {
            try {
                String normalized = ArchiveEntryUtils.normalizeEntryPath(entryName.trim());
                ZipEntry entry = zipFile.getEntry(normalized);
                if (entry == null || entry.isDirectory()) {
                    return null;
                }
                if (normalized.endsWith(".java")
                        // 2026-11-14 其他语言覆盖分析：.cs/.php 类名模糊命中后的整类读取
                        //（basename 索引已收录，读取面此前只认 .java → fuzzy 命中仍取不到码）
                        || normalized.endsWith(".cs") || normalized.endsWith(".php")) {
                    try (InputStream in = zipFile.getInputStream(entry)) {
                        byte[] bytes = readEntryBytes(in, MAX_TEXT_RESOURCE_BYTES);
                        String content = new String(bytes, StandardCharsets.UTF_8);
                        if (content.trim().isEmpty()) {
                            return null;
                        }
                        return new TextResourceResult(normalized, content);
                    }
                }
                String classRelPath = normalized.endsWith(".class")
                        ? normalized.substring(0, normalized.length() - ".class".length())
                        : normalized;
                ArchiveClassContent classContent = loadTopLevelClassContent(classRelPath);
                if (classContent == null) {
                    return null;
                }
                String fullCode = classContent.javaSource
                        ? new String(classContent.bytes, StandardCharsets.UTF_8)
                        : FileUploadController.decompileClassFile(
                                classContent.bytes, classContent.entryName, classContent.companionClasses);
                if (fullCode == null || fullCode.trim().isEmpty()) {
                    return null;
                }
                String entryPath = classContent.entryName != null
                        ? ArchiveEntryUtils.normalizeEntryPath(classContent.entryName)
                        : normalized;
                return new TextResourceResult(entryPath, fullCode);
            } catch (Exception e) {
                log.warn("按条目读取类源码失败 entry={} fileUuid={}: {}", entryName, fileUuid, e.getMessage());
                return null;
            }
        }
    }

    /** 知识证据指纹：条目原始字节的前 512KB 参与 SHA-256（知识条目 fileHash 的口径）。 */
    public static final int EVIDENCE_FINGERPRINT_MAX_BYTES = 512 * 1024;

    /**
     * 项目知识证据定位（只定位、不反编译、不加载伴生类）：单个类 FQN 的便捷入口，
     * 语义见 {@link #locateClassSources(Collection)}。
     *
     * @return 定位结果；会话不可用、hint 不像类 FQN 或制品内未找到时返回 null
     */
    public LocatedClass locateClassSource(String classHint) {
        if (!isZipReady() || !looksLikeClassFqnHint(classHint)) {
            return null;
        }
        String classFqn = normalizeClassFqnHint(classHint);
        Map<String, LocatedClass> located = locateClassSources(Collections.singletonList(classFqn));
        return located.get(classFqn);
    }

    /**
     * 项目知识证据批量定位：按类 FQN（可带 .java 后缀；内部类回退外层类）在顶层条目与
     * 内嵌 jar / war 中查找 .class / .java 条目，返回可重定位的条目写法与内容指纹。
     * 顶层未命中的类合并为一次内嵌归档遍历，避免逐类重复解压全部依赖 jar。
     *
     * @return 类 FQN → 定位结果；只含找到的类。会话不可用时返回空表
     */
    public Map<String, LocatedClass> locateClassSources(Collection<String> classHints) {
        Map<String, LocatedClass> located = new HashMap<>();
        if (!isZipReady() || classHints == null || classHints.isEmpty()) {
            return located;
        }
        synchronized (zipLock) {
            try {
                List<ClassWish> wishes = new ArrayList<>();
                for (String hint : classHints) {
                    if (!looksLikeClassFqnHint(hint)) {
                        continue;
                    }
                    String classFqn = normalizeClassFqnHint(hint);
                    if (located.containsKey(classFqn)) {
                        continue;
                    }
                    located.put(classFqn, null);
                    String classRelPath = classFqn.replace('.', '/');
                    LocatedClass topLevel = locateTopLevelClass(classRelPath);
                    String enclosing = enclosingTopLevelClassRelPath(classRelPath);
                    if (topLevel == null && enclosing != null) {
                        topLevel = locateTopLevelClass(enclosing);
                    }
                    if (topLevel != null) {
                        located.put(classFqn, topLevel);
                    } else {
                        wishes.add(new ClassWish(classFqn, classRelPath, false));
                        if (enclosing != null) {
                            wishes.add(new ClassWish(classFqn, enclosing, true));
                        }
                    }
                }
                locateClassSourcesInNestedArchives(located, wishes);
                located.values().removeIf(java.util.Objects::isNull);
                return located;
            } catch (Exception e) {
                log.warn("定位类条目失败 fileUuid={}: {}", fileUuid, e.getMessage());
                located.values().removeIf(java.util.Objects::isNull);
                return located;
            }
        }
    }

    private LocatedClass locateTopLevelClass(String classRelPath) throws IOException {
        ZipEntry classEntry = ArchiveEntryUtils.findZipEntry(zipFile, classRelPath + ".class");
        boolean javaSource = false;
        if (classEntry == null) {
            classEntry = ArchiveEntryUtils.findZipEntry(zipFile, classRelPath + ".java");
            javaSource = classEntry != null;
        }
        if (classEntry == null) {
            return null;
        }
        try (InputStream inputStream = zipFile.getInputStream(classEntry)) {
            return new LocatedClass(
                    ArchiveEntryUtils.normalizeEntryPath(classEntry.getName()),
                    false,
                    javaSource,
                    sha256Prefix(inputStream));
        }
    }

    private void locateClassSourcesInNestedArchives(
            Map<String, LocatedClass> located, List<ClassWish> wishes) {
        Map<String, List<ClassWish>> wishesBySimpleName = new HashMap<>();
        for (ClassWish wish : wishes) {
            wishesBySimpleName.computeIfAbsent(wish.simpleName(), k -> new ArrayList<>(2)).add(wish);
        }
        Map<String, NestedHit> best = new HashMap<>();
        for (String nestedArchiveName : getNestedArchiveEntryNames()) {
            ZipEntry nestedArchiveEntry = zipFile.getEntry(nestedArchiveName);
            if (nestedArchiveEntry == null) {
                continue;
            }
            try (InputStream nestedInput = zipFile.getInputStream(nestedArchiveEntry);
                 ZipInputStream zis = new ZipInputStream(nestedInput, ZIP_ENTRY_NAMES)) {
                ZipEntry entry;
                while ((entry = zis.getNextEntry()) != null) {
                    if (entry.isDirectory()) {
                        zis.closeEntry();
                        continue;
                    }
                    String name = ArchiveEntryUtils.normalizeEntryPath(entry.getName());
                    String key = classRelPathOfEntry(name);
                    if (key != null) {
                        int slash = key.lastIndexOf('/');
                        List<ClassWish> candidates = wishesBySimpleName.get(key.substring(slash + 1));
                        if (candidates != null) {
                            for (ClassWish wish : candidates) {
                                if (key.equals(wish.relPath) || key.endsWith("/" + wish.relPath)) {
                                    recordNestedHit(best, wish, nestedArchiveName, name, zis);
                                }
                            }
                        }
                    }
                    zis.closeEntry();
                }
            } catch (Exception e) {
                log.debug("跳过无法读取的依赖归档 fileUuid={} archive={}: {}",
                        fileUuid, nestedArchiveName, e.getMessage());
            }
            if (best.size() >= located.size()) {
                break;
            }
        }
        for (Map.Entry<String, NestedHit> hit : best.entrySet()) {
            located.put(hit.getKey(), hit.getValue().toLocatedClass());
        }
    }

    private static void recordNestedHit(
            Map<String, NestedHit> best, ClassWish wish, String archiveName, String entryName, ZipInputStream zis)
            throws IOException {
        NestedHit existing = best.get(wish.hint);
        // 同一类的多个候选：自身类优先于内部类回退的外层类，.class 优先于 .java，条目名短者优先
        //（与调用图补码 loadNestedArchiveClassContent 的择优口径一致）。
        int rank = (wish.fallback ? 2 : 0) + (entryName.endsWith(".java") ? 1 : 0);
        if (existing != null
                && (existing.rank < rank
                || (existing.rank == rank && existing.entryName.length() <= entryName.length()))) {
            return;
        }
        // 只读条目前 512KB 参与指纹，其余字节由 closeEntry 丢弃，大条目不会触发读取上限。
        best.put(wish.hint, new NestedHit(archiveName, entryName, sha256Prefix(zis), rank));
    }

    private static String classRelPathOfEntry(String entryName) {
        if (entryName.endsWith(".class")) {
            return entryName.substring(0, entryName.length() - ".class".length());
        }
        if (entryName.endsWith(".java")) {
            return entryName.substring(0, entryName.length() - ".java".length());
        }
        return null;
    }

    /**
     * 按条目写法重算内容指纹（知识条目失效判定用）：参数为 {@link LocatedClass#getSourceFile()} 的写法，
     * 即顶层相对路径，或 {@code <归档条目>!<内嵌条目>}。条目不存在或会话不可用返回 null。
     */
    public String entryFingerprint(String entryLocator) {
        if (!isZipReady() || entryLocator == null || entryLocator.trim().isEmpty()) {
            return null;
        }
        synchronized (zipLock) {
            try {
                String locator = ArchiveEntryUtils.normalizeEntryPath(entryLocator.trim());
                int bang = locator.indexOf('!');
                ZipEntry entry = ArchiveEntryUtils.findZipEntry(
                        zipFile, bang < 0 ? locator : locator.substring(0, bang));
                if (entry == null) {
                    return null;
                }
                if (bang < 0) {
                    try (InputStream inputStream = zipFile.getInputStream(entry)) {
                        return sha256Prefix(inputStream);
                    }
                }
                String innerName = ArchiveEntryUtils.normalizeEntryPath(locator.substring(bang + 1));
                if (innerName.isEmpty()) {
                    return null;
                }
                try (InputStream nestedInput = zipFile.getInputStream(entry);
                     ZipInputStream zis = new ZipInputStream(nestedInput, ZIP_ENTRY_NAMES)) {
                    ZipEntry nested;
                    while ((nested = zis.getNextEntry()) != null) {
                        if (!nested.isDirectory()
                                && ArchiveEntryUtils.normalizeEntryPath(nested.getName()).equals(innerName)) {
                            return sha256Prefix(zis);
                        }
                        zis.closeEntry();
                    }
                }
                return null;
            } catch (Exception e) {
                log.debug("计算条目指纹失败 entry={} fileUuid={}: {}", entryLocator, fileUuid, e.getMessage());
                return null;
            }
        }
    }

    private static String sha256Prefix(InputStream inputStream) throws IOException {
        java.security.MessageDigest digest = newSha256Digest();
        byte[] buffer = new byte[8192];
        int remaining = EVIDENCE_FINGERPRINT_MAX_BYTES;
        int read;
        while (remaining > 0
                && (read = inputStream.read(buffer, 0, Math.min(buffer.length, remaining))) != -1) {
            digest.update(buffer, 0, read);
            remaining -= read;
        }
        return toHex(digest.digest());
    }

    private static java.security.MessageDigest newSha256Digest() {
        try {
            return java.security.MessageDigest.getInstance("SHA-256");
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String toHex(byte[] bytes) {
        StringBuilder hex = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            hex.append(String.format(Locale.ROOT, "%02x", value & 0xff));
        }
        return hex.toString();
    }

    /** 类条目定位需求：自身类路径，或内部类回退到的外层类路径。 */
    private static final class ClassWish {
        final String hint;
        final String relPath;
        final boolean fallback;

        ClassWish(String hint, String relPath, boolean fallback) {
            this.hint = hint;
            this.relPath = relPath;
            this.fallback = fallback;
        }

        String simpleName() {
            return relPath.substring(relPath.lastIndexOf('/') + 1);
        }
    }

    private static final class NestedHit {
        final String archiveEntryName;
        final String entryName;
        final String sha256;
        final int rank;

        NestedHit(String archiveEntryName, String entryName, String sha256, int rank) {
            this.archiveEntryName = archiveEntryName;
            this.entryName = entryName;
            this.sha256 = sha256;
            this.rank = rank;
        }

        LocatedClass toLocatedClass() {
            return new LocatedClass(
                    ArchiveEntryUtils.normalizeEntryPath(archiveEntryName) + "!" + entryName,
                    true,
                    entryName.endsWith(".java"),
                    sha256);
        }
    }

    /** 类在制品内的位置与内容指纹（只定位不反编译）。 */
    public static final class LocatedClass {
        private final String sourceFile;
        private final boolean nestedArchive;
        private final boolean javaSource;
        private final String sha256;

        LocatedClass(String sourceFile, boolean nestedArchive, boolean javaSource, String sha256) {
            this.sourceFile = sourceFile;
            this.nestedArchive = nestedArchive;
            this.javaSource = javaSource;
            this.sha256 = sha256;
        }

        /** 可重定位写法：顶层归档相对路径，或 {@code <归档相对路径>!<条目路径>}（内嵌 jar / war 内）。 */
        public String getSourceFile() {
            return sourceFile;
        }

        public boolean isNestedArchive() {
            return nestedArchive;
        }

        public boolean isJavaSource() {
            return javaSource;
        }

        /** 条目原始字节前 512KB 的 SHA-256。 */
        public String getSha256() {
            return sha256;
        }
    }

    /** TODO-123：源码类文本条目扩展名（调用点 grep 的扫描面）。 */
    private static final java.util.Set<String> SOURCE_TEXT_EXTENSIONS = new java.util.HashSet<>(java.util.Arrays.asList(
            "java", "kt", "scala", "php", "js", "mjs", "cjs", "ts", "jsx", "tsx",
            "go", "py", "cs", "rb", "vue"));

    private static boolean isSourceTextEntry(String entryName) {
        if (entryName == null) {
            return false;
        }
        String n = entryName;
        int dot = n.lastIndexOf('.');
        if (dot < 0 || dot == n.length() - 1) {
            return false;
        }
        return SOURCE_TEXT_EXTENSIONS.contains(n.substring(dot + 1).toLowerCase(Locale.ROOT));
    }

    /**
     * TODO-227 / W2（INV-P7）：配置类文本条目——yml / yaml / properties / xml。归档检索此前只扫
     * 源码类条目，巡检 Agent 查不到制品内的配置（如拦截器区域模式的实际取值），只能凭源码
     * 注释推断。是否纳入检索面由 {@link #configDiscoveryEnabled} 控制。
     */
    private static final java.util.Set<String> CONFIG_TEXT_EXTENSIONS = new java.util.HashSet<>(
            java.util.Arrays.asList("yml", "yaml", "properties", "xml"));

    /**
     * 配置可发现开关（进程级，对应 {@code ai.audit.entry-patrol.config-discovery-enabled}，默认 false）：
     * 为 true 时 {@link #listSearchableTextEntryPaths} 与带 {@code includeConfig=true} 的检索
     * 把配置条目纳入扫描面。{@link #grepSourceLines(String, int)}、{@link #countSourceTextEntries()}
     * 与 {@link #listSourceTextEntryPaths(int)} 恒为源码口径（调用点核查不变）。
     */
    private static volatile boolean configDiscoveryEnabled = false;

    public static void setConfigDiscoveryEnabled(boolean enabled) {
        configDiscoveryEnabled = enabled;
    }

    public static boolean isConfigDiscoveryEnabled() {
        return configDiscoveryEnabled;
    }

    static boolean isConfigTextEntry(String entryName) {
        if (entryName == null) {
            return false;
        }
        int dot = entryName.lastIndexOf('.');
        if (dot < 0 || dot == entryName.length() - 1) {
            return false;
        }
        return CONFIG_TEXT_EXTENSIONS.contains(entryName.substring(dot + 1).toLowerCase(Locale.ROOT));
    }

    /** 检索面判定：源码类条目恒纳入；配置类条目仅在开关开启且调用方声明纳入时纳入。 */
    private static boolean inSearchScope(String entryName, boolean includeConfig) {
        return isSourceTextEntry(entryName)
                || (includeConfig && configDiscoveryEnabled && isConfigTextEntry(entryName));
    }

    /** TODO-123：源码类文本条目总数（verify_no_callers 覆盖统计）。 */
    public int countSourceTextEntries() {
        if (!isZipReady()) {
            return 0;
        }
        synchronized (zipLock) {
            int count = 0;
            Enumeration<? extends ZipEntry> en = zipFile.entries();
            while (en.hasMoreElements()) {
                ZipEntry ze = en.nextElement();
                if (!ze.isDirectory() && isSourceTextEntry(ze.getName())) {
                    count++;
                }
            }
            return count;
        }
    }

    /** TODO-123：源码类文本条目路径清单（覆盖统计/模块清单用，上限 maxPaths）。 */
    public List<String> listSourceTextEntryPaths(int maxPaths) {
        if (!isZipReady() || maxPaths <= 0) {
            return Collections.emptyList();
        }
        synchronized (zipLock) {
            List<String> paths = new ArrayList<>();
            Enumeration<? extends ZipEntry> en = zipFile.entries();
            while (en.hasMoreElements() && paths.size() < maxPaths) {
                ZipEntry ze = en.nextElement();
                String n = ze.getName();
                if (!ze.isDirectory() && isSourceTextEntry(n)) {
                    paths.add(ArchiveEntryUtils.normalizeEntryPath(n));
                }
            }
            return paths;
        }
    }

    /**
     * 按条目流式读取归档内容（只读）：对 pathFilter 命中的非目录条目，以条目输入流回调 consumer，
     * 条目名为 {@link ArchiveEntryUtils#normalizeEntryPath} 归一后的路径。供代码规模统计这类
     * 只需顺序读取条目的轻量用途，调用方不必关心制品定位与归档格式。
     *
     * @return 归档是否可用；不可用（会话未就绪）时没有回调
     */
    public boolean forEachEntry(Predicate<String> pathFilter, BiConsumer<String, InputStream> consumer)
            throws IOException {
        if (!isZipReady() || pathFilter == null || consumer == null) {
            return false;
        }
        synchronized (zipLock) {
            Enumeration<? extends ZipEntry> en = zipFile.entries();
            while (en.hasMoreElements()) {
                ZipEntry ze = en.nextElement();
                String name = ArchiveEntryUtils.normalizeEntryPath(ze.getName());
                if (ze.isDirectory() || !pathFilter.test(name)) {
                    continue;
                }
                try (InputStream in = zipFile.getInputStream(ze)) {
                    if (in != null) {
                        consumer.accept(name, in);
                    }
                }
            }
        }
        return true;
    }

    /**
     * TODO-227 / W2：检索面条目路径清单（{@code discover_source} 的清单来源）——源码类条目，
     * 配置可发现开关开启时并入配置类条目；上限 maxPaths。
     */
    public List<String> listSearchableTextEntryPaths(int maxPaths) {
        if (!isZipReady() || maxPaths <= 0) {
            return Collections.emptyList();
        }
        synchronized (zipLock) {
            List<String> paths = new ArrayList<>();
            Enumeration<? extends ZipEntry> en = zipFile.entries();
            while (en.hasMoreElements() && paths.size() < maxPaths) {
                ZipEntry ze = en.nextElement();
                String n = ze.getName();
                if (!ze.isDirectory() && inSearchScope(n, true)) {
                    paths.add(ArchiveEntryUtils.normalizeEntryPath(n));
                }
            }
            return paths;
        }
    }

    /**
     * G16（2026-11-06 残行总结 §2.4）：配置文件条目清单——供审计 prompt 部署态判定主动注入；
     * 模型可按清单点名补码取全文。TODO-227 / W2 起不限文件名前缀：全部 yml / yaml / properties
     * 与 pom.xml、web.xml（此前只认 application/bootstrap/config 前缀，自定义命名的配置被漏掉）。
     */
    public List<String> listConfigEntryPaths(int maxPaths) {
        if (!isZipReady() || maxPaths <= 0) {
            return Collections.emptyList();
        }
        synchronized (zipLock) {
            List<String> paths = new ArrayList<>();
            Enumeration<? extends ZipEntry> en = zipFile.entries();
            while (en.hasMoreElements() && paths.size() < maxPaths) {
                ZipEntry ze = en.nextElement();
                String n = ze.getName();
                if (ze.isDirectory()) {
                    continue;
                }
                String lower = ArchiveEntryUtils.normalizeEntryPath(n).toLowerCase(Locale.ROOT);
                String base = lower.substring(lower.lastIndexOf('/') + 1);
                if (lower.endsWith(".yml") || lower.endsWith(".yaml") || lower.endsWith(".properties")
                        || "pom.xml".equals(base) || "web.xml".equals(base)) {
                    paths.add(ArchiveEntryUtils.normalizeEntryPath(n));
                }
            }
            return paths;
        }
    }

    /**
     * TODO-123：全制品文本行检索（调用点权威核查）——返回包含 token 的行（区分大小写）。
     * 只扫源码类文本条目，超大条目跳过；上限 maxHits 条，行内容截断 240 字符。
     */
    public List<GrepHit> grepSourceLines(String token, int maxHits) {
        return grepSourceLines(token, maxHits, false);
    }

    /** 同上；{@code includeConfig=true} 且配置可发现开关开启时扫描面并入配置类条目（TODO-227 / W2）。 */
    public List<GrepHit> grepSourceLines(String token, int maxHits, boolean includeConfig) {
        if (!isZipReady() || token == null || token.trim().isEmpty() || maxHits <= 0) {
            return Collections.emptyList();
        }
        String needle = token.trim();
        synchronized (zipLock) {
            List<GrepHit> hits = new ArrayList<>();
            Enumeration<? extends ZipEntry> en = zipFile.entries();
            while (en.hasMoreElements() && hits.size() < maxHits) {
                ZipEntry ze = en.nextElement();
                String name = ze.getName();
                if (ze.isDirectory() || !inSearchScope(name, includeConfig)) {
                    continue;
                }
                try {
                    byte[] bytes;
                    try (InputStream in = zipFile.getInputStream(ze)) {
                        bytes = readEntryBytes(in, MAX_TEXT_RESOURCE_BYTES);
                    }
                    String content = new String(bytes, StandardCharsets.UTF_8);
                    String entryPath = ArchiveEntryUtils.normalizeEntryPath(name);
                    int lineNo = 0;
                    int from = 0;
                    while (from <= content.length() && hits.size() < maxHits) {
                        int lineEnd = content.indexOf('\n', from);
                        String line = lineEnd >= 0 ? content.substring(from, lineEnd) : content.substring(from);
                        lineNo++;
                        if (line.contains(needle)) {
                            String trimmed = line.trim();
                            hits.add(new GrepHit(entryPath, lineNo,
                                    trimmed.length() > 240 ? trimmed.substring(0, 240) : trimmed));
                        }
                        if (lineEnd < 0) {
                            break;
                        }
                        from = lineEnd + 1;
                    }
                } catch (Exception e) {
                    // 单条目读取失败跳过，不影响整体扫描
                }
            }
            return hits;
        }
    }

    /** TODO-123：文本行命中（路径 + 行号 + 行内容）。 */
    @Getter
    public static final class GrepHit {
        private final String entryPath;
        private final int lineNo;
        private final String line;

        GrepHit(String entryPath, int lineNo, String line) {
            this.entryPath = entryPath;
            this.lineNo = lineNo;
            this.line = line;
        }
    }

    /**
     * TODO-172：多 token 单次遍历检索——断点前沿预扫描用（N 个方法名共享一次 zip IO）。
     * 口径与 {@link #grepSourceLines(String, int)} 完全一致（源码类条目、超大条目跳过、
     * 行截断 240、区分大小写），命中按 token 分桶返回；每 token 独立 maxHitsPerToken 上限，
     * 全部 token 达上限才提前结束遍历（单 token 满载不终止——其余 token 仍需覆盖）。
     */
    public Map<String, List<GrepHit>> grepSourceLinesMulti(List<String> tokens, int maxHitsPerToken) {
        return grepSourceLinesMulti(tokens, maxHitsPerToken, false);
    }

    /** 同上；{@code includeConfig} 语义见 {@link #grepSourceLines(String, int, boolean)}（TODO-227 / W2）。 */
    public Map<String, List<GrepHit>> grepSourceLinesMulti(List<String> tokens, int maxHitsPerToken,
                                                            boolean includeConfig) {
        if (!isZipReady() || tokens == null || tokens.isEmpty() || maxHitsPerToken <= 0) {
            return Collections.emptyMap();
        }
        List<String> needles = new ArrayList<>();
        for (String token : tokens) {
            if (token != null && !token.trim().isEmpty() && !needles.contains(token.trim())) {
                needles.add(token.trim());
            }
        }
        if (needles.isEmpty()) {
            return Collections.emptyMap();
        }
        synchronized (zipLock) {
            Map<String, List<GrepHit>> hitsByToken = new java.util.LinkedHashMap<>();
            for (String needle : needles) {
                hitsByToken.put(needle, new ArrayList<GrepHit>());
            }
            Enumeration<? extends ZipEntry> en = zipFile.entries();
            while (en.hasMoreElements()) {
                ZipEntry ze = en.nextElement();
                String name = ze.getName();
                if (ze.isDirectory() || !inSearchScope(name, includeConfig)) {
                    continue;
                }
                boolean allSaturated = true;
                for (List<GrepHit> hits : hitsByToken.values()) {
                    if (hits.size() < maxHitsPerToken) {
                        allSaturated = false;
                        break;
                    }
                }
                if (allSaturated) {
                    break;
                }
                try {
                    byte[] bytes;
                    try (InputStream in = zipFile.getInputStream(ze)) {
                        bytes = readEntryBytes(in, MAX_TEXT_RESOURCE_BYTES);
                    }
                    String content = new String(bytes, StandardCharsets.UTF_8);
                    String entryPath = ArchiveEntryUtils.normalizeEntryPath(name);
                    int lineNo = 0;
                    int from = 0;
                    while (from <= content.length()) {
                        int lineEnd = content.indexOf('\n', from);
                        String line = lineEnd >= 0 ? content.substring(from, lineEnd) : content.substring(from);
                        lineNo++;
                        for (String needle : needles) {
                            List<GrepHit> hits = hitsByToken.get(needle);
                            if (hits.size() < maxHitsPerToken && line.contains(needle)) {
                                String trimmed = line.trim();
                                hits.add(new GrepHit(entryPath, lineNo,
                                        trimmed.length() > 240 ? trimmed.substring(0, 240) : trimmed));
                            }
                        }
                        if (lineEnd < 0) {
                            break;
                        }
                        from = lineEnd + 1;
                    }
                } catch (Exception e) {
                    // 单条目读取失败跳过，不影响整体扫描
                }
            }
            return hitsByToken;
        }
    }

    /**
     * TODO-212/PR-B（TODO-214）：正则模式单次遍历检索——安全配置模式库外置的正则条目
     * （项目级自定义鉴权形态）用。口径与 {@link #grepSourceLinesMulti} 一致
     * （源码类条目、超大条目跳过、行截断 240、zipLock 串行），返回键=pattern 原 text。
     * <p>ReDoS 防线：调用方预编译（非法正则装载期拒绝）+ deadlineMillis 全程墙钟帽——
     * 超时立即停止遍历，返回已命中的部分（结果由调用方标注截断）。</p>
     *
     * @param patterns         预编译正则清单（不得为空集合以外的 null）
     * @param maxHitsPerToken  每模式命中上限
     * @param deadlineMillis   墙钟截止（System.currentTimeMillis() 口径）
     */
    public Map<String, List<GrepHit>> grepSourceLinesRegex(List<java.util.regex.Pattern> patterns,
                                                           int maxHitsPerToken, long deadlineMillis) {
        return grepSourceLinesRegex(patterns, maxHitsPerToken, deadlineMillis, false);
    }

    /** 同上；{@code includeConfig} 语义见 {@link #grepSourceLines(String, int, boolean)}（TODO-227 / W2）。 */
    public Map<String, List<GrepHit>> grepSourceLinesRegex(List<java.util.regex.Pattern> patterns,
                                                           int maxHitsPerToken, long deadlineMillis,
                                                           boolean includeConfig) {
        if (!isZipReady() || patterns == null || patterns.isEmpty() || maxHitsPerToken <= 0) {
            return Collections.emptyMap();
        }
        synchronized (zipLock) {
            Map<String, List<GrepHit>> hitsByPattern = new java.util.LinkedHashMap<>();
            for (java.util.regex.Pattern p : patterns) {
                hitsByPattern.put(p.pattern(), new ArrayList<GrepHit>());
            }
            Enumeration<? extends ZipEntry> en = zipFile.entries();
            boolean deadlineHit = false;
            while (en.hasMoreElements()) {
                if (System.currentTimeMillis() > deadlineMillis) {
                    deadlineHit = true;
                    break;
                }
                ZipEntry ze = en.nextElement();
                String name = ze.getName();
                if (ze.isDirectory() || !inSearchScope(name, includeConfig)) {
                    continue;
                }
                boolean allSaturated = true;
                for (List<GrepHit> hits : hitsByPattern.values()) {
                    if (hits.size() < maxHitsPerToken) {
                        allSaturated = false;
                        break;
                    }
                }
                if (allSaturated) {
                    break;
                }
                try {
                    byte[] bytes;
                    try (InputStream in = zipFile.getInputStream(ze)) {
                        bytes = readEntryBytes(in, MAX_TEXT_RESOURCE_BYTES);
                    }
                    String content = new String(bytes, StandardCharsets.UTF_8);
                    String entryPath = ArchiveEntryUtils.normalizeEntryPath(name);
                    int lineNo = 0;
                    int from = 0;
                    while (from <= content.length()) {
                        int lineEnd = content.indexOf('\n', from);
                        String line = lineEnd >= 0 ? content.substring(from, lineEnd) : content.substring(from);
                        lineNo++;
                        for (java.util.regex.Pattern p : patterns) {
                            List<GrepHit> hits = hitsByPattern.get(p.pattern());
                            if (hits.size() < maxHitsPerToken && p.matcher(line).find()) {
                                String trimmed = line.trim();
                                hits.add(new GrepHit(entryPath, lineNo,
                                        trimmed.length() > 240 ? trimmed.substring(0, 240) : trimmed));
                            }
                        }
                        if (lineEnd < 0) {
                            break;
                        }
                        from = lineEnd + 1;
                    }
                } catch (Exception e) {
                    // 单条目读取失败跳过，不影响整体扫描
                }
            }
            if (deadlineHit) {
                log.warn("grepSourceLinesRegex 命中 deadline 截断（patterns={} 已返回部分命中）",
                        patterns.size());
            }
            return hitsByPattern;
        }
    }

    /**
     * TODO-121 S3：归档内全部类 simple name（编辑距离相近候选用；复用 basename 索引）。
     */
    public List<String> listClassSimpleNames() {
        if (!isZipReady()) {
            return Collections.emptyList();
        }
        return new ArrayList<>(classBasenameIndex().keySet());
    }

    private Map<String, List<String>> classBasenameIndex() {
        Map<String, List<String>> idx = classBasenameIndex;
        if (idx != null) {
            return idx;
        }
        synchronized (zipLock) {
            if (classBasenameIndex == null) {
                Map<String, List<String>> built = new HashMap<>();
                Enumeration<? extends ZipEntry> en = zipFile.entries();
                while (en.hasMoreElements()) {
                    ZipEntry ze = en.nextElement();
                    if (ze.isDirectory()) {
                        continue;
                    }
                    String name = ze.getName();
                    if (name == null || name.startsWith("META-INF/")) {
                        continue;
                    }
                    String base = classEntryBaseName(name);
                    if (base == null) {
                        continue;
                    }
                    built.computeIfAbsent(base, k -> new ArrayList<>(2))
                            .add(ArchiveEntryUtils.normalizeEntryPath(name));
                }
                classBasenameIndex = built;
            }
            return classBasenameIndex;
        }
    }

    // ── 链外按名字查定义（PHP / Python / Go） ───────────────────────────────

    /** 源码定义索引；按需构建一次，同一制品跨会话复用。 */
    private volatile ScriptDefinitionIndex definitionIndex;

    /** 按名字查定义的结果：{@code block} 非空表示取到了定义正文；否则 {@code candidates} 可能列出同名位置。 */
    @Getter
    public static final class DefinitionLookup {
        private final String entry;
        private final Integer line;
        private final String label;
        private final String block;
        private final List<String> candidates;
        /** 是否真的查过索引：false 表示索引不可用，「没找到」不能当「不存在」。 */
        private final boolean searched;
        /** 索引因规模超限不完整：{@code searched} 为 true 时仍不能下「不存在」结论。 */
        private final boolean truncated;
        /** 命中的是类型声明（类 / 接口 / trait）而不是函数 / 方法。 */
        private final boolean type;

        DefinitionLookup(String entry, Integer line, String label, String block, List<String> candidates,
                         boolean searched, boolean truncated) {
            this(entry, line, label, block, candidates, searched, truncated, false);
        }

        DefinitionLookup(String entry, Integer line, String label, String block, List<String> candidates,
                         boolean searched, boolean truncated, boolean type) {
            this.entry = entry;
            this.line = line;
            this.label = label;
            this.block = block;
            this.candidates = candidates;
            this.searched = searched;
            this.truncated = truncated;
            this.type = type;
        }

        static DefinitionLookup notSearched() {
            return new DefinitionLookup(null, null, null, null, Collections.<String>emptyList(), false, false);
        }

        /** 检索面完整且没有同名定义：只有这时才可以下「不存在」的结论。 */
        public boolean isDefinitelyAbsent() {
            return searched && !truncated && candidates.isEmpty() && (block == null || block.isEmpty());
        }
    }

    /**
     * 源码定义索引（PHP / Python / Go 的函数 / 方法 / 类名 → 条目与行号）。
     * 首次使用时对归档内源码条目做一次线性扫描（只存名字和位置）；同一制品每条漏洞都会新开会话，
     * 所以按「路径 + 修改时间 + 大小」跨会话缓存。会话不可用返回 null。
     */
    public ScriptDefinitionIndex definitionIndex() {
        ScriptDefinitionIndex index = definitionIndex;
        if (index != null) {
            return index;
        }
        if (!isZipReady()) {
            return null;
        }
        synchronized (zipLock) {
            if (definitionIndex == null) {
                String key = definitionIndexCacheKey();
                ScriptDefinitionIndex built = ScriptDefinitionIndex.peekCache(key);
                if (built == null) {
                    long started = System.currentTimeMillis();
                    List<String[]> entries = new ArrayList<>();
                    Enumeration<? extends ZipEntry> en = zipFile.entries();
                    while (en.hasMoreElements()) {
                        ZipEntry ze = en.nextElement();
                        if (ze.isDirectory()) {
                            continue;
                        }
                        String name = ArchiveEntryUtils.normalizeEntryPath(ze.getName());
                        String lower = name.toLowerCase(Locale.ROOT);
                        String ext = lower.endsWith(".php") ? ".php"
                                : lower.endsWith(".py") ? ".py"
                                : lower.endsWith(".go") ? ".go" : null;
                        if (ext == null) {
                            continue;
                        }
                        entries.add(new String[] {name, ext, ze.getSize() < 0 ? null : String.valueOf(ze.getSize())});
                    }
                    built = ScriptDefinitionIndex.build(entries, (entry, size) -> readEntryText(entry,
                            (int) Math.max(size, ScriptDefinitionIndex.MAX_INDEXED_FILE_BYTES) + 1));
                    ScriptDefinitionIndex.cache(key, built);
                    log.info("源码定义索引已构建 fileUuid={} files={} truncated={} ms={}",
                            fileUuid, built.getIndexedFiles(), built.isTruncated(),
                            System.currentTimeMillis() - started);
                }
                definitionIndex = built;
            }
            return definitionIndex;
        }
    }

    private String definitionIndexCacheKey() {
        if (archiveHandle == null) {
            return null;
        }
        try {
            Path path = archiveHandle.getEffectivePath();
            java.nio.file.attribute.BasicFileAttributes attrs =
                    Files.readAttributes(path, java.nio.file.attribute.BasicFileAttributes.class);
            return ScriptDefinitionIndex.cacheKey(path.toString(), attrs.lastModifiedTime().toMillis(), attrs.size());
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * PHP 函数 / 方法定义：{@code fileHint}、{@code classHint} 可为空。
     *
     * <p>收窄次序：文件 + 类名（两者都点名时先同时收窄）→ 文件 → 类名 → 仅名字。类提示只应是点名里
     * 显式写出的类（{@code Class::method}）——按文件名推出的类不传进来，PSR-4 推不出时会把真定义滤掉。
     * 带类名提示却在该类里找不到时，不悄悄换成别的类的同名方法，而是把它们列为候选。
     */
    public DefinitionLookup lookupPhpDefinition(String fileHint, String classHint, String method) {
        ScriptDefinitionIndex index = definitionIndex();
        if (index == null || method == null || method.trim().isEmpty()) {
            return DefinitionLookup.notSearched();
        }
        String name = method.trim();
        boolean hasFile = fileHint != null && !fileHint.trim().isEmpty();
        boolean hasClass = classHint != null && !classHint.trim().isEmpty();
        if (hasFile && hasClass) {
            // 文件与类都点名：先同时收窄。此前这一支按文件查而忽略类名——同文件里另一个类的同名方法会被
            // 当成点名的那个（两个类各有同名方法时又只给候选、不认类），类限定形态 php:file#Class::method 查不准
            List<ScriptDefinitionIndex.Def> inClass = index.phpFunctions(name, fileHint.trim(), classHint.trim());
            if (!inClass.isEmpty()) {
                return inClass.size() > 1 ? candidateList(inClass, index)
                        : singleDefinition(inClass.get(0), name, index);
            }
            List<ScriptDefinitionIndex.Def> elsewhere = index.phpFunctions(name, fileHint.trim(), null);
            if (elsewhere.isEmpty()) {
                elsewhere = index.phpFunctions(name, null, null);
            }
            return elsewhere.isEmpty() ? absent(index) : candidateList(elsewhere, index);
        }
        List<ScriptDefinitionIndex.Def> defs = hasFile
                ? index.phpFunctions(name, fileHint.trim(), null)
                : hasClass ? index.phpFunctions(name, null, classHint.trim())
                           : index.phpFunctions(name, null, null);
        if (defs.isEmpty() && hasFile) {
            // 文件里没有：退到全库按名字（多语言制品里被调方常在另一个文件）
            defs = index.phpFunctions(name, null, null);
        }
        if (defs.isEmpty()) {
            if (hasClass) {
                // 点名的类里没有：同名方法若在别的类里，列出来供模型定向重试
                List<ScriptDefinitionIndex.Def> elsewhere = index.phpFunctions(name, null, null);
                if (!elsewhere.isEmpty()) {
                    return candidateList(elsewhere, index);
                }
            }
            return absent(index);
        }
        if (defs.size() > 1) {
            return candidateList(defs, index);
        }
        return singleDefinition(defs.get(0), name, index);
    }

    private DefinitionLookup singleDefinition(ScriptDefinitionIndex.Def def, String name,
                                              ScriptDefinitionIndex index) {
        String text = readDefinitionSource(def.getEntry());
        String block = null;
        if (text != null) {
            ScriptMethodExtractor.Block extracted = ScriptMethodExtractor.extractPhp(text, name, def.getLine());
            block = extracted != null ? extracted.getText() : null;
        }
        return new DefinitionLookup(def.getEntry(), def.getLine(), def.getLabel(), block,
                Collections.<String>emptyList(), true, index.isTruncated());
    }

    /** Python 定义：{@code qualifiedName} 为 {@code func} / {@code Class.method} / {@code Outer.Inner.method}；类名本身取整个类块。 */
    public DefinitionLookup lookupPythonDefinition(String fileHint, String qualifiedName) {
        ScriptDefinitionIndex index = definitionIndex();
        if (index == null || qualifiedName == null || qualifiedName.trim().isEmpty()) {
            return DefinitionLookup.notSearched();
        }
        List<ScriptDefinitionIndex.Def> defs = index.pythonDefs(qualifiedName.trim(), fileHint);
        if (defs.isEmpty()) {
            return absent(index);
        }
        if (defs.size() > 1) {
            return candidateList(defs, index);
        }
        ScriptDefinitionIndex.Def def = defs.get(0);
        // owner 为 "class" 的是类头：按缩进取整个类块；其余是 def
        boolean type = "class".equals(def.getOwner());
        String text = readDefinitionSource(def.getEntry());
        String block = null;
        if (text != null) {
            ScriptMethodExtractor.Block extracted = type
                    ? ScriptMethodExtractor.extractPythonClass(text, def.getLabel().substring("class ".length()), def.getLine())
                    : ScriptMethodExtractor.extractPython(text, def.getLabel(), def.getLine());
            block = extracted != null ? extracted.getText() : null;
        }
        return new DefinitionLookup(def.getEntry(), def.getLine(), def.getLabel(), block,
                Collections.<String>emptyList(), true, index.isTruncated(), type);
    }

    /** PHP 类 / 接口 / trait / enum 的声明块；{@code simpleName} 不区分大小写。 */
    public DefinitionLookup lookupPhpType(String fileHint, String simpleName) {
        ScriptDefinitionIndex index = definitionIndex();
        if (index == null || simpleName == null || simpleName.trim().isEmpty()) {
            return DefinitionLookup.notSearched();
        }
        String name = simpleName.trim();
        List<ScriptDefinitionIndex.Def> defs = index.phpTypes(name, fileHint);
        if (defs.isEmpty() && fileHint != null && !fileHint.trim().isEmpty()) {
            defs = index.phpTypes(name, null);
        }
        if (defs.isEmpty()) {
            return absent(index);
        }
        if (defs.size() > 1) {
            return candidateList(defs, index);
        }
        ScriptDefinitionIndex.Def def = defs.get(0);
        String text = readDefinitionSource(def.getEntry());
        String block = null;
        if (text != null) {
            ScriptMethodExtractor.Block extracted = ScriptMethodExtractor.extractPhpType(text, name, def.getLine());
            block = extracted != null ? extracted.getText() : null;
        }
        return new DefinitionLookup(def.getEntry(), def.getLine(), def.getLabel(), block,
                Collections.<String>emptyList(), true, index.isTruncated(), true);
    }

    /**
     * 读定义所在文件。上限与索引的单文件上限一致：索引收下的文件这里一定读得回
     * （整文件补码通道的上限更小，索引命中后再被它拒掉就会出现「查到了位置却取不到正文」）。
     */
    private String readDefinitionSource(String entry) {
        if (!isZipReady()) {
            return null;
        }
        synchronized (zipLock) {
            return readEntryText(entry, (long) ScriptDefinitionIndex.MAX_INDEXED_FILE_BYTES + 1);
        }
    }

    /**
     * Go 函数 / 方法定义：{@code receiverHint} 为空只取包级函数；{@code packageHint}（包路径或其尾段）
     * 用于同名函数跨包时优先收窄。取到位置后复用 Go 方法体解析。
     */
    public DefinitionLookup lookupGoDefinition(String packageHint, String receiverHint, String method) {
        ScriptDefinitionIndex index = definitionIndex();
        if (index == null || method == null || method.trim().isEmpty()) {
            return DefinitionLookup.notSearched();
        }
        List<ScriptDefinitionIndex.Def> defs = index.goFunctions(method.trim(), receiverHint, packageHint);
        if (defs.isEmpty()) {
            return absent(index);
        }
        if (defs.size() > 1) {
            return candidateList(defs, index);
        }
        ScriptDefinitionIndex.Def def = defs.get(0);
        String entry = def.getEntry();
        int slash = entry.lastIndexOf('/');
        String directory = slash >= 0 ? entry.substring(0, slash) : "";
        String packageDir = directory.contains("/")
                ? directory.substring(directory.lastIndexOf('/') + 1) : directory;
        String logical = "go:" + (packageDir.isEmpty() ? "pkg" : packageDir) + "#"
                + (def.getOwner() == null ? "" : def.getOwner() + ".") + method.trim();
        MethodResolveResult resolved = resolveGoMethodBlock(logical, entry, String.valueOf(def.getLine()));
        return new DefinitionLookup(entry, def.getLine(), def.getLabel(), resolved.getMethodBlock(),
                Collections.<String>emptyList(), true, index.isTruncated());
    }

    private static DefinitionLookup absent(ScriptDefinitionIndex index) {
        return new DefinitionLookup(null, null, null, null, Collections.<String>emptyList(), true,
                index.isTruncated());
    }

    private static DefinitionLookup candidateList(List<ScriptDefinitionIndex.Def> defs, ScriptDefinitionIndex index) {
        List<String> candidates = new ArrayList<>();
        for (ScriptDefinitionIndex.Def def : defs) {
            candidates.add(def.getLabel() + " @ " + def.getEntry() + ":" + def.getLine());
        }
        return new DefinitionLookup(null, null, null, null, candidates, true, index.isTruncated());
    }

    /**
     * 提取归档条目的类 basename（.java/.class/.cs 条目；内部类保留 {@code Outer$Inner} 形态）。
     * 2026-11-14 sitecms 车次补码失败根因修复：.cs 此前不进 basename 索引——C# 项目
     * 类名模糊回退（补码最后一条整文件救线）永远空手，闭包外点名全部 OUT_OF_CLOSURE。
     * C# 一文件可含多类型，索引按文件名 stem 归并（partial 分文件与类同名的惯例形态）。
     */
    private static String classEntryBaseName(String entryName) {
        String n = entryName;
        int slash = Math.max(n.lastIndexOf('/'), n.lastIndexOf('\\'));
        String base = slash >= 0 ? n.substring(slash + 1) : n;
        if (base.endsWith(".class")) {
            base = base.substring(0, base.length() - ".class".length());
        } else if (base.endsWith(".java")) {
            base = base.substring(0, base.length() - ".java".length());
        } else if (base.endsWith(".cs")) {
            base = base.substring(0, base.length() - ".cs".length());
        } else if (base.endsWith(".php")) {
            // 2026-11-14 其他语言覆盖分析：PHP 类名→文件名同惯例强（Laravel/ThinkPHP 族），
            // 类名模糊回退此前对 .php 空手
            base = base.substring(0, base.length() - ".php".length());
        } else {
            return null;
        }
        return base.isEmpty() ? null : base;
    }

    /**
     * 格式化为补码短消息中的类源码段落。
     */
    public static String formatClassSourceSupplementChunk(String classFqn, String entryPath, String content) {
        return formatClassSourceSupplementChunk(classFqn, entryPath, content, null);
    }

    /** 围栏语言按条目扩展名自适应（.cs/.php/.py；缺省沿用 java 兼容旧行为）。 */
    public static String formatClassSourceSupplementChunk(String classFqn, String entryPath, String content,
                                                          String fenceOverride) {
        String label = classFqn != null ? classFqn : (entryPath != null ? entryPath : "unknown");
        String body = content != null ? content : "";
        String fence = fenceOverride != null && !fenceOverride.trim().isEmpty()
                ? fenceOverride.trim()
                : fenceForEntry(entryPath);
        return "### 补充类源码: " + label + "\n```" + fence + "\n" + body + "\n```";
    }

    /** 2026-11-14：整类源码围栏按扩展名（.cs→csharp/.php→php/.py→python，缺省 java）。 */
    static String fenceForEntry(String entryPath) {
        if (entryPath == null) {
            return "java";
        }
        String lower = entryPath.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".cs")) {
            return "csharp";
        }
        if (lower.endsWith(".php")) {
            return "php";
        }
        if (lower.endsWith(".py")) {
            return "python";
        }
        if (lower.endsWith(".js") || lower.endsWith(".mjs") || lower.endsWith(".cjs")
                || lower.endsWith(".ts") || lower.endsWith(".jsx") || lower.endsWith(".tsx")
                || lower.endsWith(".vue")) {
            return "javascript";
        }
        return "java";
    }

    /**
     * 判断 hint 是否像 XML 资源路径（而非 JNI 方法签名）。
     * 例：{@code src/main/resources/mybatis/mapper/Foo.xml}、{@code FooMapper.xml}。
     */
    public static boolean looksLikeXmlResourceHint(String hint) {
        if (hint == null) {
            return false;
        }
        String h = stripLineAnchor(hint).trim();
        if (h.isEmpty()) {
            return false;
        }
        // JNI 方法签名含参数描述符，不当作资源路径
        if (h.indexOf('(') >= 0 && h.indexOf(')') > h.indexOf('(')) {
            return false;
        }
        String lower = h.toLowerCase(Locale.ROOT);
        // TODO-121 S8：配置类文本资源一并认领（yml/yaml/properties），
        // 配置文件类 finding（硬编码凭证等）的证据文件才能进入补码
        return lower.endsWith(".xml") || lower.endsWith(".yml") || lower.endsWith(".yaml")
                || lower.endsWith(".properties");
    }

    /**
     * TODO-121 S8：剥离模型常带的行位置锚（{@code path##11} 形态，如
     * application-druid.yml##11），否则扩展名判定与条目匹配双双落空。
     */
    public static String stripLineAnchor(String hint) {
        if (hint == null) {
            return null;
        }
        int anchor = hint.lastIndexOf("##");
        return anchor > 0 ? hint.substring(0, anchor) : hint;
    }

    /**
     * 从代码包按路径读取 XML/配置文本资源（或同名匹配）；找不到返回 null。
     */
    public TextResourceResult loadXmlResource(String pathHint) {
        if (!isZipReady() || !looksLikeXmlResourceHint(pathHint)) {
            return null;
        }
        String hint = stripLineAnchor(pathHint).trim();
        synchronized (zipLock) {
            try {
                ZipEntry entry = ArchiveEntryUtils.findZipEntry(zipFile, hint);
                if (entry == null || entry.isDirectory()) {
                    return null;
                }
                String entryName = ArchiveEntryUtils.normalizeEntryPath(entry.getName());
                String lowerName = entryName.toLowerCase(Locale.ROOT);
                if (!(lowerName.endsWith(".xml") || lowerName.endsWith(".yml")
                        || lowerName.endsWith(".yaml") || lowerName.endsWith(".properties"))) {
                    return null;
                }
                try (InputStream in = zipFile.getInputStream(entry)) {
                    byte[] bytes = readEntryBytes(in, MAX_TEXT_RESOURCE_BYTES);
                    String content = new String(bytes, StandardCharsets.UTF_8);
                    if (content.trim().isEmpty()) {
                        return null;
                    }
                    return new TextResourceResult(entryName, content);
                }
            } catch (Exception e) {
                log.warn("读取 XML 资源失败 pathHint={} fileUuid={}: {}", hint, fileUuid, e.getMessage());
                return null;
            }
        }
    }

    /**
     * 格式化为补码短消息中的 XML 段落。
     */
    public static String formatXmlSupplementChunk(String entryPath, String content) {
        String path = entryPath != null ? entryPath : "unknown.xml";
        String body = content != null ? content : "";
        return "### 补充资源文件: " + path + "\n```xml\n" + body + "\n```";
    }

    /**
     * 判断 hint 是否像 Go 源文件路径或包目录(而非方法签名)。
     * 例:{@code internal/service/user.go}(文件全文回传)、{@code internal/service}(包目录拼接回传)。
     * Go 逻辑串({@code go:pkg#Recv.M func(...)})含 ':' 与 '#',JNI 签名含 '(' 与 ';',均被排除。
     */
    public static boolean looksLikeGoSourceHint(String hint) {
        if (hint == null) {
            return false;
        }
        String h = hint.trim();
        if (h.isEmpty() || h.indexOf('(') >= 0 || h.indexOf(':') >= 0
                || h.indexOf('#') >= 0 || h.indexOf(';') >= 0) {
            return false;
        }
        String lower = h.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".go") || lower.endsWith(".tmpl")) {
            return true;
        }
        // 与 XML 资源回退互斥(XML 路径同样含 '/')
        if (lower.endsWith(".xml")) {
            return false;
        }
        // 包目录形态:含路径分隔符即可(Java FQN 用 '.' 不用 '/')
        return h.indexOf('/') >= 0;
    }

    /** 包目录回传的总量字符帽(与补码每轮字符帽同源)。 */
    private static final int MAX_GO_PACKAGE_CHARS = 24000;

    /**
     * 从代码包读取 Go 源:{@code .go/.tmpl} 文件回传全文;包目录回传包内 .go 文件拼接(总量帽)。
     * 找不到返回 null。语义对齐 {@link #loadXmlResource} / Java 整类源码回退。
     */
    public TextResourceResult loadGoSourceResource(String pathHint) {
        if (!isZipReady() || !looksLikeGoSourceHint(pathHint)) {
            return null;
        }
        String hint = pathHint.trim();
        String lower = hint.toLowerCase(Locale.ROOT);
        synchronized (zipLock) {
            try {
                if (lower.endsWith(".go") || lower.endsWith(".tmpl")) {
                    ZipEntry entry = ArchiveEntryUtils.findZipEntry(zipFile, hint);
                    if (entry == null || entry.isDirectory()) {
                        return null;
                    }
                    String entryName = ArchiveEntryUtils.normalizeEntryPath(entry.getName());
                    try (InputStream in = zipFile.getInputStream(entry)) {
                        byte[] bytes = readEntryBytes(in, MAX_TEXT_RESOURCE_BYTES);
                        String content = new String(bytes, StandardCharsets.UTF_8);
                        if (content.trim().isEmpty()) {
                            return null;
                        }
                        return new TextResourceResult(entryName, content);
                    }
                }
                // 包目录:拼接包内 .go 文件,超限时截断并保留文件清单引导
                String dirPrefix = hint.endsWith("/") ? hint : hint + "/";
                StringBuilder content = new StringBuilder();
                StringBuilder fileList = new StringBuilder();
                int files = 0;
                boolean truncated = false;
                Enumeration<? extends ZipEntry> entries = zipFile.entries();
                while (entries.hasMoreElements()) {
                    ZipEntry entry = entries.nextElement();
                    if (entry.isDirectory()) {
                        continue;
                    }
                    String name = ArchiveEntryUtils.normalizeEntryPath(entry.getName());
                    if (!name.startsWith(dirPrefix) || !name.toLowerCase(Locale.ROOT).endsWith(".go")) {
                        continue;
                    }
                    fileList.append("- ").append(name).append('\n');
                    if (!truncated) {
                        try (InputStream in = zipFile.getInputStream(entry)) {
                            byte[] bytes = readEntryBytes(in, MAX_TEXT_RESOURCE_BYTES);
                            String part = new String(bytes, StandardCharsets.UTF_8);
                            if (content.length() + part.length() > MAX_GO_PACKAGE_CHARS) {
                                int remain = MAX_GO_PACKAGE_CHARS - content.length();
                                if (remain > 0) {
                                    content.append(part, 0, remain);
                                }
                                truncated = true;
                            } else {
                                content.append(part).append('\n');
                                files++;
                            }
                        }
                    }
                }
                if (content.length() == 0) {
                    return null;
                }
                String body = truncated
                        ? content + "\n〔包源码超过 " + MAX_GO_PACKAGE_CHARS + " 字符已截断;包内文件清单:〕\n" + fileList
                        : content.toString();
                return new TextResourceResult(dirPrefix, body);
            } catch (Exception e) {
                log.warn("读取 Go 源资源失败 pathHint={} fileUuid={}: {}", hint, fileUuid, e.getMessage());
                return null;
            }
        }
    }

    /**
     * 格式化为补码短消息中的 Go 源文件/包段落。
     */
    public static String formatGoSourceSupplementChunk(String entryPath, String content) {
        String path = entryPath != null ? entryPath : "unknown.go";
        String body = content != null ? content : "";
        return "### 补充 Go 源码: " + path + "\n```go\n" + body + "\n```";
    }

    /** 脚本源文件扩展(PHP/JS 家族 + Python,整文件回传适用)。
     * G2（2026-11-04 复核批量排查）：补 .py——PYTHON_SAST 逻辑签名的方法块取码
     * 走脚本源通道，缺失导致帧内方法体永远为空（P115 全部复核的根因之一）。 */
    private static final String[] SCRIPT_SOURCE_EXTS = {
            ".php", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".py",
            // 2026-11-14 其他语言覆盖分析：vue 单文件组件（script 块补码面可达）
            ".vue"
    };

    /**
     * 判断 hint 是否像脚本源文件路径(PHP/JS 家族,而非方法签名)。
     * 例:{@code app/Services/UserService.php}、{@code src/services/userService.js}。
     * 与 {@link #looksLikeGoSourceHint} 的区别:后者对一切含 '/' 的无签名串都会认领
     * (包目录语义),脚本扩展名单在这里优先分流,保证整文件回传而非包目录拼接。
     */
    public static boolean looksLikeScriptSourceHint(String hint) {
        if (hint == null) {
            return false;
        }
        String h = hint.trim();
        if (h.isEmpty() || h.indexOf('(') >= 0 || h.indexOf(':') >= 0
                || h.indexOf('#') >= 0 || h.indexOf(';') >= 0) {
            return false;
        }
        String lower = h.toLowerCase(Locale.ROOT);
        for (String ext : SCRIPT_SOURCE_EXTS) {
            if (lower.endsWith(ext)) {
                return true;
            }
        }
        return false;
    }

    /**
     * 从代码包读取脚本源文件全文(PHP/JS 家族;体积帽同文本资源上限)。
     * 语义对齐 {@link #loadGoSourceResource} 的单文件分支;目录聚合仍是 Go 专属。
     * 找不到返回 null。
     */
    public TextResourceResult loadScriptSourceResource(String pathHint) {
        if (!isZipReady() || !looksLikeScriptSourceHint(pathHint)) {
            return null;
        }
        String hint = pathHint.trim();
        synchronized (zipLock) {
            try {
                ZipEntry entry = ArchiveEntryUtils.findZipEntry(zipFile, hint);
                if (entry == null || entry.isDirectory()) {
                    return null;
                }
                String entryName = ArchiveEntryUtils.normalizeEntryPath(entry.getName());
                String lowerName = entryName.toLowerCase(Locale.ROOT);
                boolean extMatched = false;
                for (String ext : SCRIPT_SOURCE_EXTS) {
                    if (lowerName.endsWith(ext)) {
                        extMatched = true;
                        break;
                    }
                }
                if (!extMatched) {
                    return null;
                }
                try (InputStream in = zipFile.getInputStream(entry)) {
                    byte[] bytes = readEntryBytes(in, MAX_TEXT_RESOURCE_BYTES);
                    String content = new String(bytes, StandardCharsets.UTF_8);
                    if (content.trim().isEmpty()) {
                        return null;
                    }
                    return new TextResourceResult(entryName, content);
                }
            } catch (Exception e) {
                log.warn("读取脚本源文件失败 pathHint={} fileUuid={}: {}", hint, fileUuid, e.getMessage());
                return null;
            }
        }
    }

    /**
     * 格式化为补码短消息中的脚本源文件段落(围栏按扩展名选择)。
     */
    public static String formatScriptSourceSupplementChunk(String entryPath, String content) {
        String path = entryPath != null ? entryPath : "unknown.txt";
        String body = content != null ? content : "";
        return "### 补充源码文件: " + path + "\n```" + scriptFence(path) + "\n" + body + "\n```";
    }

    private static String scriptFence(String path) {
        String lower = path.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".php")) {
            return "php";
        }
        if (lower.endsWith(".py")) {
            // 与 fenceForEntry 对齐：.py 整文件补码此前被标成 javascript
            return "python";
        }
        if (lower.endsWith(".ts") || lower.endsWith(".tsx")) {
            return "typescript";
        }
        return "javascript";
    }

    @Getter
    public static final class TextResourceResult {
        private final String entryPath;
        private final String content;

        TextResourceResult(String entryPath, String content) {
            this.entryPath = entryPath;
            this.content = content;
        }
    }

    @Getter
    public static final class MethodResolveResult {
        private final String resolvedClassName;
        private final String resolvedLogicalSignature;
        private final String methodBlock;

        MethodResolveResult(String resolvedClassName, String methodBlock) {
            this(resolvedClassName, null, methodBlock);
        }

        MethodResolveResult(String resolvedClassName, String resolvedLogicalSignature, String methodBlock) {
            this.resolvedClassName = resolvedClassName;
            this.resolvedLogicalSignature = resolvedLogicalSignature;
            this.methodBlock = methodBlock;
        }
    }

    /**
     * 按链上逻辑签名解析 methodBlock（类级缓存，ZIP 读取串行化）。
     */
    public MethodResolveResult resolveMethodBlock(String logicalSignature) {
        return resolveMethodBlock(logicalSignature, null);
    }

    /**
     * 解析 Go Worker 产生的函数逻辑 ID。Go 不使用 Java 的 JNI/class 模型，
     * 因此直接按 Worker 提供的源码条目、函数名和行号从归档中提取函数体。
     */
    public MethodResolveResult resolveGoMethodBlock(String logicalSignature,
                                                    String entryHint,
                                                    String lineHint) {
        if (!isGoLogicalSignature(logicalSignature) || !isZipReady()) {
            return new MethodResolveResult(null, logicalSignature, null);
        }
        String methodName = goMethodName(logicalSignature);
        String receiver = goReceiverType(logicalSignature);
        Integer targetLine = parseLine(lineHint);
        Integer paramCount = goParamCountOfSignature(logicalSignature);
        String pkgDirHint = goPackageDirHint(goPackageName(logicalSignature));
        synchronized (zipLock) {
            try {
                if (entryHint != null && !entryHint.trim().isEmpty()) {
                    ZipEntry hinted = ArchiveEntryUtils.findZipEntry(zipFile, entryHint);
                    if (hinted != null && isGoEntry(hinted.getName())) {
                        String block = extractGoMethod(hinted, methodName, receiver, targetLine, paramCount);
                        if (block != null) {
                            return new MethodResolveResult(goPackageName(logicalSignature),
                                    logicalSignature, block);
                        }
                    }
                }
                // 跨包同名消歧:Go 同包内函数名唯一,同名必跨包;logicalId 的包路径
                // 尾段与 ZIP 目录对齐,包目录匹配的条目优先扫描
                List<ZipEntry> preferred = new ArrayList<>();
                List<ZipEntry> rest = new ArrayList<>();
                Enumeration<? extends ZipEntry> entries = zipFile.entries();
                while (entries.hasMoreElements()) {
                    ZipEntry entry = entries.nextElement();
                    if (entry.isDirectory() || !isGoEntry(entry.getName())) {
                        continue;
                    }
                    if (pkgDirHint != null && entryBelongsToGoPackageDir(entry.getName(), pkgDirHint)) {
                        preferred.add(entry);
                    } else {
                        rest.add(entry);
                    }
                }
                for (ZipEntry entry : preferred) {
                    String block = extractGoMethod(entry, methodName, receiver, targetLine, paramCount);
                    if (block != null) {
                        return new MethodResolveResult(goPackageName(logicalSignature),
                                logicalSignature, block);
                    }
                }
                for (ZipEntry entry : rest) {
                    String block = extractGoMethod(entry, methodName, receiver, targetLine, paramCount);
                    if (block != null) {
                        return new MethodResolveResult(goPackageName(logicalSignature),
                                logicalSignature, block);
                    }
                }
            } catch (Exception e) {
                log.warn("读取 Go 方法源码失败 logicalSignature={} entryHint={} fileUuid={}: {}",
                        logicalSignature, entryHint, fileUuid, e.getMessage());
            }
        }
        return new MethodResolveResult(goPackageName(logicalSignature), logicalSignature, null);
    }

    /** 包路径尾段(如 github.com/x/y/internal/service → service);单段包返回该段。 */
    private static String goPackageDirHint(String packageName) {
        if (packageName == null || packageName.trim().isEmpty()) {
            return null;
        }
        String trimmed = packageName.trim();
        int slash = trimmed.lastIndexOf('/');
        return slash >= 0 ? trimmed.substring(slash + 1) : trimmed;
    }

    /** ZIP 条目是否属于给定包目录(路径以 <dir>/ 开头,或包含 /<dir>/;尾段相同但目录不同时退化为全扫)。 */
    private static boolean entryBelongsToGoPackageDir(String entryName, String pkgDirHint) {
        String name = ArchiveEntryUtils.normalizeEntryPath(entryName);
        return name.startsWith(pkgDirHint + "/") || name.contains("/" + pkgDirHint + "/");
    }

    /**
     * 按调用图节点携带的制品条目优先定位；条目缺失或失效时回退到类名搜索。
     */
    public MethodResolveResult resolveMethodBlock(String logicalSignature, String entryHint) {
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
        ClassParseCache cache = getOrLoadClassCache(classFqn, entryHint);
        if (cache != null) {
            String block = lookupMethodBlock(cache, logicalSignature);
            if (block != null && !block.isEmpty()) {
                return new MethodResolveResult(cache.resolvedClassName, logicalSignature, block);
            }
        }
        // The FQN may use dot notation for an inner class (e.g. Outer.Inner.method) while the
        // archive contains Outer$Inner.class. Rewrite the last dot segment before the method
        // name as a '$' separator and retry.
        String dollarSig = toDollarInnerSignature(logicalSignature);
        if (dollarSig != null && !dollarSig.equals(logicalSignature)) {
            String dollarFqn = classFqnFromSignature(dollarSig);
            if (dollarFqn != null && !dollarFqn.equals(classFqn)) {
                ClassParseCache dollarCache = getOrLoadClassCache(dollarFqn, entryHint);
                if (dollarCache != null) {
                    String block = lookupMethodBlock(dollarCache, dollarSig);
                    if (block != null && !block.isEmpty()) {
                        return new MethodResolveResult(dollarCache.resolvedClassName, dollarSig, block);
                    }
                }
            }
        }
        if (cache == null) {
            return new MethodResolveResult(classFqn, null);
        }
        return new MethodResolveResult(cache.resolvedClassName, logicalSignature, null);
    }

    private String extractGoMethod(ZipEntry entry,
                                   String methodName,
                                   String receiver,
                                   Integer targetLine,
                                   Integer paramCount) throws IOException {
        if (entry == null || !isGoEntry(entry.getName()) || methodName == null) {
            return null;
        }
        List<GoFunctionDecl> decls = goDeclsForEntry(entry);
        GoFunctionDecl nearest = null;
        List<GoFunctionDecl> paramMatches = new ArrayList<>();
        for (GoFunctionDecl decl : decls) {
            if (!methodName.equals(decl.methodName)) {
                continue;
            }
            if (receiver != null && !receiver.isEmpty()) {
                // 点名方法:接收者必须一致(归一后比较)
                if (!receiver.equals(decl.receiver)) {
                    continue;
                }
            } else if (decl.receiver != null && !decl.receiver.isEmpty()) {
                // 点名包级函数:跳过同名方法(Go 无重载,名字+receiver 唯一定位)
                continue;
            }
            if (targetLine != null && targetLine >= decl.declarationLine
                    && targetLine <= decl.endLine) {
                return decl.block;
            }
            if (paramCount != null && paramCount.equals(decl.paramCount)) {
                paramMatches.add(decl);
            }
            if (nearest == null) {
                nearest = decl;
            }
        }
        // 同名方法消歧次序:行号命中 > 参数个数唯一匹配 > 首个候选(对齐原行为)
        if (paramMatches.size() == 1) {
            return paramMatches.get(0).block;
        }
        return nearest != null ? nearest.block : null;
    }

    /** 解析(带缓存)一个 .go 条目的全部函数声明;在 zipLock 下调用。 */
    private List<GoFunctionDecl> goDeclsForEntry(ZipEntry entry) throws IOException {
        String key = ArchiveEntryUtils.normalizeEntryPath(entry.getName());
        List<GoFunctionDecl> cached = goDeclCache.get(key);
        if (cached != null) {
            return cached;
        }
        byte[] bytes;
        try (InputStream input = zipFile.getInputStream(entry)) {
            bytes = readEntryBytes(input, MAX_GO_SOURCE_BYTES);
        }
        String source = new String(bytes, StandardCharsets.UTF_8);
        List<GoFunctionDecl> decls = new ArrayList<>();
        Matcher matcher = GO_FUNCTION_DECLARATION.matcher(source);
        while (matcher.find()) {
            int bodyStart = findGoBodyStart(source, matcher.end());
            if (bodyStart < 0) {
                continue;
            }
            int bodyEnd = findGoBodyEnd(source, bodyStart);
            if (bodyEnd < 0) {
                continue;
            }
            // 模式以参数开括号结尾,matcher.end() 位于 '(' 之后;补回首括号使 tail 形如
            // "(int, string) (*Rows, error)",首个括号组即参数段
            Integer paramCount = goParamCountOfTail("(" + source.substring(matcher.end(), bodyStart));
            decls.add(new GoFunctionDecl(
                    matcher.group(2),
                    normalizeGoReceiver(matcher.group(1)),
                    lineAt(source, matcher.start()),
                    lineAt(source, bodyEnd),
                    paramCount,
                    source.substring(matcher.start(), bodyEnd + 1)));
        }
        goDeclCache.put(key, decls);
        return decls;
    }

    /** 从逻辑签名的 " func(...)" 段提取参数个数;无签名段返回 null。 */
    private static Integer goParamCountOfSignature(String logicalSignature) {
        if (logicalSignature == null) {
            return null;
        }
        int funcIdx = logicalSignature.indexOf(" func(");
        if (funcIdx < 0) {
            return null;
        }
        return goParamCountOfTail(logicalSignature.substring(funcIdx + " func".length()));
    }

    /** 数首个括号组内的顶层逗号得参数个数(嵌套括号如 func(int) int 不计);空参数返回 0。 */
    private static Integer goParamCountOfTail(String tail) {
        if (tail == null || tail.isEmpty() || tail.charAt(0) != '(') {
            return null;
        }
        int depth = 0;
        int commas = 0;
        boolean sawToken = false;
        for (int i = 0; i < tail.length(); i++) {
            char c = tail.charAt(i);
            if (c == '(') {
                depth++;
            } else if (c == ')') {
                depth--;
                if (depth == 0) {
                    return sawToken ? commas + 1 : 0;
                }
            } else if (depth == 1) {
                if (c == ',') {
                    commas++;
                } else if (!Character.isWhitespace(c)) {
                    sawToken = true;
                }
            }
        }
        return null;
    }

    /** 解析后的 Go 函数声明(缓存粒度)。 */
    private static final class GoFunctionDecl {
        final String methodName;
        final String receiver;
        final int declarationLine;
        final int endLine;
        final Integer paramCount;
        final String block;

        GoFunctionDecl(String methodName, String receiver, int declarationLine,
                       int endLine, Integer paramCount, String block) {
            this.methodName = methodName;
            this.receiver = receiver;
            this.declarationLine = declarationLine;
            this.endLine = endLine;
            this.paramCount = paramCount;
            this.block = block;
        }
    }

    private static int findGoBodyStart(String source, int from) {
        boolean inString = false;
        boolean inRune = false;
        boolean inRaw = false;
        boolean inLineComment = false;
        boolean inBlockComment = false;
        char quote = 0;
        for (int i = from; i < source.length(); i++) {
            char c = source.charAt(i);
            char next = i + 1 < source.length() ? source.charAt(i + 1) : 0;
            if (inLineComment) {
                if (c == '\n') inLineComment = false;
                continue;
            }
            if (inBlockComment) {
                if (c == '*' && next == '/') {
                    inBlockComment = false;
                    i++;
                }
                continue;
            }
            if (inRaw) {
                if (c == '`') inRaw = false;
                continue;
            }
            if (inString || inRune) {
                if (c == '\\') {
                    i++;
                } else if (c == quote) {
                    inString = false;
                    inRune = false;
                }
                continue;
            }
            if (c == '/' && next == '/') {
                inLineComment = true;
                i++;
            } else if (c == '/' && next == '*') {
                inBlockComment = true;
                i++;
            } else if (c == '"' || c == '\'') {
                inString = c == '"';
                inRune = c == '\'';
                quote = c;
            } else if (c == '`') {
                inRaw = true;
            } else if (c == '{') {
                return i;
            }
        }
        return -1;
    }

    private static int findGoBodyEnd(String source, int bodyStart) {
        int depth = 0;
        boolean inString = false;
        boolean inRune = false;
        boolean inRaw = false;
        boolean inLineComment = false;
        boolean inBlockComment = false;
        char quote = 0;
        for (int i = bodyStart; i < source.length(); i++) {
            char c = source.charAt(i);
            char next = i + 1 < source.length() ? source.charAt(i + 1) : 0;
            if (inLineComment) {
                if (c == '\n') inLineComment = false;
                continue;
            }
            if (inBlockComment) {
                if (c == '*' && next == '/') {
                    inBlockComment = false;
                    i++;
                }
                continue;
            }
            if (inRaw) {
                if (c == '`') inRaw = false;
                continue;
            }
            if (inString || inRune) {
                if (c == '\\') {
                    i++;
                } else if (c == quote) {
                    inString = false;
                    inRune = false;
                }
                continue;
            }
            if (c == '/' && next == '/') {
                inLineComment = true;
                i++;
            } else if (c == '/' && next == '*') {
                inBlockComment = true;
                i++;
            } else if (c == '"' || c == '\'') {
                inString = c == '"';
                inRune = c == '\'';
                quote = c;
            } else if (c == '`') {
                inRaw = true;
            } else if (c == '{') {
                depth++;
            } else if (c == '}' && --depth == 0) {
                return i;
            }
        }
        return -1;
    }

    private static boolean isGoLogicalSignature(String logicalSignature) {
        return logicalSignature != null && logicalSignature.startsWith("go:")
                && logicalSignature.indexOf('#') > 3;
    }

    private static String goMethodName(String logicalSignature) {
        int hash = logicalSignature.indexOf('#');
        int func = logicalSignature.indexOf("func", hash + 1);
        // member 段在 " func(" 之前常带尾随空格,须 trim,否则与声明名 equals 永不命中
        String member = logicalSignature.substring(hash + 1, func > hash ? func : logicalSignature.length()).trim();
        int dot = member.lastIndexOf('.');
        return dot >= 0 ? member.substring(dot + 1) : member;
    }

    private static String goReceiverType(String logicalSignature) {
        int hash = logicalSignature.indexOf('#');
        int func = logicalSignature.indexOf("func", hash + 1);
        String member = logicalSignature.substring(hash + 1, func > hash ? func : logicalSignature.length()).trim();
        int dot = member.lastIndexOf('.');
        return dot >= 0 ? normalizeGoReceiver(member.substring(0, dot)) : "";
    }

    private static String goPackageName(String logicalSignature) {
        int hash = logicalSignature != null ? logicalSignature.indexOf('#') : -1;
        return hash > 3 ? logicalSignature.substring(3, hash) : "go";
    }

    private static String normalizeGoReceiver(String value) {
        if (value == null) return "";
        String normalized = value.trim();
        if (normalized.startsWith("(")) normalized = normalized.substring(1);
        if (normalized.endsWith(")")) normalized = normalized.substring(0, normalized.length() - 1);
        normalized = normalized.trim();
        if (normalized.contains(" ")) {
            String[] parts = normalized.split("\\s+");
            normalized = parts[parts.length - 1];
        }
        while (normalized.startsWith("*")) normalized = normalized.substring(1);
        int dot = normalized.lastIndexOf('.');
        return dot >= 0 ? normalized.substring(dot + 1) : normalized;
    }

    private static boolean isGoEntry(String name) {
        return name != null && name.toLowerCase(Locale.ROOT).endsWith(".go");
    }

    private static Integer parseLine(String value) {
        try {
            return value == null || value.trim().isEmpty() ? null : Integer.valueOf(value.trim());
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    private static int lineAt(String source, int offset) {
        int line = 1;
        for (int i = 0; i < offset && i < source.length(); i++) {
            if (source.charAt(i) == '\n') line++;
        }
        return line;
    }

    /**
     * Rewrites the penultimate dot segment of a logical signature as a '$' separator to convert
     * dot-notation inner-class references (e.g. {@code a.b.Outer.Inner.method(...)}) into
     * JVM-style dollar notation ({@code a.b.Outer$Inner.method(...)}) so the class file can be
     * found in the archive. Returns null when no rewrite is applicable.
     */
    private static String toDollarInnerSignature(String logicalSignature) {
        if (logicalSignature == null) {
            return null;
        }
        int paren = logicalSignature.indexOf('(');
        int boundary = paren >= 0 ? paren : logicalSignature.length();
        // Need at least two dots before the boundary: package.Outer.Inner.method
        int lastDot = logicalSignature.lastIndexOf('.', boundary - 1);
        if (lastDot <= 0) {
            return null;
        }
        int penultimateDot = logicalSignature.lastIndexOf('.', lastDot - 1);
        if (penultimateDot < 0) {
            return null;
        }
        // The segment between penultimateDot+1 and lastDot is the candidate inner-class name.
        // Only rewrite if it starts with an upper-case letter (Java class naming convention).
        String candidateInner = logicalSignature.substring(penultimateDot + 1, lastDot);
        if (candidateInner.isEmpty() || !Character.isUpperCase(candidateInner.charAt(0))) {
            return null;
        }
        // Replace the penultimate dot with '$' to form Outer$Inner.method
        return logicalSignature.substring(0, penultimateDot)
                + "$" + logicalSignature.substring(penultimateDot + 1);
    }

    /**
     * Resolves a same-compilation-unit value-producing call only when its method name is unique.
     * This intentionally refuses overloaded candidates instead of selecting the first declaration.
     */
    public MethodResolveResult resolveUniqueRelatedMethod(String callerLogicalSignature,
                                                          String methodName,
                                                          String entryHint) {
        if (!isZipReady() || callerLogicalSignature == null || methodName == null
                || methodName.trim().isEmpty()) {
            return new MethodResolveResult(null, null);
        }
        String classFqn = classFqnFromSignature(callerLogicalSignature);
        if (classFqn == null) {
            return new MethodResolveResult(null, null);
        }
        ClassParseCache cache = getOrLoadClassCache(classFqn, entryHint);
        String normalizedName = methodName.trim();
        if (cache != null) {
            String block = cache.uniqueMethodBlocksByName.get(normalizedName);
            String signature = cache.uniqueMethodLogicalIdsByName.get(normalizedName);
            if (block != null && !block.isEmpty()) {
                return new MethodResolveResult(cache.resolvedClassName, signature, block);
            }
        }
        // The call may target an inner class of the same compilation unit
        // (e.g. `new Test().doSomething(...)` where Test is a private inner class of the
        // outer class). The inner class is stored as Outer$Inner in the archive. Scan any
        // already-cached inner-class entries that share the outer prefix, and also attempt
        // to load typical inner-class entries from the ZIP.
        String topLevelFqn = classFqn.contains("$")
                ? classFqn.substring(0, classFqn.indexOf('$')) : classFqn;
        MethodResolveResult innerResult = searchInnerClassCachesForMethod(
                topLevelFqn, normalizedName, entryHint);
        if (innerResult.getMethodBlock() != null && !innerResult.getMethodBlock().isEmpty()) {
            return innerResult;
        }
        if (cache == null) {
            return new MethodResolveResult(classFqn, null);
        }
        return new MethodResolveResult(cache.resolvedClassName, null, null);
    }

    /**
     * Searches inner-class parse caches (Outer$Inner, Outer$Inner$Deeper, …) for a method
     * whose name is unique within that inner class. First checks already-loaded caches so a
     * warm session pays no extra I/O; then probes ZIP entries whose name starts with the outer
     * class rel-path followed by '$' to cover cold sessions.
     */
    private MethodResolveResult searchInnerClassCachesForMethod(String outerClassFqn,
                                                                  String methodName,
                                                                  String entryHint) {
        String outerPrefix = outerClassFqn + "$";
        // 1. Search already-cached inner classes first (zero extra I/O).
        for (Map.Entry<String, ClassParseCache> entry : classCache.entrySet()) {
            String key = entry.getKey();
            if (key.startsWith(outerPrefix)) {
                ClassParseCache inner = entry.getValue();
                String block = inner.uniqueMethodBlocksByName.get(methodName);
                String signature = inner.uniqueMethodLogicalIdsByName.get(methodName);
                if (block != null && !block.isEmpty()) {
                    return new MethodResolveResult(inner.resolvedClassName, signature, block);
                }
            }
        }
        // 2. Probe the ZIP for inner-class entries not yet loaded.
        if (zipFile == null) {
            return new MethodResolveResult(null, null);
        }
        String outerRelPath = outerClassFqn.replace('.', '/');
        Enumeration<? extends ZipEntry> entries = zipFile.entries();
        while (entries.hasMoreElements()) {
            ZipEntry ze = entries.nextElement();
            if (ze.isDirectory()) {
                continue;
            }
            String name = ze.getName();
            // Match both top-level source/class and nested-archive paths ending in Outer$*.class
            String baseName = name.contains("!") ? name.substring(name.lastIndexOf('!') + 1) : name;
            baseName = ArchiveEntryUtils.normalizeEntryPath(baseName);
            if (!baseName.startsWith(outerRelPath + "$") || !baseName.endsWith(".class")) {
                continue;
            }
            // Derive FQN from the entry path (strip .class, replace / with .)
            String innerRelPath = baseName.substring(0, baseName.length() - ".class".length());
            String innerFqn = innerRelPath.replace('/', '.');
            if (classCache.containsKey(innerFqn) || failedClasses.contains(innerFqn)) {
                continue;
            }
            ClassParseCache loaded = getOrLoadClassCache(innerFqn, entryHint);
            if (loaded == null) {
                continue;
            }
            String block = loaded.uniqueMethodBlocksByName.get(methodName);
            String signature = loaded.uniqueMethodLogicalIdsByName.get(methodName);
            if (block != null && !block.isEmpty()) {
                return new MethodResolveResult(loaded.resolvedClassName, signature, block);
            }
        }
        return new MethodResolveResult(null, null);
    }

    private ClassParseCache getOrLoadClassCache(String classFqn, String entryHint) {
        ClassParseCache cache = classCache.get(classFqn);
        if (cache == null && !failedClasses.contains(classFqn)) {
            synchronized (zipLock) {
                cache = classCache.get(classFqn);
                if (cache == null && !failedClasses.contains(classFqn)) {
                    ClassParseCache loaded = loadClassFromZip(classFqn, entryHint);
                    if (loaded != null) {
                        classCache.put(classFqn, loaded);
                        cache = loaded;
                    } else {
                        failedClasses.add(classFqn);
                    }
                }
            }
        }
        return cache;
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
        // CFR/JavaParser 对 Android 或缺失依赖类型的描述符可能无法完全还原；
        // 只有方法名唯一时才允许回退，避免错误命中重载方法。
        String methodName = CallChainSignatureNormalizer.effectiveMethodName(logicalSignature);
        return cache.uniqueMethodBlocksByName.get(methodName);
    }

    public List<CallChainFrame> extractFrames(List<String> stainClassTrack) {
        List<CallChainFrame> frames = new java.util.ArrayList<>();
        if (stainClassTrack == null || stainClassTrack.isEmpty()) {
            return frames;
        }
        int index = 0;
        for (String sign : stainClassTrack) {
            String sanitized = CallChainSignatureNormalizer.sanitizeJniArrayTypes(sign);
            MethodResolveResult resolved = resolveMethodBlock(sanitized);
            String className = resolved.getResolvedClassName() != null
                    ? resolved.getResolvedClassName()
                    : classFqnFromSignature(sanitized);
            String methodBlock = resolved.getMethodBlock();
            frames.add(CallChainFrame.builder()
                    .logicalSignature(sanitized)
                    .className(className)
                    .methodName(extractMethodFromSignature(sanitized))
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

    // ==================== 补码内容库导入枚举 API(docs/supplement-code-store-design.md §5.2) ====================
    // 复用本类既有解析实现(goDeclsForEntry / parser / decompileClassFile),禁止在导入器里另写第二套解析器。

    /** 归档条目概要(导入遍历用)。 */
    public static final class EntrySummary {
        @Getter private final String name;
        @Getter private final long size;
        @Getter private final boolean directory;

        EntrySummary(String name, long size, boolean directory) {
            this.name = name;
            this.size = size;
            this.directory = directory;
        }
    }

    /** 列出顶层归档条目(嵌套 jar/war 以单条目出现,内部条目用 {@link #listNestedArchiveEntries} 枚举)。 */
    public List<EntrySummary> listEntrySummaries() {
        List<EntrySummary> out = new ArrayList<>();
        if (!isZipReady()) {
            return out;
        }
        synchronized (zipLock) {
            Enumeration<? extends ZipEntry> entries = zipFile.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                out.add(new EntrySummary(ArchiveEntryUtils.normalizeEntryPath(entry.getName()),
                        entry.getSize(), entry.isDirectory()));
            }
        }
        return out;
    }

    /** 嵌套归档(jar/war)内条目名,形态 {@code outer.jar!inner/path};外层条目不存在或非归档返回空列表。 */
    public List<String> listNestedArchiveEntries(String outerEntryName) {
        List<String> out = new ArrayList<>();
        if (!isZipReady() || outerEntryName == null || outerEntryName.trim().isEmpty()) {
            return out;
        }
        synchronized (zipLock) {
            try {
                ZipEntry outer = ArchiveEntryUtils.findZipEntry(zipFile, outerEntryName);
                if (outer == null || outer.isDirectory()) {
                    return out;
                }
                String prefix = ArchiveEntryUtils.normalizeEntryPath(outer.getName()) + "!";
                try (ZipInputStream zis = new ZipInputStream(zipFile.getInputStream(outer), ZIP_ENTRY_NAMES)) {
                    java.util.zip.ZipEntry inner;
                    int guard = 0;
                    while ((inner = zis.getNextEntry()) != null && guard++ < 50000) {
                        if (!inner.isDirectory()) {
                            out.add(prefix + ArchiveEntryUtils.normalizeEntryPath(inner.getName()));
                        }
                    }
                }
            } catch (Exception e) {
                log.warn("枚举嵌套归档失败 outer={} fileUuid={}: {}", outerEntryName, fileUuid, e.getMessage());
            }
        }
        return out;
    }

    /**
     * 读取文本条目全文(UTF-8);条目缺失、超 {@code maxBytes} 或会话不可用返回 null。
     */
    public com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle readEntryRange(
            String entryName, int startLine, int startColumn, int endLine, int maxChars) {
        return readEvidence(entryName, startLine, startColumn, endLine, maxChars, null, null);
    }

    public com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle readEntryMethod(
            String entryName, String methodName, Integer anchorLine, int maxChars) {
        return readEvidence(entryName, 1, 1, Integer.MAX_VALUE, maxChars, methodName, anchorLine);
    }

    public com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle readEntryByteRange(
            String entryName, int byteStart, int byteEndExclusive, int maxChars) {
        return readEvidence(entryName, 1, 1, Integer.MAX_VALUE, maxChars, null, null, byteStart, byteEndExclusive);
    }

    public long sourceEntrySize(String entryName) {
        if (!isZipReady() || entryName == null || entryName.startsWith("/") || entryName.contains("\\")
                || Arrays.asList(entryName.split("/")).contains("..")) return -1;
        synchronized (zipLock) {
            ZipEntry entry = zipFile.getEntry(entryName);
            return entry == null || entry.isDirectory() ? -1 : entry.getSize();
        }
    }

    private com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle readEvidence(
            String entryName, int startLine, int startColumn, int endLine, int maxChars,
            String methodName, Integer anchorLine) {
        return readEvidence(entryName, startLine, startColumn, endLine, maxChars, methodName, anchorLine, null, null);
    }

    private com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle readEvidence(
            String entryName, int startLine, int startColumn, int endLine, int maxChars,
            String methodName, Integer anchorLine, Integer byteStart, Integer byteEndExclusive) {
        String artifactRef = boundArtifactRef == null ? fileUuid : boundArtifactRef;
        if (entryName == null || entryName.startsWith("/") || entryName.contains("\\")
                || Arrays.asList(entryName.split("/")).contains("..")) {
            return com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle.failure(
                    artifactRef, entryName, "ERROR", "INVALID_PATH");
        }
        if (!isZipReady()) {
            return com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle.failure(
                    artifactRef, entryName, "ERROR", "ARCHIVE_UNAVAILABLE");
        }
        synchronized (zipLock) {
            ZipEntry entry = zipFile.getEntry(entryName);
            if (entry == null || entry.isDirectory()) {
                return com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle.failure(
                        artifactRef, entryName, "NOT_FOUND", "ENTRY_NOT_FOUND");
            }
            try (InputStream input = zipFile.getInputStream(entry)) {
                byte[] bytes = readEntryBytes(input, 16 * 1024 * 1024);
                com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle result = byteStart != null
                        ? com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle.fromByteRange(
                                artifactRef, entryName, bytes, byteStart, byteEndExclusive, Math.max(1, Math.min(maxChars, 24000)))
                        : methodName == null
                        ? com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle.fromSource(
                                artifactRef, entryName, bytes, startLine, startColumn, endLine,
                                Math.max(1, Math.min(maxChars, 24000)))
                        : com.codeaudit.code_audit_backend.audit.ai.evidence.SourceMethodResolver.resolve(
                                artifactRef, entryName, bytes, methodName, anchorLine, maxChars, methodBoundaries);
                result.setSnapshotId(boundSnapshotId);
                return result;
            } catch (Exception exception) {
                return com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle.failure(
                        artifactRef, entryName, "ERROR", "SOURCE_READ_FAILED_OR_LIMITED");
            }
        }
    }

    public String readEntryText(String entryName, long maxBytes) {
        if (!isZipReady() || entryName == null || entryName.trim().isEmpty()) {
            return null;
        }
        synchronized (zipLock) {
            try {
                ZipEntry entry = ArchiveEntryUtils.findZipEntry(zipFile, entryName);
                if (entry == null || entry.isDirectory()) {
                    return null;
                }
                try (InputStream in = zipFile.getInputStream(entry)) {
                    byte[] bytes = readEntryBytes(in, (int) Math.min(maxBytes, Integer.MAX_VALUE));
                    return new String(bytes, StandardCharsets.UTF_8);
                }
            } catch (EntryTooLargeException e) {
                // 超限是调用方预期内的结果（返回 null，由调用方决定窗口化读取或跳过），不是故障：
                // 不打 WARN。巡检入口源码超 24KB 时每次开审都先走到这里再窗口化读取，
                // 一夜数千条告警会把限流、超时这类真实信号淹没（2026-12-16 实测 8214 行日志里 7342 行）
                log.debug("文本条目超过读取上限 entry={} fileUuid={} maxBytes={}", entryName, fileUuid, e.maxBytes);
                return null;
            } catch (Exception e) {
                log.warn("读取文本条目失败 entry={} fileUuid={}: {}", entryName, fileUuid, e.getMessage());
                return null;
            }
        }
    }

    /**
     * round2 修复（2026-11-17，miss-analysis 杠杆 3）：入口源码超限的窗口化读取。
     * 大文件（实测 Umbraco ContentController.cs 139KB &gt; 巡检 24KB 上限）此前整读 fail-hard
     * 返回 null，巡检整条 skipped（「入口源码不可得」）。改为按入口锚点行窗口读取：
     * 锚点前 120 行上下文起向后累计至 {@code maxChars}；文件本体超硬顶（512KB/8×max 取大）
     * 仍可提取窗口（流式截断，不弃读）。硬顶内全量小于上限时等价于 {@link #readEntryText}。
     */
    public String readEntryTextWindowed(String entryName, int maxChars, int anchorLine) {
        if (!isZipReady() || entryName == null || entryName.trim().isEmpty()) {
            return null;
        }
        synchronized (zipLock) {
            try {
                ZipEntry entry = ArchiveEntryUtils.findZipEntry(zipFile, entryName);
                if (entry == null || entry.isDirectory()) {
                    return null;
                }
                long hardCap = Math.max(512L * 1024L, 8L * maxChars);
                byte[] bytes;
                try (InputStream in = zipFile.getInputStream(entry)) {
                    bytes = readEntryBytesCapped(in, (int) Math.min(hardCap, Integer.MAX_VALUE));
                }
                String full = new String(bytes, StandardCharsets.UTF_8);
                if (full.length() <= maxChars) {
                    return full;
                }
                return windowByAnchor(full, anchorLine, maxChars);
            } catch (Exception e) {
                log.warn("窗口化读取文本条目失败 entry={} fileUuid={}: {}", entryName, fileUuid, e.getMessage());
                return null;
            }
        }
    }

    /** 流式读到 cap 即止（不抛超限——窗口提取只需局部内容，与 readEntryBytes 的 fail-hard 语义相反）。 */
    private static byte[] readEntryBytesCapped(InputStream inputStream, int cap) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int total = 0;
        int read;
        while ((read = inputStream.read(buffer)) != -1 && total < cap) {
            int take = Math.min(read, cap - total);
            output.write(buffer, 0, take);
            total += take;
        }
        return output.toByteArray();
    }

    /**
     * 纯函数：按锚点行窗口切分（包内可见供单测）。锚点前上下文至多 120 行且不超 maxChars/2 预算，
     * 锚点起向后补满 maxChars；锚点无效退化为头部窗口。总窗口体量 ≤ maxChars（标注头另计）。
     */
    static String windowByAnchor(String full, int anchorLine, int maxChars) {
        String[] lines = full.split("\n", -1);
        int total = lines.length;
        int anchor = (anchorLine >= 1 && anchorLine <= total) ? anchorLine : 1;
        int half = Math.max(1, maxChars / 2);
        int start = anchor;
        int used = 0;
        int before = Math.min(120, anchor - 1);
        for (int b = 0; b < before; b++) {
            int i = anchor - 1 - b;
            int cost = lines[i - 1].length() + 1;
            if (used + cost > half) {
                break;
            }
            used += cost;
            start = i;
        }
        int end = anchor;
        for (int i = anchor; i <= total; i++) {
            int cost = lines[i - 1].length() + 1;
            if (i > anchor && used + cost > maxChars) {
                break;
            }
            used += cost;
            end = i;
        }
        StringBuilder window = new StringBuilder();
        for (int i = start; i <= end; i++) {
            window.append(lines[i - 1]).append('\n');
        }
        StringBuilder headNote = new StringBuilder("〔源码超限已窗口化：全文件约 ").append(total)
                .append(" 行，展示第 ").append(start).append("–").append(end)
                .append(" 行（入口锚点 L").append(anchor).append(" 附近）〕\n");
        if (start > 1) {
            headNote.append("…（前略 ").append(start - 1).append(" 行）…\n");
        }
        if (end < total) {
            window.append("…（后略 ").append(total - end).append(" 行）…\n");
        }
        return headNote.append(window).toString();
    }

    /** Java 编译单元解析结果(导入用):类名 + 方法清单。 */
    public static final class JavaMethodEntry {
        @Getter private final String className;
        @Getter private final String packageName;
        @Getter private final List<CodeParser.MethodInfo> methods;

        JavaMethodEntry(String className, String packageName, List<CodeParser.MethodInfo> methods) {
            this.className = className;
            this.packageName = packageName;
            this.methods = methods;
        }
    }

    /**
     * 解析一个 Java 编译单元(.java 源码或 .class 反编译;支持 {@code outer.jar!inner.class} 嵌套形态)。
     * 返回方法级清单;条目缺失/解析失败返回 null。
     */
    public JavaMethodEntry parseJavaEntry(String entryName) {
        if (!isZipReady() || entryName == null || entryName.trim().isEmpty()) {
            return null;
        }
        synchronized (zipLock) {
            try {
                ArchiveClassContent content = loadClassContentByHint(entryName);
                if (content == null) {
                    return null;
                }
                String fullCode = content.javaSource
                        ? new String(content.bytes, StandardCharsets.UTF_8)
                        : FileUploadController.decompileClassFile(
                                content.bytes, content.entryName, content.companionClasses);
                CodeParser.ParseResult parseResult = parser.parseSourceCode(fullCode);
                if (parseResult == null || parseResult.getMethods() == null) {
                    return null;
                }
                String className = parseResult.getClassName() != null
                        ? parseResult.getClassName()
                        : content.entryName;
                List<CodeParser.MethodInfo> methods = new ArrayList<>();
                for (CodeParser.MethodInfo method : parseResult.getMethods()) {
                    if (method != null && method.getMethodBlock() != null && !method.getMethodBlock().isEmpty()) {
                        methods.add(method);
                    }
                }
                return new JavaMethodEntry(className, extractPackageName(className), methods);
            } catch (Exception e) {
                log.warn("解析 Java 条目失败 entry={} fileUuid={}: {}", entryName, fileUuid, e.getMessage());
                return null;
            }
        }
    }

    /** Go 函数声明视图(导入用,与内部 GoFunctionDecl 一一对应)。 */
    public static final class GoMethodView {
        @Getter private final String methodName;
        @Getter private final String receiver;
        @Getter private final int declarationLine;
        @Getter private final int endLine;
        @Getter private final Integer paramCount;
        @Getter private final String block;

        GoMethodView(String methodName, String receiver, int declarationLine,
                     int endLine, Integer paramCount, String block) {
            this.methodName = methodName;
            this.receiver = receiver;
            this.declarationLine = declarationLine;
            this.endLine = endLine;
            this.paramCount = paramCount;
            this.block = block;
        }
    }

    /** 解析一个 .go 条目的全部函数声明(带缓存);条目缺失/非 .go 返回空列表。 */
    public List<GoMethodView> listGoMethods(String entryName) {
        List<GoMethodView> out = new ArrayList<>();
        if (!isZipReady() || entryName == null || !isGoEntry(entryName)) {
            return out;
        }
        synchronized (zipLock) {
            try {
                ZipEntry entry = ArchiveEntryUtils.findZipEntry(zipFile, entryName);
                if (entry == null) {
                    return out;
                }
                for (GoFunctionDecl decl : goDeclsForEntry(entry)) {
                    out.add(new GoMethodView(decl.methodName, decl.receiver,
                            decl.declarationLine, decl.endLine, decl.paramCount, decl.block));
                }
            } catch (Exception e) {
                log.warn("解析 Go 条目失败 entry={} fileUuid={}: {}", entryName, fileUuid, e.getMessage());
            }
        }
        return out;
    }

    /** 读取 go.mod 声明的 module 名(找不到 go.mod 或解析失败返回 null)。 */
    public String readGoModuleName() {
        if (!isZipReady()) {
            return null;
        }
        synchronized (zipLock) {
            try {
                Enumeration<? extends ZipEntry> entries = zipFile.entries();
                while (entries.hasMoreElements()) {
                    ZipEntry entry = entries.nextElement();
                    if (entry.isDirectory()) {
                        continue;
                    }
                    String name = ArchiveEntryUtils.normalizeEntryPath(entry.getName());
                    if (!"go.mod".equals(name) && !name.endsWith("/go.mod")) {
                        continue;
                    }
                    try (InputStream in = zipFile.getInputStream(entry)) {
                        byte[] bytes = readEntryBytes(in, 64 * 1024);
                        Matcher matcher = Pattern.compile("(?m)^\\s*module\\s+(\\S+)").matcher(
                                new String(bytes, StandardCharsets.UTF_8));
                        if (matcher.find()) {
                            return matcher.group(1);
                        }
                    }
                }
            } catch (Exception e) {
                log.warn("读取 go.mod 失败 fileUuid={}: {}", fileUuid, e.getMessage());
            }
        }
        return null;
    }

    @Override
    public void close() {
        closed = true;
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

    private ClassParseCache loadClassFromZip(String classFqn, String entryHint) {
        String classRelPath = classFqn.replace('.', '/');
        try {
            ArchiveClassContent classContent = loadClassContentByHint(entryHint);
            if (classContent == null) {
                classContent = loadTopLevelClassContent(classRelPath);
            }
            // Java source has one compilation-unit file for an outer class and all of its inner
            // classes. A JNI request uses Outer$Inner, so retry the enclosing source file.
            if (classContent == null) {
                String enclosingClassRelPath = enclosingTopLevelClassRelPath(classRelPath);
                if (enclosingClassRelPath != null) {
                    classContent = loadTopLevelClassContent(enclosingClassRelPath);
                }
            }
            if (classContent == null) {
                classContent = loadNestedArchiveClassContent(classRelPath);
            }
            if (classContent == null) {
                String enclosingClassRelPath = enclosingTopLevelClassRelPath(classRelPath);
                if (enclosingClassRelPath != null) {
                    classContent = loadNestedArchiveClassContent(enclosingClassRelPath);
                }
            }
            if (classContent == null) {
                return null;
            }
            String fullCode = classContent.javaSource
                    ? new String(classContent.bytes, StandardCharsets.UTF_8)
                    : FileUploadController.decompileClassFile(
                            classContent.bytes,
                            classContent.entryName,
                            classContent.companionClasses);
            if (fullCode == null || fullCode.trim().isEmpty()) {
                // TODO-150（AVUL-SAST-00016630 排障）：反编译空产物此前静默表现为「未找到实现」，
                // 与 UI 查看器可见源码矛盾且无从定位——带上类名/条目告警
                log.warn("类反编译产物为空 classFqn={} entry={} javaSource={} fileUuid={}",
                        classFqn, classContent.entryName, classContent.javaSource, fileUuid);
                return null;
            }
            CodeParser.ParseResult parseResult = parser.parseSourceCode(fullCode);
            if (parseResult.getMethods() == null || parseResult.getMethods().isEmpty()) {
                // TODO-150：AST 解析零方法块（接口/常量类之外多为解析失败）——正是审计帧
                // MISSING、补码 miss 而 UI 直显反编译文本可见的根因形态，带类名告警便于定位
                if (fullCode.length() >= 1000) {
                    log.warn("类源码 AST 解析未产出方法块 classFqn={} entry={} javaSource={} codeChars={} fileUuid={}",
                            classFqn, classContent.entryName, classContent.javaSource, fullCode.length(), fileUuid);
                }
            }
            String resolvedClassName = parseResult.getClassName() != null ? parseResult.getClassName() : classFqn;
            String packageName = extractPackageName(resolvedClassName);
            Map<String, String> blocks = new HashMap<>();
            Map<String, String> methodBlocksByName = new HashMap<>();
            Map<String, String> methodLogicalIdsByName = new HashMap<>();
            java.util.Set<String> ambiguousMethodNames = new java.util.HashSet<>();
            if (parseResult.getMethods() != null) {
                for (CodeParser.MethodInfo methodinfo : parseResult.getMethods()) {
                    if (methodinfo.getMethodBlock() == null || methodinfo.getMethodBlock().isEmpty()) {
                        continue;
                    }
                    for (String key : CallChainSignatureUtils.indexKeysForMethod(
                            resolvedClassName, methodinfo, packageName)) {
                        blocks.put(key, methodinfo.getMethodBlock());
                    }
                    String methodName = methodinfo.getName();
                    String primary = CallChainSignatureUtils.generateFullJvmKey(
                            resolvedClassName,
                            methodinfo.getName(),
                            paramTypesFromMethod(methodinfo),
                            methodinfo.getReturnType());
                    if (!ambiguousMethodNames.contains(methodName)) {
                        String previous = methodBlocksByName.put(methodName, methodinfo.getMethodBlock());
                        methodLogicalIdsByName.put(methodName, primary);
                        if (previous != null && !previous.equals(methodinfo.getMethodBlock())) {
                            methodBlocksByName.remove(methodName);
                            methodLogicalIdsByName.remove(methodName);
                            ambiguousMethodNames.add(methodName);
                        }
                    }
                    registerConstructorAliases(blocks, resolvedClassName, methodinfo.getName(),
                            primary, methodinfo.getMethodBlock());
                }
            }
            return new ClassParseCache(
                    resolvedClassName,
                    Collections.unmodifiableMap(blocks),
                    Collections.unmodifiableMap(methodBlocksByName),
                    Collections.unmodifiableMap(methodLogicalIdsByName));
        } catch (Exception e) {
            log.warn("加载类失败 classFqn={} fileUuid={}: {}", classFqn, fileUuid, e.getMessage());
            return null;
        }
    }

    private ArchiveClassContent loadClassContentByHint(String entryHint) throws IOException {
        if (entryHint == null || entryHint.trim().isEmpty()) {
            return null;
        }
        String normalized = ArchiveEntryUtils.normalizeEntryPath(entryHint);
        int nestedSeparator = normalized.indexOf('!');
        if (nestedSeparator >= 0) {
            String outerName = normalized.substring(0, nestedSeparator);
            String innerName = normalized.substring(nestedSeparator + 1);
            ZipEntry nestedArchive = ArchiveEntryUtils.findZipEntry(zipFile, outerName);
            if (nestedArchive == null) {
                return null;
            }
            try (InputStream nestedInput = zipFile.getInputStream(nestedArchive)) {
                return findNestedEntryByHint(nestedInput, innerName);
            }
        }
        ZipEntry direct = ArchiveEntryUtils.findZipEntry(zipFile, normalized);
        if (direct == null || direct.isDirectory()) {
            return null;
        }
        boolean javaSource = normalized.toLowerCase(Locale.ROOT).endsWith(".java");
        try (InputStream inputStream = zipFile.getInputStream(direct)) {
            return new ArchiveClassContent(
                    readEntryBytes(inputStream, MAX_CLASS_ENTRY_BYTES),
                    javaSource,
                    direct.getName(),
                    javaSource
                            ? Collections.<String, byte[]>emptyMap()
                            : loadTopLevelCompanionClasses(direct.getName()));
        }
    }

    private static ArchiveClassContent findNestedEntryByHint(InputStream nestedInput, String entryHint)
            throws IOException {
        String normalizedHint = ArchiveEntryUtils.normalizeEntryPath(entryHint);
        boolean javaSource = normalizedHint.toLowerCase(Locale.ROOT).endsWith(".java");
        byte[] targetBytes = null;
        String targetEntryName = null;
        Map<String, byte[]> companions = new HashMap<>();
        try (ZipInputStream zis = new ZipInputStream(nestedInput, ZIP_ENTRY_NAMES)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                if (entry.isDirectory()) {
                    zis.closeEntry();
                    continue;
                }
                String name = ArchiveEntryUtils.normalizeEntryPath(entry.getName());
                if (name.equals(normalizedHint) || name.endsWith("/" + normalizedHint)) {
                    targetBytes = readEntryBytes(zis, MAX_CLASS_ENTRY_BYTES);
                    targetEntryName = name;
                } else if (!javaSource && isCompanionClass(name, normalizedHint)) {
                    companions.put(name, readEntryBytes(zis, MAX_CLASS_ENTRY_BYTES));
                }
                zis.closeEntry();
            }
        }
        return targetBytes == null
                ? null
                : new ArchiveClassContent(
                        targetBytes,
                        javaSource,
                        targetEntryName,
                        javaSource ? Collections.<String, byte[]>emptyMap() : companions);
    }

    private ArchiveClassContent loadTopLevelClassContent(String classRelPath) throws IOException {
        ZipEntry zipEntry = ArchiveEntryUtils.findZipEntry(zipFile, classRelPath + ".class");
        boolean javaSource = false;
        if (zipEntry == null) {
            zipEntry = ArchiveEntryUtils.findZipEntry(zipFile, classRelPath + ".java");
            javaSource = zipEntry != null;
        }
        if (zipEntry == null) {
            return null;
        }
        try (InputStream inputStream = zipFile.getInputStream(zipEntry)) {
            return new ArchiveClassContent(
                    readEntryBytes(inputStream, MAX_CLASS_ENTRY_BYTES),
                    javaSource,
                    zipEntry.getName(),
                    javaSource
                            ? Collections.<String, byte[]>emptyMap()
                            : loadTopLevelCompanionClasses(zipEntry.getName()));
        }
    }

    private static String enclosingTopLevelClassRelPath(String classRelPath) {
        if (classRelPath == null) {
            return null;
        }
        int separator = classRelPath.indexOf('$');
        return separator > 0 ? classRelPath.substring(0, separator) : null;
    }

    private Map<String, byte[]> loadTopLevelCompanionClasses(String targetEntryName) throws IOException {
        Map<String, byte[]> companions = new HashMap<>();
        Enumeration<? extends ZipEntry> entries = zipFile.entries();
        while (entries.hasMoreElements()) {
            ZipEntry entry = entries.nextElement();
            if (entry.isDirectory() || !isCompanionClass(entry.getName(), targetEntryName)) {
                continue;
            }
            try (InputStream inputStream = zipFile.getInputStream(entry)) {
                companions.put(
                        ArchiveEntryUtils.normalizeEntryPath(entry.getName()),
                        readEntryBytes(inputStream, MAX_CLASS_ENTRY_BYTES));
            }
        }
        return companions;
    }

    /**
     * 调用图会扫描 BOOT-INF/lib、WEB-INF/lib 等依赖 JAR；AI 审计提取代码时必须使用相同范围。
     */
    private ArchiveClassContent loadNestedArchiveClassContent(String classRelPath) {
        NestedArchiveClass located = locateNestedArchiveClassContent(classRelPath);
        return located == null ? null : located.content;
    }

    /** 在内嵌 jar / war 中定位并读取类内容，连同所在归档条目名一并返回（证据定位需要归档名）。 */
    private NestedArchiveClass locateNestedArchiveClassContent(String classRelPath) {
        for (String nestedArchiveName : getNestedArchiveEntryNames()) {
            ZipEntry nestedArchiveEntry = zipFile.getEntry(nestedArchiveName);
            if (nestedArchiveEntry == null) {
                continue;
            }
            try (InputStream nestedInput = zipFile.getInputStream(nestedArchiveEntry)) {
                ArchiveClassContent content = findClassInNestedArchive(nestedInput, classRelPath);
                if (content != null) {
                    log.debug("从依赖归档加载调用链类 fileUuid={} archive={} entry={}",
                            fileUuid, nestedArchiveName, content.entryName);
                    return new NestedArchiveClass(nestedArchiveName, content);
                }
            } catch (Exception e) {
                log.debug("跳过无法读取的依赖归档 fileUuid={} archive={}: {}",
                        fileUuid, nestedArchiveName, e.getMessage());
            }
        }
        return null;
    }

    private List<String> getNestedArchiveEntryNames() {
        if (nestedArchiveEntryNames != null) {
            return nestedArchiveEntryNames;
        }
        List<String> names = new ArrayList<>();
        Enumeration<? extends ZipEntry> entries = zipFile.entries();
        while (entries.hasMoreElements()) {
            ZipEntry entry = entries.nextElement();
            if (entry.isDirectory()) {
                continue;
            }
            String name = ArchiveEntryUtils.normalizeEntryPath(entry.getName());
            String lower = name.toLowerCase(Locale.ROOT);
            if (lower.endsWith(".jar") || lower.endsWith(".war")) {
                names.add(entry.getName());
            }
        }
        nestedArchiveEntryNames = Collections.unmodifiableList(names);
        return nestedArchiveEntryNames;
    }

    private static ArchiveClassContent findClassInNestedArchive(
            InputStream nestedInput,
            String classRelPath) throws IOException {
        String classPath = classRelPath + ".class";
        String javaPath = classRelPath + ".java";
        byte[] bestClassBytes = null;
        String bestClassEntryName = null;
        byte[] bestJavaBytes = null;
        String bestJavaEntryName = null;
        Map<String, byte[]> companions = new HashMap<>();
        try (ZipInputStream zis = new ZipInputStream(nestedInput, ZIP_ENTRY_NAMES)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                if (entry.isDirectory()) {
                    zis.closeEntry();
                    continue;
                }
                String name = ArchiveEntryUtils.normalizeEntryPath(entry.getName());
                if (matchesClassPath(name, classPath)) {
                    byte[] candidate = readEntryBytes(zis, MAX_CLASS_ENTRY_BYTES);
                    if (bestClassEntryName == null || name.length() < bestClassEntryName.length()) {
                        bestClassBytes = candidate;
                        bestClassEntryName = name;
                    }
                } else if (matchesClassPath(name, javaPath)) {
                    byte[] candidate = readEntryBytes(zis, MAX_CLASS_ENTRY_BYTES);
                    if (bestJavaEntryName == null || name.length() < bestJavaEntryName.length()) {
                        bestJavaBytes = candidate;
                        bestJavaEntryName = name;
                    }
                } else if (isCompanionForClassPath(name, classRelPath)) {
                    companions.put(name, readEntryBytes(zis, MAX_CLASS_ENTRY_BYTES));
                }
                zis.closeEntry();
            }
        }
        if (bestClassBytes != null) {
            return new ArchiveClassContent(
                    bestClassBytes, false, bestClassEntryName, companions);
        }
        if (bestJavaBytes != null) {
            return new ArchiveClassContent(
                    bestJavaBytes,
                    true,
                    bestJavaEntryName,
                    Collections.<String, byte[]>emptyMap());
        }
        return null;
    }

    private static boolean matchesClassPath(String entryName, String expectedPath) {
        return entryName.equals(expectedPath) || entryName.endsWith("/" + expectedPath);
    }

    private static boolean isCompanionForClassPath(String entryName, String classRelPath) {
        String targetClassPath = classRelPath + ".class";
        return isCompanionClass(entryName, targetClassPath);
    }

    private static boolean isCompanionClass(String candidateEntryName, String targetEntryName) {
        String candidate = ArchiveEntryUtils.normalizeEntryPath(candidateEntryName);
        String target = ArchiveEntryUtils.normalizeEntryPath(targetEntryName);
        if (!candidate.endsWith(".class") || !target.endsWith(".class") || candidate.equals(target)) {
            return false;
        }
        String targetClass = target.substring(0, target.length() - ".class".length());
        int innerSeparator = targetClass.indexOf('$');
        String outerClass = innerSeparator >= 0
                ? targetClass.substring(0, innerSeparator)
                : targetClass;
        String candidateClass = candidate.substring(0, candidate.length() - ".class".length());
        return candidateClass.equals(outerClass)
                || candidateClass.startsWith(outerClass + "$")
                || candidateClass.endsWith("/" + outerClass)
                || candidateClass.contains("/" + outerClass + "$");
    }

    private static byte[] readEntryBytes(InputStream inputStream, int maxBytes) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int total = 0;
        int read;
        while ((read = inputStream.read(buffer)) != -1) {
            total += read;
            if (total > maxBytes) {
                throw new EntryTooLargeException(maxBytes);
            }
            output.write(buffer, 0, read);
        }
        return output.toByteArray();
    }

    /** 条目超过调用方给的读取上限。消息沿用「entry exceeds max size」——源码条目同样会走到这里，不再写 class。 */
    private static final class EntryTooLargeException extends IOException {
        private final int maxBytes;

        EntryTooLargeException(int maxBytes) {
            super("entry exceeds max size: " + maxBytes);
            this.maxBytes = maxBytes;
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
        final Map<String, String> uniqueMethodBlocksByName;
        final Map<String, String> uniqueMethodLogicalIdsByName;

        ClassParseCache(String resolvedClassName,
                        Map<String, String> methodBlocksByJni,
                        Map<String, String> uniqueMethodBlocksByName,
                        Map<String, String> uniqueMethodLogicalIdsByName) {
            this.resolvedClassName = resolvedClassName;
            this.methodBlocksByJni = methodBlocksByJni;
            this.uniqueMethodBlocksByName = uniqueMethodBlocksByName;
            this.uniqueMethodLogicalIdsByName = uniqueMethodLogicalIdsByName;
        }
    }

    /** 内嵌归档内的类内容及其所在归档条目（顶层归档内的相对名）。 */
    private static final class NestedArchiveClass {
        final String archiveEntryName;
        final ArchiveClassContent content;

        NestedArchiveClass(String archiveEntryName, ArchiveClassContent content) {
            this.archiveEntryName = archiveEntryName;
            this.content = content;
        }
    }

    private static final class ArchiveClassContent {
        final byte[] bytes;
        final boolean javaSource;
        final String entryName;
        final Map<String, byte[]> companionClasses;

        ArchiveClassContent(byte[] bytes,
                            boolean javaSource,
                            String entryName,
                            Map<String, byte[]> companionClasses) {
            this.bytes = bytes;
            this.javaSource = javaSource;
            this.entryName = entryName;
            this.companionClasses = companionClasses;
        }
    }

    static String extractPackageName(String classFqn) {
        if (classFqn == null) {
            return "";
        }
        int lastDot = classFqn.lastIndexOf('.');
        return lastDot > 0 ? classFqn.substring(0, lastDot) : "";
    }

    /** 签名取类名 FQN 的规范实现（Phase 2 起 JavaMethodHintResolver/SupplementMethodService 副本统一委托此处）。 */
    public static String classFqnFromSignature(String sig) {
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
