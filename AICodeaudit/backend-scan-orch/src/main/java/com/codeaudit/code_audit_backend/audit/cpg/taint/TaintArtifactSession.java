package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.service.ClassDecompileCacheService;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveClassContext;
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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicLong;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import static com.codeaudit.code_audit_backend.utils.archive.ZipEntryCharsets.ZIP_ENTRY_NAMES;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveZips;

/**
 * 单次污点追踪扫描的制品会话：共享 ZipFile 与类级 ParseResult 缓存，避免重复 IO/反编译/解析。
 *
 * <p>TODO-137：类加载临界区拆分——{@code synchronized(zipFile)} 只包 zip IO，
 * CFR 反编译 + AST 解析在锁外执行（并发安全依据见 docs/污点阶段AST解析并行化方案.md §2），
 * 并受 chunk 化在飞体量准入（{@link ParseBudget}）约束：大类自动压低在飞并发。
 */
public final class TaintArtifactSession implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(TaintArtifactSession.class);

    private static final int MAX_CLASS_ENTRY_BYTES = 256 * 1024 * 1024;

    /** 在飞源码字符预算默认值（TODO-137 §6.2；可经 open(...) 重载覆盖）。 */
    static final long DEFAULT_INFLIGHT_SOURCE_CHARS = 128L * 1024L * 1024L;

    /** .class 反编译产物相对字节码的膨胀估计（准入估算用，宁保守勿冒进）。 */
    static final int DECOMPILE_EXPANSION_ESTIMATE = 8;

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
    /**
     * TODO-140 收尾：扫描期反编译归档上下文——CFR 跨类引用经本会话制品解析
     * （平铺条目 + 嵌套 jar 懒解析），取代此前四参 getOrDecompile 的无上下文降级反编译。
     * 会话内多链并行反编译共享（classBytes 串行化），close 时随会话释放。
     */
    private final ArchiveClassContext archiveClassContext;
    private final Map<String, ClassSource> cacheByFqn = new ConcurrentHashMap<String, ClassSource>();
    private final Map<String, Boolean> missingByFqn = new ConcurrentHashMap<String, Boolean>();
    /** L8：zip 条目索引（会话建立时一次构建），避免每个类加载都全量遍历条目。 */
    private final Map<String, ZipEntry> entryIndex = new HashMap<String, ZipEntry>();
    /** L8：伴生内部类索引（外部类路径 → 该类及内部类条目），替代逐类全表扫描。 */
    private final Map<String, List<ZipEntry>> companionIndex = new HashMap<String, List<ZipEntry>>();
    private List<String> nestedArchiveEntryNames;

    /** TODO-137：在飞体量准入（锁外反编译+解析段的并发内存护栏）。 */
    private final ParseBudget parseBudget;

    /** TODO-137 S3：会话级加载统计（close 时一次性 INFO，event=taint.artifact-load）。 */
    private final AtomicLong loads = new AtomicLong();
    private final AtomicLong cacheHits = new AtomicLong();
    private final AtomicLong missingCount = new AtomicLong();
    private final AtomicLong duplicateLoads = new AtomicLong();
    private final AtomicLong decompileCount = new AtomicLong();

    private TaintArtifactSession(ArchiveReadHandle handle,
                                 ZipFile zipFile,
                                 String artifactKey,
                                 ClassDecompileCacheService classDecompileCacheService,
                                 long inflightSourceCharsBudget) {
        this.handle = handle;
        this.zipFile = zipFile;
        this.parser = new DefaultCodeParser();
        this.artifactKey = artifactKey;
        this.classDecompileCacheService = classDecompileCacheService;
        this.parseBudget = new ParseBudget(inflightSourceCharsBudget);
        this.archiveClassContext = new ArchiveClassContext(handle.getEffectivePath(), null);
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
        return open(uploadFilePath, filename, classDecompileCacheService, DEFAULT_INFLIGHT_SOURCE_CHARS);
    }

    /** TODO-137：带在飞预算的开门重载（污点引擎从 TaintTrackingProperties 透传；测试用小预算验证准入）。 */
    public static TaintArtifactSession open(String uploadFilePath,
                                            String filename,
                                            ClassDecompileCacheService classDecompileCacheService,
                                            long inflightSourceCharsBudget) throws IOException {
        Path filePath = Paths.get(uploadFilePath, filename);
        ArchiveReadHandle handle = ArchiveResolver.resolveForRead(filePath);
        try {
            // M7 修复：new ZipFile 抛异常时必须关闭 handle（可能持有解压临时目录），否则资源泄漏
            ZipFile zipFile = ArchiveZips.open(handle.getEffectivePath().toFile());
            return new TaintArtifactSession(handle, zipFile, filename, classDecompileCacheService,
                    inflightSourceCharsBudget);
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
        String fqn = fqnOfMethodEntry(methodLogicalEntry);
        if (fqn == null) {
            return null;
        }
        loads.incrementAndGet();

        // TODO-137：快路径无锁读（ConcurrentHashMap）
        ClassSource cached = cacheByFqn.get(fqn);
        if (cached != null) {
            cacheHits.incrementAndGet();
            return cached;
        }
        if (missingByFqn.containsKey(fqn)) {
            cacheHits.incrementAndGet();
            return null;
        }

        final ClassArtifactContent content;
        String basePath = fqn.replace('.', '/');
        synchronized (zipFile) {
            // double-check：并发首载的后来者在此直接拿到先到者结果
            cached = cacheByFqn.get(fqn);
            if (cached != null) {
                cacheHits.incrementAndGet();
                return cached;
            }
            if (missingByFqn.containsKey(fqn)) {
                cacheHits.incrementAndGet();
                return null;
            }
            ClassArtifactContent resolved = loadTopLevelContent(basePath);
            if (resolved == null) {
                resolved = loadNestedArchiveContent(basePath);
            }
            if (resolved == null) {
                missingByFqn.putIfAbsent(fqn, Boolean.TRUE);
                missingCount.incrementAndGet();
                return null;
            }
            content = resolved;
        }

        // 临界区②（锁外）：在飞准入 + CFR 反编译 + AST 解析。
        // TODO-140 收尾：getOrDecompile 换五参版注入归档上下文（缓存键自动加 |ctx 隔离旧结果），
        // 跨类引用由制品解析——降级反编译（Could not load 注释体）导致的方法列表为空、
        // 逐跳被 OVERLOAD_SKIP 过滤的断链路径由此收窄为「真缺类」。
        int permits = parseBudget.permitsFor(estimatedSourceChars(content));
        parseBudget.acquire(permits);
        final String fullCode;
        final CodeParser.ParseResult parseResult;
        try {
            fullCode = content.javaSource
                    ? new String(content.bytes, StandardCharsets.UTF_8)
                    : classDecompileCacheService.getOrDecompile(
                            artifactKey, content.entryName, content.bytes, content.companionClasses,
                            archiveClassContext::classBytes);
            parseResult = parser.parseSourceCode(fullCode);
        } finally {
            parseBudget.release(permits);
        }
        ClassSource source = new ClassSource(fullCode, parseResult);

        ClassSource winner = cacheByFqn.putIfAbsent(fqn, source);
        if (winner != null) {
            duplicateLoads.incrementAndGet();
            return winner;
        }
        if (!content.javaSource) {
            decompileCount.incrementAndGet();
        }
        return source;
    }

    /**
     * 方法逻辑键 → 类 FQN。与 loadForMethodEntry 历史解析口径逐字同源（TODO-137 抽出公共实现，
     * 预热侧 FQN 收集复用，禁止出现第二份拷贝）。
     *
     * @return null = 入口格式无效（空/无类前缀），调用方按缺类处理
     */
    public static String fqnOfMethodEntry(String methodLogicalEntry) {
        if (methodLogicalEntry == null || methodLogicalEntry.isEmpty()) {
            return null;
        }
        int lastDotIdx = methodLogicalEntry.lastIndexOf('.');
        if (lastDotIdx <= 0) {
            return null;
        }
        return methodLogicalEntry.substring(0, lastDotIdx);
    }

    /** 在飞准入的体量估算：.java 用字节近似字符；.class 按反编译膨胀系数放大（宁保守）。 */
    private static long estimatedSourceChars(ClassArtifactContent content) {
        return content.javaSource
                ? content.bytes.length
                : (long) content.bytes.length * DECOMPILE_EXPANSION_ESTIMATE;
    }

    /** TODO-137 §6.2：测试与运维口径的会话加载统计快照。 */
    Map<String, Long> statsSnapshot() {
        Map<String, Long> stats = new LinkedHashMap<String, Long>();
        stats.put("loads", loads.get());
        stats.put("cacheHits", cacheHits.get());
        stats.put("missing", missingCount.get());
        stats.put("duplicateLoads", duplicateLoads.get());
        stats.put("decompile", decompileCount.get());
        return stats;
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

        try (ZipInputStream zis = new ZipInputStream(nestedInput, ZIP_ENTRY_NAMES)) {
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

    /**
     * TODO-137 §6.2：chunk 化在飞体量准入。预算按源码字符折算成固定 chunk 的许可数，
     * 大类（反编译产物可近 2MB）自动多占许可 → 在飞并发被压低；单类许可上限 clamp 到总许可数，
     * 保证独跑的超预算大类永远拿得到至少全部许可，不会自锁。
     *
     * <p>并发语义：acquire 在退出 zipFile 锁之后调用、release 不持任何锁——锁序唯一，
     * 预算紧张时等待线程不占住 zip 临界区（方案 §4.2 不变量 2）。</p>
     */
    static final class ParseBudget {
        static final int CHUNK_CHARS = 256 * 1024;

        private final Semaphore permits;
        private final int maxPermits;

        ParseBudget(long budgetChars) {
            long chunks = Math.max(1, budgetChars / CHUNK_CHARS);
            this.maxPermits = (int) Math.min(Integer.MAX_VALUE, chunks);
            this.permits = new Semaphore(this.maxPermits);
        }

        /** 该体量应占的许可数：[1, maxPermits]，向上取整。 */
        int permitsFor(long sourceChars) {
            if (sourceChars <= CHUNK_CHARS) {
                return 1;
            }
            long chunks = (sourceChars + CHUNK_CHARS - 1) / CHUNK_CHARS;
            return (int) Math.max(1, Math.min(chunks, maxPermits));
        }

        void acquire(int permitCount) throws IOException {
            try {
                permits.acquire(permitCount);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new IOException("解析在飞预算等待被中断");
            }
        }

        /** 非阻塞尝试（测试与探测用）。 */
        boolean tryAcquire(int permitCount) {
            return permits.tryAcquire(permitCount);
        }

        void release(int permitCount) {
            permits.release(permitCount);
        }
    }

    @Override
    public void close() throws IOException {
        Map<String, Long> stats = statsSnapshot();
        try {
            archiveClassContext.close();
        } finally {
            try {
                zipFile.close();
            } finally {
                handle.close();
            }
        }
        // TODO-137 S3：会话级一次性统计（duplicateLoads 高 = 预热未覆盖或链并发踩同一类）
        log.info("event=taint.artifact-load loads={} cacheHits={} missing={} duplicateLoads={} decompile={}",
                stats.get("loads"), stats.get("cacheHits"), stats.get("missing"),
                stats.get("duplicateLoads"), stats.get("decompile"));
    }
}
