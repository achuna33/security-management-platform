package com.codeaudit.code_audit_backend.utils.archive;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;
import static com.codeaudit.code_audit_backend.utils.archive.ZipEntryCharsets.ZIP_ENTRY_NAMES;

/**
 * TODO-140：制品归档类上下文——CFR 归档查找委托（AutoCloseable 释放持有的 ZipFile）。
 * 自 FileUploadController 抽出为共享工具：查看期反编译与扫描期污点会话（TaintArtifactSession）
 * 共用同一实现，禁止出现第二份拷贝。
 *
 * <p>entryIndexLookup 非空（类名索引可用）：{@code a/b/C.class} → dotted → 索引条目
 * （平铺或 {@code 嵌套.jar!内部条目}）→ 字节；为空时退化直查：外层条目
 * （含 BOOT-INF/classes 等前缀）→ 逐个嵌套 jar 懒解析（预算内）。
 * 结果记忆化 + 类数/字节预算。</p>
 *
 * <p>线程安全：扫描期一个会话内多条链并行反编译共享同一实例，
 * {@link #classBytes}/{@link #close} 以实例为锁串行化（查找为短 zip 读，串行开销可接受）。</p>
 */
public final class ArchiveClassContext implements AutoCloseable {
    private static final int MAX_CLASSES = 512;
    private static final long MAX_NESTED_BYTES = 64L * 1024 * 1024;
    private static final String[] DIRECT_PREFIXES = {"", "BOOT-INF/classes/", "WEB-INF/classes/"};

    private final Path archivePath;
    private final Function<String, String> entryIndexLookup;
    private final Map<String, byte[]> memo = new HashMap<>();
    private final Map<String, Map<String, byte[]>> nestedJars = new HashMap<>();
    private final java.util.List<String> nestedJarNames = new ArrayList<>();
    private int nestedCursor;
    private long nestedBytesLoaded;
    private ZipFile zip;
    private boolean zipOpenFailed;

    public ArchiveClassContext(Path archivePath,
            Function<String, String> entryIndexLookup) {
        this.archivePath = archivePath;
        this.entryIndexLookup = entryIndexLookup;
    }

    /** a/b/C.class → 字节；未命中/超预算返回 null。 */
    public synchronized byte[] classBytes(String classResourcePath) {
        if (classResourcePath == null || !classResourcePath.endsWith(".class")) {
            return null;
        }
        String path = normalizeVersionedPath(classResourcePath);
        byte[] hit = memo.get(path);
        if (hit != null) {
            return hit;
        }
        if (memo.size() >= MAX_CLASSES) {
            return null;
        }
        byte[] bytes = null;
        if (entryIndexLookup != null) {
            String indexed = null;
            try {
                indexed = entryIndexLookup.apply(toDotted(path));
            } catch (RuntimeException ignored) {
                indexed = null;
            }
            if (indexed != null && !indexed.isEmpty()) {
                bytes = readIndexedEntry(indexed);
            }
        }
        if (bytes == null) {
            bytes = readDirect(path);
        }
        if (bytes != null && bytes.length > 0) {
            memo.put(path, bytes);
            return bytes;
        }
        return null;
    }

    /** 索引条目读取：含 '!' 为嵌套（嵌套.jar!内部条目），否则平铺条目。 */
    private byte[] readIndexedEntry(String indexedEntry) {
        int bang = indexedEntry.indexOf('!');
        if (bang <= 0 || bang >= indexedEntry.length() - 1) {
            return readZipEntry(indexedEntry);
        }
        String nestedJarName = indexedEntry.substring(0, bang);
        String classEntry = indexedEntry.substring(bang + 1);
        Map<String, byte[]> nested = loadNestedJar(nestedJarName);
        return nested != null ? nested.get(classEntry) : null;
    }

    /** 平铺直查：外层条目（常见 classes 前缀逐一尝试）→ 嵌套 jar 懒扫描。 */
    private byte[] readDirect(String path) {
        ZipFile z = zip();
        if (z == null) {
            return null;
        }
        for (String prefix : DIRECT_PREFIXES) {
            byte[] hit = readZipEntry(prefix + path);
            if (hit != null) {
                return hit;
            }
        }
        return scanNestedJars(path);
    }

    /** 逐个懒解析嵌套 jar 直至命中；已解析的按名记忆化。 */
    private byte[] scanNestedJars(String path) {
        ZipFile z = zip();
        if (z == null) {
            return null;
        }
        if (nestedJarNames.isEmpty()) {
            java.util.Enumeration<? extends ZipEntry> entries = z.entries();
            while (entries.hasMoreElements()) {
                String name = entries.nextElement().getName();
                if (name.endsWith(".jar") || name.endsWith(".war")) {
                    nestedJarNames.add(name);
                }
            }
        }
        // 已加载嵌套 jar 先查内存缓存：此前查找（如 JDK 类兜底未命中）已把游标推进到底时，
        // 后续查找不得因游标到头而错过已加载 jar 内的类（原版游标只前进不回看的漏查缺陷）
        for (Map<String, byte[]> loaded : nestedJars.values()) {
            byte[] cached = loaded.get(path);
            if (cached != null) {
                return cached;
            }
        }
        while (nestedCursor < nestedJarNames.size()) {
            String name = nestedJarNames.get(nestedCursor++);
            Map<String, byte[]> nested = loadNestedJar(name);
            if (nested != null) {
                byte[] hit = nested.get(path);
                if (hit != null) {
                    return hit;
                }
            }
            if (nestedBytesLoaded >= MAX_NESTED_BYTES) {
                return null;
            }
        }
        return null;
    }

    /** 嵌套 jar 整包读入并解析为 类条目 → 字节（预算护栏，超限返回 null）。 */
    private Map<String, byte[]> loadNestedJar(String nestedJarName) {
        Map<String, byte[]> cached = nestedJars.get(nestedJarName);
        if (cached != null) {
            return cached;
        }
        ZipFile z = zip();
        if (z == null) {
            return null;
        }
        try {
            ZipEntry entry = z.getEntry(nestedJarName);
            if (entry == null || entry.isDirectory()) {
                nestedJars.put(nestedJarName, Collections.emptyMap());
                return Collections.emptyMap();
            }
            byte[] jarBytes;
            try (InputStream is = z.getInputStream(entry)) {
                java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                for (int n; (n = is.read(buf)) >= 0; ) {
                    out.write(buf, 0, n);
                }
                jarBytes = out.toByteArray();
            }
            if (nestedBytesLoaded + jarBytes.length > MAX_NESTED_BYTES) {
                nestedJars.put(nestedJarName, Collections.emptyMap());
                return Collections.emptyMap();
            }
            nestedBytesLoaded += jarBytes.length;
            Map<String, byte[]> classes = new HashMap<>();
            try (ZipInputStream zis =
                    new ZipInputStream(new java.io.ByteArrayInputStream(jarBytes), ZIP_ENTRY_NAMES)) {
                for (ZipEntry e; (e = zis.getNextEntry()) != null; ) {
                    if (e.isDirectory() || !e.getName().endsWith(".class")) {
                        continue;
                    }
                    java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                    byte[] buf = new byte[8192];
                    for (int n; (n = zis.read(buf)) >= 0; ) {
                        out.write(buf, 0, n);
                    }
                    classes.put(e.getName(), out.toByteArray());
                }
            }
            nestedJars.put(nestedJarName, classes);
            return classes;
        } catch (IOException e) {
            nestedJars.put(nestedJarName, Collections.emptyMap());
            return Collections.emptyMap();
        }
    }

    private byte[] readZipEntry(String entryName) {
        ZipFile z = zip();
        if (z == null) {
            return null;
        }
        try {
            ZipEntry entry = z.getEntry(entryName);
            if (entry == null || entry.isDirectory()) {
                return null;
            }
            try (InputStream is = z.getInputStream(entry)) {
                java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                for (int n; (n = is.read(buf)) >= 0; ) {
                    out.write(buf, 0, n);
                }
                return out.toByteArray();
            }
        } catch (IOException e) {
            return null;
        }
    }

    private ZipFile zip() {
        if (zip != null || zipOpenFailed) {
            return zip;
        }
        try {
            zip = ArchiveZips.open(archivePath.toFile());
        } catch (IOException e) {
            zipOpenFailed = true;
        }
        return zip;
    }

    private static String normalizeVersionedPath(String path) {
        if (path.startsWith("META-INF/versions/")) {
            int slash = path.indexOf('/', "META-INF/versions/".length());
            if (slash > 0) {
                return path.substring(slash + 1);
            }
        }
        return path;
    }

    private static String toDotted(String classResourcePath) {
        return classResourcePath
                .substring(0, classResourcePath.length() - ".class".length())
                .replace('/', '.');
    }

    @Override
    public synchronized void close() {
        if (zip != null) {
            try {
                zip.close();
            } catch (IOException ignored) {
            }
            zip = null;
        }
    }
}
