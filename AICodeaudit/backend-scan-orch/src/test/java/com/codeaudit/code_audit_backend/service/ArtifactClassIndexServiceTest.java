package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 制品类名索引：FQCN → 完整嵌套条目路径。
 * 核心回归：混淆短名跨依赖 jar 大量撞名（两个 jar 都有 a.class）时，
 * FQCN 查询精确命中正确 jar；简单名语义不存在（返回 null 走兜底）。
 */
class ArtifactClassIndexServiceTest {

    @TempDir
    Path tempDir;

    private ArtifactClassIndexService newService() {
        return new ArtifactClassIndexService(new CallGraphRuntimeConfig(2, "full"));
    }

    /** 构建嵌套 zip：dep1.jar(dm/jdbc/a/a.class) + dep2.jar(org/jeecg/.../b/a.class) + 顶层 java。 */
    private Path buildPackage() throws IOException {
        Map<String, byte[]> dep1 = new LinkedHashMap<String, byte[]>();
        dep1.put("dm/jdbc/a/a.class", classBytes("dm.jdbc.a", "a", "class DmPlaceholder {}"));
        Map<String, byte[]> dep2 = new LinkedHashMap<String, byte[]>();
        dep2.put("org/jeecg/modules/jmreport/desreport/b/a.class",
                classBytes("org.jeecg.modules.jmreport.desreport.b", "a", "class Big {}"));

        Path zip = tempDir.resolve("pkg.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zip))) {
            writeEntries(zos, jarBytes("lib/dep1.jar", dep1));
            writeEntries(zos, jarBytes("lib/dep2.jar", dep2));
            zos.putNextEntry(new ZipEntry("src/main/java/com/foo/Top.java"));
            zos.write("public class Top {}".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        return zip;
    }

    private void writeEntries(ZipOutputStream zos, Map<String, byte[]> entries) throws IOException {
        for (Map.Entry<String, byte[]> e : entries.entrySet()) {
            zos.putNextEntry(new ZipEntry(e.getKey()));
            zos.write(e.getValue());
            zos.closeEntry();
        }
    }

    private Map<String, byte[]> jarBytes(String jarName, Map<String, byte[]> inner) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (ZipOutputStream jar = new ZipOutputStream(bos)) {
            writeEntries(jar, inner);
        }
        Map<String, byte[]> out = new LinkedHashMap<String, byte[]>();
        out.put(jarName, bos.toByteArray());
        return out;
    }

    /** 最小可解析 class 字节码由 NestedArchiveEntryReader 不校验内容，仅以 entry 名参与索引。 */
    private byte[] classBytes(String pkg, String name, String source) {
        return source.getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void fqnHitsExactNestedJarNotSimpleNamedCollision() throws IOException {
        Path pkg = buildPackage();
        ArtifactClassIndexService service = newService();

        // FQCN 精确命中 dep2（正确 jar），不会撞到 dep1 的 dm/jdbc/a/a.class
        // 读取器嵌套记号：jar!entry（! 后无斜杠），与 NESTED: 消费端拆分逻辑一致
        String entry = service.lookupEntry(pkg, "org.jeecg.modules.jmreport.desreport.b.a");
        assertEquals("lib/dep2.jar!org/jeecg/modules/jmreport/desreport/b/a.class", entry);

        // 反向 FQCN 命中 dep1
        assertEquals("lib/dep1.jar!dm/jdbc/a/a.class",
                service.lookupEntry(pkg, "dm.jdbc.a.a"));

        // 顶层 java 源码入索引（src/main/java 前缀剪裁）
        assertEquals("src/main/java/com/foo/Top.java",
                service.lookupEntry(pkg, "com.foo.Top"));

        // 简单名不是索引语义：查不到返回 null（调用方走扫描兜底）
        assertNull(service.lookupEntry(pkg, "a"));
        assertNull(service.lookupEntry(pkg, "not.exists.Cls"));
    }

    @Test
    void indexBuiltOnceAndCachedPerArtifact() throws IOException {
        Path pkg = buildPackage();
        ArtifactClassIndexService service = newService();
        int size1 = service.indexSize(pkg);
        int size2 = service.indexSize(pkg);
        assertTrue(size1 >= 3, "应至少索引 3 个条目，实际 " + size1);
        assertEquals(size1, size2, "同一制品重复访问应命中缓存（大小一致）");
    }
}
