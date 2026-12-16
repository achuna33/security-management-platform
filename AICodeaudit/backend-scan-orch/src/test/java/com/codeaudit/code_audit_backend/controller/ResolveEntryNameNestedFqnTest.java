package com.codeaudit.code_audit_backend.controller;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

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

/**
 * className→entry 解析的嵌套归档回归：跨依赖 jar 简单名撞名（两个 jar 都有 a.class）
 * 时必须 FQCN 精确命中正确 jar——修复前简单名兜底会随机命中第一个 jar（如达梦驱动）。
 */
class ResolveEntryNameNestedFqnTest {

    @TempDir
    Path tempDir;

    private FileUploadController newController() {
        return new FileUploadController(null, null, null, null, null, null, null, null, null, null);
    }

    private Path buildPackage() throws IOException {
        Map<String, byte[]> dep1 = new LinkedHashMap<String, byte[]>();
        dep1.put("dm/jdbc/a/a.class", bytes("dm"));
        Map<String, byte[]> dep2 = new LinkedHashMap<String, byte[]>();
        dep2.put("org/jeecg/b/a.class", bytes("jeecg"));

        Path zip = tempDir.resolve("pkg.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zip))) {
            write(zos, "lib/DmDep.jar", jar(dep1));
            write(zos, "lib/jimureport.jar", jar(dep2));
        }
        return zip;
    }

    private void write(ZipOutputStream zos, String name, byte[] data) throws IOException {
        zos.putNextEntry(new ZipEntry(name));
        zos.write(data);
        zos.closeEntry();
    }

    private byte[] jar(Map<String, byte[]> inner) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (ZipOutputStream j = new ZipOutputStream(bos)) {
            for (Map.Entry<String, byte[]> e : inner.entrySet()) {
                write(j, e.getKey(), e.getValue());
            }
        }
        return bos.toByteArray();
    }

    private byte[] bytes(String marker) {
        return marker.getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void fqnResolvesCorrectNestedJarDespiteSimpleNameCollision() throws IOException {
        Path zip = buildPackage();
        FileUploadController controller = newController();

        // FQCN 命中 jimureport.jar（字母序在 DmDep 之后——修复前简单名兜底会先命中 DmDep）
        Object found = ReflectionTestUtils.invokeMethod(controller, "resolveEntryNameInZip",
                zip, "org.jeecg.b.a", true);
        assertEquals("NESTED:lib/jimureport.jar!org/jeecg/b/a.class", found);

        // 不存在的 FQCN 不再被简单名兜底错配，返回 null
        Object miss = ReflectionTestUtils.invokeMethod(controller, "resolveEntryNameInZip",
                zip, "com.not.exists.NotFound", true);
        assertNull(miss);
    }
}
