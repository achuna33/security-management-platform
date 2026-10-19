package com.codeaudit.code_audit_backend.controller;

import org.junit.jupiter.api.Test;

import com.codeaudit.code_audit_backend.utils.archive.ArchiveClassContext;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-140：反编译归档上下文——根治「// 反编译失败: org/apache/http/client/HttpClient」类占位。
 *
 * <p>根因：CFR 默认类源对缺失类做无防护 Class.forName 回退，被引用类在后端 classpath
 * 上存在但链接失败（其依赖如 httpclient 缺失）时抛 NoClassDefFoundError（Error 逃逸
 * Exception 级 catch）→ 整类降级占位。修复：注入自定义类源——temp 树 → 归档查找
 * → JDK 前缀受控反射，其余交给 CFR 内建降级（Could not load 头注释 + 尽力反编译）。</p>
 */
class FileUploadControllerDecompileContextTest {

    private static byte[] fixture(String name) throws Exception {
        try (java.io.InputStream is = FileUploadControllerDecompileContextTest.class
                .getResourceAsStream("/decompile-ctx/decompilectx/" + name)) {
            assertNotNull(is, "夹具缺失: " + name);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            for (int n; (n = is.read(buf)) >= 0; ) {
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        }
    }

    /** 夹具 Target 引用 Dep；lookup 提供依赖字节 → 完整反编译，无 Could not load。 */
    @Test
    void archiveLookupResolvesDependencyFully() throws Exception {
        byte[] target = fixture("Target.class");
        byte[] dep = fixture("Dep.class");
        String out = FileUploadController.decompileClassFile(
                target,
                "decompilectx/Target.class",
                Collections.<String, byte[]>emptyMap(),
                path -> "decompilectx/Dep.class".equals(path) ? dep : null);
        assertFalse(out.startsWith("// 反编译失败"), "不应再出现整类失败占位: " + out);
        assertTrue(out.contains("class Target"), "应包含目标类声明");
        assertFalse(out.contains("Could not load"), "依赖已由归档查找供给，不应降级: " + out);
        assertTrue(out.contains("dep.show(") || out.contains("this.dep.show("),
                "跨类方法调用应完整还原: " + out);
    }

    /** 无 lookup：缺失依赖走 CFR 内建降级（头注释 + 尽力反编译），不抛错不占位。 */
    @Test
    void missingDependencyWithoutLookupDegradesGracefully() throws Exception {
        byte[] target = fixture("Target.class");
        String out = FileUploadController.decompileClassFile(
                target, "decompilectx/Target.class",
                Collections.<String, byte[]>emptyMap(), null);
        assertFalse(out.startsWith("// 反编译失败"), "缺失依赖应内建降级而非整类失败: " + out);
        assertTrue(out.contains("Could not load"), "应有 Could not load 头注释: " + out);
        assertTrue(out.contains("decompilectx.Dep"), "降级清单应点名缺失依赖: " + out);
    }

    /** JDK 前缀受控回退：java.lang 基础类型由运行时供给，不进降级清单。 */
    @Test
    void jdkClassesResolveFromRuntime() throws Exception {
        byte[] target = fixture("Target.class");
        byte[] dep = fixture("Dep.class");
        String out = FileUploadController.decompileClassFile(
                target, "decompilectx/Target.class",
                Collections.<String, byte[]>emptyMap(),
                path -> "decompilectx/Dep.class".equals(path) ? dep : null);
        assertFalse(out.contains("java.lang.Object") || out.contains("java.lang.String"),
                "JDK 基础类不应进 Could not load 清单: " + out);
    }

    /** 归档直查（无索引）：BOOT-INF/classes 平铺 + 嵌套 jar 懒解析 + 未命中 null。 */
    @Test
    void archiveContextReadsFlatAndNestedEntries() throws Exception {
        byte[] dep = fixture("Dep.class");
        byte[] target = fixture("Target.class");

        // 嵌套 jar：lib/inner.jar 内含 innerj/InnerDep.class
        ByteArrayOutputStream nestedBuf = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(nestedBuf)) {
            zos.putNextEntry(new ZipEntry("innerj/InnerDep.class"));
            zos.write(dep);
            zos.closeEntry();
        }
        byte[] nestedJar = nestedBuf.toByteArray();

        // 外层归档：BOOT-INF/classes 平铺 + BOOT-INF/lib/inner.jar 嵌套
        Path archive = Files.createTempFile("ctx-archive-", ".zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(archive))) {
            zos.putNextEntry(new ZipEntry("BOOT-INF/classes/decompilectx/Dep.class"));
            zos.write(dep);
            zos.closeEntry();
            zos.putNextEntry(new ZipEntry("BOOT-INF/lib/inner.jar"));
            zos.write(nestedJar);
            zos.closeEntry();
        }

        try (ArchiveClassContext ctx =
                new ArchiveClassContext(archive, null)) {
            assertNotNull(ctx.classBytes("decompilectx/Dep.class"), "平铺条目（classes 前缀）应命中");
            assertNotNull(ctx.classBytes("decompilectx/Dep.class"), "记忆化后仍应命中");
            byte[] inner = ctx.classBytes("innerj/InnerDep.class");
            assertNotNull(inner, "嵌套 jar 条目应懒解析命中");
            assertEquals(dep.length, inner.length, "嵌套条目字节应与写入一致");
            assertNull(ctx.classBytes("no/such/Missing.class"), "未知类返回 null");
            assertNull(ctx.classBytes("not-a-class.txt"), "非 class 路径返回 null");
        } finally {
            Files.deleteIfExists(archive);
        }
    }

    /**
     * 游标回看回归：先做一次注定未命中的查找（如 JDK 类兜底）把嵌套 jar 游标推进到底，
     * 再查找已加载嵌套 jar 内的类——不得因游标到头而漏查内存缓存
     * （扫描期会话冷启动反编译 Target→Dep 即命中此序：Object 兜底先耗尽游标）。
     */
    @Test
    void archiveContextLooksBackIntoAlreadyLoadedNestedJars() throws Exception {
        byte[] dep = fixture("Dep.class");

        ByteArrayOutputStream nestedBuf = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(nestedBuf)) {
            zos.putNextEntry(new ZipEntry("innerj/InnerDep.class"));
            zos.write(dep);
            zos.closeEntry();
        }
        Path archive = Files.createTempFile("ctx-cursor-", ".zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(archive))) {
            zos.putNextEntry(new ZipEntry("BOOT-INF/lib/inner.jar"));
            zos.write(nestedBuf.toByteArray());
            zos.closeEntry();
        }

        try (ArchiveClassContext ctx = new ArchiveClassContext(archive, null)) {
            assertNull(ctx.classBytes("no/such/Missing.class"),
                    "先做一次未命中查找，把嵌套 jar 全部加载并推进游标到底");
            byte[] inner = ctx.classBytes("innerj/InnerDep.class");
            assertNotNull(inner, "游标到底后仍应从已加载嵌套 jar 缓存命中");
            assertEquals(dep.length, inner.length);
        } finally {
            Files.deleteIfExists(archive);
        }
    }

    /** 索引式查找：dotted FQN → 索引条目（含嵌套）→ 字节。 */
    @Test
    void archiveContextUsesIndexLookupWhenProvided() throws Exception {        byte[] dep = fixture("Dep.class");
        Map<String, String> index = new HashMap<>();
        index.put("decompilectx.Dep", "BOOT-INF/lib/dep.jar!decompilectx/Dep.class");

        ByteArrayOutputStream nestedBuf = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(nestedBuf)) {
            zos.putNextEntry(new ZipEntry("decompilectx/Dep.class"));
            zos.write(dep);
            zos.closeEntry();
        }
        Path archive = Files.createTempFile("ctx-indexed-", ".zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(archive))) {
            zos.putNextEntry(new ZipEntry("BOOT-INF/lib/dep.jar"));
            zos.write(nestedBuf.toByteArray());
            zos.closeEntry();
            zos.putNextEntry(new ZipEntry("com/example/NoHit.class"));
            zos.write(target0());
            zos.closeEntry();
        }
        try (ArchiveClassContext ctx =
                new ArchiveClassContext(archive, index::get)) {
            byte[] hit = ctx.classBytes("decompilectx/Dep.class");
            assertNotNull(hit, "索引命中的嵌套条目应可读");
            assertEquals(dep.length, hit.length);
            assertNull(ctx.classBytes("decompilectx/Unknown.class"), "索引未命中且归档无此条目返回 null");
        } finally {
            Files.deleteIfExists(archive);
        }
    }

    private static byte[] target0() throws Exception {
        // 无关占位条目（校验索引优先不被直查前缀干扰）
        return new byte[]{(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE};
    }
}
