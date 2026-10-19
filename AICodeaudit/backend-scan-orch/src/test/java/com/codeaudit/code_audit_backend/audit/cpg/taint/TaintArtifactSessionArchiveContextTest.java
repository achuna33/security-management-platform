package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.service.ClassDecompileCacheService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-140 收尾：扫描期污点会话反编译接归档上下文。
 *
 * <p>此前 TaintArtifactSession 走四参 getOrDecompile（无归档查找），跨类引用缺失时
 * 产出降级反编译（Could not load 注释体），方法签名/方法体失真 → 逐跳被
 * OVERLOAD_SKIP 过滤的断链。修复后会话注入 ArchiveClassContext：嵌套 jar 里的
 * 依赖类由本会话制品供给，跨类引用完整解析。</p>
 */
class TaintArtifactSessionArchiveContextTest {

    @TempDir
    Path tempDir;

    private static byte[] fixture(String name) throws Exception {
        try (InputStream is = TaintArtifactSessionArchiveContextTest.class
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

    /**
     * Spring Boot 形态制品：目标类平铺在 BOOT-INF/classes，依赖类只在嵌套 jar
     * （BOOT-INF/lib/dep.jar）——归档上下文必须穿透 classes 前缀 + 嵌套 jar 才能解析 Dep。
     */
    @Test
    void scanTimeDecompileResolvesNestedJarDependency() throws Exception {
        byte[] target = fixture("Target.class");
        byte[] dep = fixture("Dep.class");

        ByteArrayOutputStream nestedBuf = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(nestedBuf)) {
            zos.putNextEntry(new ZipEntry("decompilectx/Dep.class"));
            zos.write(dep);
            zos.closeEntry();
        }

        Path artifact = tempDir.resolve("boot-app.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            zos.putNextEntry(new ZipEntry("BOOT-INF/classes/decompilectx/Target.class"));
            zos.write(target);
            zos.closeEntry();
            zos.putNextEntry(new ZipEntry("BOOT-INF/lib/dep.jar"));
            zos.write(nestedBuf.toByteArray());
            zos.closeEntry();
        }

        try (TaintArtifactSession session = TaintArtifactSession.open(
                tempDir.toString(), "boot-app.zip", new ClassDecompileCacheService(256))) {
            TaintArtifactSession.ClassSource source = session.loadForMethodEntry("decompilectx.Target.go");
            assertNotNull(source, "目标类应可加载");
            assertTrue(source.fullCode.contains("class Target"), "应反编译出目标类: " + source.fullCode);
            assertFalse(source.fullCode.contains("Could not load"),
                    "嵌套 jar 依赖应由归档上下文供给，不应降级: " + source.fullCode);
            assertNotNull(source.parseResult);
            boolean hasGo = source.parseResult.getMethods().stream()
                    .anyMatch(m -> "go".equals(m.getName()));
            assertTrue(hasGo, "go 方法应在解析结果中（逐跳绑定可用）: " + source.fullCode);
        }
    }
}
