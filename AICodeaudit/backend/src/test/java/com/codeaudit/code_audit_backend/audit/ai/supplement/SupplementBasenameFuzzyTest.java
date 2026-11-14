package com.codeaudit.code_audit_backend.audit.ai.supplement;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-121 S1/S2/S3：basename 模糊回退——hint 解析、FQN 推断与归档检索行为锁定。
 * 复现用例：AVUL-SAST-00015608（#92924）模型猜错 SysJobController 包路径，
 * 精确链未命中后应按类名命中 quartz 模块下的真实文件。
 */
class SupplementBasenameFuzzyTest {

    @Test
    void classSimpleNameFromHint_variants() {
        // 类 FQN（含猜错包路径的）
        assertEquals("SysJobController",
                SupplementMethodService.classSimpleNameFromHint("com.ruoyi.web.controller.monitor.SysJobController"));
        // 源码文件路径（含错误前缀路径）
        assertEquals("SysJobController",
                SupplementMethodService.classSimpleNameFromHint(
                        "ruoyi-admin/src/main/java/com/ruoyi/web/controller/monitor/SysJobController.java"));
        // 方法提示：末段小写视为方法名，取类段
        assertEquals("SysJobController",
                SupplementMethodService.classSimpleNameFromHint(
                        "com.ruoyi.web.controller.monitor.SysJobController.add"));
        // 带参数描述符的签名
        assertEquals("Bar",
                SupplementMethodService.classSimpleNameFromHint("com.foo.Bar.baz(Ljava/lang/String;)V"));
        // 非类形态（小写）不可提取
        assertEquals(null, SupplementMethodService.classSimpleNameFromHint("com.foo.bar"));
        assertEquals(null, SupplementMethodService.classSimpleNameFromHint("  "));
    }

    @Test
    void fqnFromEntry_mavenLayoutYieldsFullFqn() {
        assertEquals("com.ruoyi.quartz.controller.SysJobController",
                SupplementMethodService.fqnFromEntry(
                        "ruoyi-quartz/src/main/java/com/ruoyi/quartz/controller/SysJobController.java"));
        // 无包根标记：退化为 basename 标签
        assertEquals("Only",
                SupplementMethodService.fqnFromEntry("some/random/dir/Only.java"));
        assertEquals(null, SupplementMethodService.fqnFromEntry(null));
    }

    @Test
    void editDistanceAtMost2_bounds() {
        assertTrue(SupplementMethodService.editDistanceAtMost2("SysJobController", "SysJobControler"));
        assertTrue(SupplementMethodService.editDistanceAtMost2("Foo", "Fo"));
        assertFalse(SupplementMethodService.editDistanceAtMost2("SysJobController", "UserController"));
    }

    @Test
    void archiveFuzzyFind_hitsWrongPackageRequest(@TempDir Path dir) throws Exception {
        String uuid = "fuzzy-test.zip";
        Path zip = dir.resolve(uuid);
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zip))) {
            zos.putNextEntry(new ZipEntry("ruoyi-quartz/src/main/java/com/ruoyi/quartz/controller/SysJobController.java"));
            zos.write("package com.ruoyi.quartz.controller;\npublic class SysJobController { public void add() {} }".getBytes("UTF-8"));
            zos.closeEntry();
            zos.putNextEntry(new ZipEntry("ruoyi-admin/src/main/java/com/ruoyi/web/controller/monitor/SysLogininforController.java"));
            zos.write("package com.ruoyi.web.controller.monitor;".getBytes("UTF-8"));
            zos.closeEntry();
        }
        try (ProjectArchiveSession session = ProjectArchiveSession.open(dir.toString(), uuid, null)) {
            assertTrue(session.isZipReady());
            // 猜错包路径（web.controller.monitor）也应按 basename 命中 quartz 模块的真实文件
            List<String> hits = session.fuzzyFindClassSourceEntries("SysJobController", 5);
            assertEquals(Collections.singletonList(
                    "ruoyi-quartz/src/main/java/com/ruoyi/quartz/controller/SysJobController.java"), hits);
            ProjectArchiveSession.TextResourceResult resource =
                    session.loadClassSourceByEntry(hits.get(0));
            assertNotNull(resource);
            assertTrue(resource.getContent().contains("quartz.controller"));
            // 类名清单可供相近候选
            assertTrue(session.listClassSimpleNames().contains("SysLogininforController"));
        }
    }

    /**
     * 2026-11-14 其他语言覆盖分析：.php/.cs 此前不进 basename 索引——PHP/Laravel 族
     * 「类名=文件名」惯例下类名模糊回退空手；C# 同族（sitecms 车次）。
     */
    @Test
    void archiveFuzzyFind_hitsPhpAndCsEntries(@TempDir Path dir) throws Exception {
        String uuid = "fuzzy-php-cs.zip";
        Path zip = dir.resolve(uuid);
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zip))) {
            zos.putNextEntry(new ZipEntry("app/Services/UserService.php"));
            zos.write("<?php\nclass UserService { public function find($id) { return $id; } }".getBytes("UTF-8"));
            zos.closeEntry();
            zos.putNextEntry(new ZipEntry("src/Controllers/HomeController.cs"));
            zos.write("public partial class HomeController { }".getBytes("UTF-8"));
            zos.closeEntry();
        }
        try (ProjectArchiveSession session = ProjectArchiveSession.open(dir.toString(), uuid, null)) {
            assertTrue(session.isZipReady());
            assertEquals(Collections.singletonList("app/Services/UserService.php"),
                    session.fuzzyFindClassSourceEntries("UserService", 5));
            assertEquals(Collections.singletonList("src/Controllers/HomeController.cs"),
                    session.fuzzyFindClassSourceEntries("HomeController", 5));
            // PHP 类源码回传走 loadClassSourceByEntry（含 fence 修正后由 chunk 格式化层处理）
            ProjectArchiveSession.TextResourceResult php =
                    session.loadClassSourceByEntry("app/Services/UserService.php");
            assertNotNull(php);
            assertTrue(php.getContent().contains("class UserService"));
        }
    }

    /**
     * TODO-121 S8：配置类文本资源（yml/properties）认领 + 行位置锚（path##N）剥离。
     * 复现 AVUL-SAST-00015638：模型请求 application-druid.yml##11 曾因扩展名与锚双双落空。
     */
    @Test
    void resourceHint_acceptsYmlWithLineAnchor(@TempDir Path dir) throws Exception {
        String uuid = "res-test.zip";
        Path zip = dir.resolve(uuid);
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zip))) {
            zos.putNextEntry(new ZipEntry("ruoyi-admin/src/main/resources/application-druid.yml"));
            zos.write("spring:\n    datasource:\n        password: secret".getBytes("UTF-8"));
            zos.closeEntry();
        }
        try (ProjectArchiveSession session = ProjectArchiveSession.open(dir.toString(), uuid, null)) {
            assertTrue(ProjectArchiveSession.looksLikeXmlResourceHint(
                    "ruoyi-admin/src/main/resources/application-druid.yml##11"));
            assertTrue(ProjectArchiveSession.looksLikeXmlResourceHint("config/application.properties"));
            assertTrue(ProjectArchiveSession.looksLikeXmlResourceHint("mapper/FooMapper.xml"));
            // 方法签名仍不认领
            assertFalse(ProjectArchiveSession.looksLikeXmlResourceHint(
                    "com.foo.Bar.baz(Ljava/lang/String;)V"));
            ProjectArchiveSession.TextResourceResult resource = session.loadXmlResource(
                    "ruoyi-admin/src/main/resources/application-druid.yml##11");
            assertNotNull(resource);
            assertTrue(resource.getContent().contains("password: secret"));
        }
    }
}
