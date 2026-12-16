package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 补码内容库导入枚举 API(docs/supplement-code-store-design.md §5.2)。
 */
class ProjectArchiveSessionEnumApiTest {

    @TempDir
    Path tempDir;

    private Path writeZip(String name) throws Exception {
        Path artifact = tempDir.resolve(name);
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            put(zos, "src/main/java/com/x/util/OrderUtil.java",
                    ("package com.x.util;\npublic final class OrderUtil {\n"
                            + "  public String pick(String orderBy) {\n    return orderBy;\n  }\n}\n")
                            .getBytes(StandardCharsets.UTF_8));
            put(zos, "go.mod", "module github.com/x/demo\n\ngo 1.21\n".getBytes(StandardCharsets.UTF_8));
            put(zos, "internal/service/user.go",
                    ("package service\n\n"
                            + "func (u *UserService) Query(name string) (string, error) {\n"
                            + "\treturn name, nil\n}\n").getBytes(StandardCharsets.UTF_8));
            put(zos, "config/app.xml", "<a/>".getBytes(StandardCharsets.UTF_8));
        }
        return artifact;
    }

    private static void put(ZipOutputStream zos, String entry, byte[] bytes) throws Exception {
        zos.putNextEntry(new ZipEntry(entry));
        zos.write(bytes);
        zos.closeEntry();
    }

    @Test
    void listEntrySummaries_coversAllFiles() throws Exception {
        writeZip("demo.zip");
        try (ProjectArchiveSession session = ProjectArchiveSession.open(tempDir.toString(), "demo.zip", null)) {
            List<ProjectArchiveSession.EntrySummary> summaries = session.listEntrySummaries();
            assertEquals(4, summaries.size());
            assertTrue(summaries.stream().anyMatch(s -> s.getName().endsWith("OrderUtil.java")));
            assertTrue(summaries.stream().noneMatch(ProjectArchiveSession.EntrySummary::isDirectory));
        }
    }

    @Test
    void readEntryText_returnsContentAndNullOnCapExceeded() throws Exception {
        writeZip("demo.zip");
        try (ProjectArchiveSession session = ProjectArchiveSession.open(tempDir.toString(), "demo.zip", null)) {
            assertEquals("<a/>", session.readEntryText("config/app.xml", 1024));
            assertNull(session.readEntryText("config/app.xml", 2));
            assertNull(session.readEntryText("missing.txt", 1024));
        }
    }

    @Test
    void readEntryText_capExceededIsNotLoggedAsWarning() throws Exception {
        // 超限是预期内的结果（调用方随后窗口化读取或跳过），不打 WARN——否则一轮巡检下来数千条告警淹没真实信号
        ch.qos.logback.classic.Logger logger = (ch.qos.logback.classic.Logger)
                org.slf4j.LoggerFactory.getLogger(ProjectArchiveSession.class);
        ch.qos.logback.core.read.ListAppender<ch.qos.logback.classic.spi.ILoggingEvent> appender =
                new ch.qos.logback.core.read.ListAppender<ch.qos.logback.classic.spi.ILoggingEvent>();
        appender.start();
        logger.addAppender(appender);
        try {
            writeZip("demo.zip");
            try (ProjectArchiveSession session = ProjectArchiveSession.open(tempDir.toString(), "demo.zip", null)) {
                assertNull(session.readEntryText("config/app.xml", 2));
            }
            assertTrue(appender.list.stream().noneMatch(event ->
                    event.getLevel().isGreaterOrEqual(ch.qos.logback.classic.Level.WARN)));
        } finally {
            logger.detachAppender(appender);
            appender.stop();
        }
    }

    @Test
    void parseJavaEntry_returnsMethodList() throws Exception {
        writeZip("demo.zip");
        try (ProjectArchiveSession session = ProjectArchiveSession.open(tempDir.toString(), "demo.zip", null)) {
            ProjectArchiveSession.JavaMethodEntry parsed = session.parseJavaEntry(
                    "src/main/java/com/x/util/OrderUtil.java");
            assertNotNull(parsed);
            assertEquals("com.x.util.OrderUtil", parsed.getClassName());
            assertEquals(1, parsed.getMethods().size());
            assertEquals("pick", parsed.getMethods().get(0).getName());
            assertTrue(parsed.getMethods().get(0).getMethodBlock().contains("return orderBy"));
            assertNull(session.parseJavaEntry("missing.java"));
        }
    }

    @Test
    void listGoMethods_returnsDeclarationsWithLines() throws Exception {
        writeZip("demo.zip");
        try (ProjectArchiveSession session = ProjectArchiveSession.open(tempDir.toString(), "demo.zip", null)) {
            List<ProjectArchiveSession.GoMethodView> decls = session.listGoMethods("internal/service/user.go");
            assertEquals(1, decls.size());
            assertEquals("Query", decls.get(0).getMethodName());
            assertEquals("UserService", decls.get(0).getReceiver());
            assertTrue(decls.get(0).getDeclarationLine() >= 1);
            assertTrue(decls.get(0).getBlock().contains("return name, nil"));
        }
    }

    @Test
    void readGoModuleName_parsesModuleDirective() throws Exception {
        writeZip("demo.zip");
        try (ProjectArchiveSession session = ProjectArchiveSession.open(tempDir.toString(), "demo.zip", null)) {
            assertEquals("github.com/x/demo", session.readGoModuleName());
        }
    }

    @Test
    void listNestedArchiveEntries_returnsEmptyForPlainFile() throws Exception {
        writeZip("demo.zip");
        try (ProjectArchiveSession session = ProjectArchiveSession.open(tempDir.toString(), "demo.zip", null)) {
            assertTrue(session.listNestedArchiveEntries("config/app.xml").isEmpty());
            assertTrue(session.listNestedArchiveEntries("missing.jar").isEmpty());
        }
    }
}
