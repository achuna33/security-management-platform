package com.codeaudit.code_audit_backend.audit.patrol.coverage;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-212/PR-D（TODO-216）：权限注解矩阵提取与对照事实回归（真实 zip 夹具）。
 */
class AuthzAnnotationMatrixTest {

    @TempDir
    Path tempDir;

    private static final String ORDER_CONTROLLER =
            "package demo;\n"
            + "@RestController\n"
            + "@RequestMapping(\"/orders\")\n"
            + "public class OrderController {\n"
            + "  @GetMapping(\"/{id}\")\n"
            + "  @PreAuthorize(\"hasRole('USER')\")\n"
            + "  public String get(Long id) {\n"
            + "    return \"o\";\n"
            + "  }\n"
            + "  @DeleteMapping(\"/{id}\")\n"
            + "  public void delete(Long id) {\n"
            + "  }\n"
            + "  @PostMapping\n"
            + "  @PermitAll\n"
            + "  public String create(String body) {\n"
            + "    return body;\n"
            + "  }\n"
            + "}\n";

    private static final String UNIFORM_CONTROLLER =
            "package demo;\n"
            + "@RestController\n"
            + "public class StatsController {\n"
            + "  @GetMapping(\"/stats/a\")\n"
            + "  @PreAuthorize(\"hasRole('OPS')\")\n"
            + "  public String a() { return \"a\"; }\n"
            + "  @GetMapping(\"/stats/b\")\n"
            + "  @PreAuthorize(\"hasRole('OPS')\")\n"
            + "  public String b() { return \"b\"; }\n"
            + "}\n";

    private ProjectArchiveSession openSession() throws Exception {
        Path zipPath = tempDir.resolve("artifact.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zipPath), StandardCharsets.UTF_8)) {
            put(zos, "src/OrderController.java", ORDER_CONTROLLER);
            put(zos, "src/StatsController.java", UNIFORM_CONTROLLER);
        }
        ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), "artifact.zip", null);
        assertTrue(session.isZipReady());
        return session;
    }

    private static void put(ZipOutputStream zos, String name, String content) throws Exception {
        zos.putNextEntry(new ZipEntry(name));
        zos.write(content.getBytes(StandardCharsets.UTF_8));
        zos.closeEntry();
    }

    private static EntryRecord entry(String logicalId, String file, String method,
                                     int line, String route, String verb, String className) {
        EntryRecord record = new EntryRecord();
        record.setLogicalId(logicalId);
        record.setFilePath(file);
        record.setMethodName(method);
        record.setLine(line);
        record.setRoute(route);
        record.setHttpMethod(verb);
        record.setClassName(className);
        return record;
    }

    @Test
    void 标注提取_三形态标签正确() throws Exception {
        ProjectArchiveSession session = openSession();
        List<EntryRecord> entries = new ArrayList<EntryRecord>();
        // 行号指向方法签名（get 在第 7 行、delete 第 11 行、create 第 15 行）
        entries.add(entry("lid-get", "src/OrderController.java", "get", 7, "/orders/{id}", "GET", "OrderController"));
        entries.add(entry("lid-del", "src/OrderController.java", "delete", 11, "/orders/{id}", "DELETE", "OrderController"));
        entries.add(entry("lid-create", "src/OrderController.java", "create", 15, "/orders", "POST", "OrderController"));
        entries.add(entry("lid-a", "src/StatsController.java", "a", 6, "/stats/a", "GET", "StatsController"));
        entries.add(entry("lid-b", "src/StatsController.java", "b", 9, "/stats/b", "GET", "StatsController"));

        AuthzAnnotationMatrix matrix = AuthzAnnotationMatrix.extract(session, entries);
        session.close();

        assertEquals(5, matrix.labels().size());
        AuthzAnnotationMatrix.EntryLabel get = matrix.labels().get(0);
        assertTrue(get.annotated);
        assertTrue(get.annotationLabel.contains("hasRole('USER')"), "实际: " + get.annotationLabel);
        AuthzAnnotationMatrix.EntryLabel del = matrix.labels().get(1);
        assertFalse(del.annotated);
        assertEquals("无", del.annotationLabel);
        AuthzAnnotationMatrix.EntryLabel create = matrix.labels().get(2);
        assertTrue(create.permitAll);
        assertEquals("@PermitAll", create.annotationLabel);
    }

    @Test
    void 对照事实_仅不一致组成员产出() throws Exception {
        ProjectArchiveSession session = openSession();
        List<EntryRecord> entries = new ArrayList<EntryRecord>();
        entries.add(entry("lid-get", "src/OrderController.java", "get", 7, "/orders/{id}", "GET", "OrderController"));
        entries.add(entry("lid-del", "src/OrderController.java", "delete", 11, "/orders/{id}", "DELETE", "OrderController"));
        entries.add(entry("lid-create", "src/OrderController.java", "create", 15, "/orders", "POST", "OrderController"));
        entries.add(entry("lid-a", "src/StatsController.java", "a", 6, "/stats/a", "GET", "StatsController"));
        entries.add(entry("lid-b", "src/StatsController.java", "b", 9, "/stats/b", "GET", "StatsController"));

        Map<String, String> facts = AuthzAnnotationMatrix.extractContrastFacts(session, entries);
        session.close();

        assertEquals(3, facts.size(), "仅 OrderController（口径不一致）三成员产出；Stats 全类统一不产对照");
        assertTrue(facts.containsKey("lid-get") && facts.containsKey("lid-del") && facts.containsKey("lid-create"));
        assertFalse(facts.containsKey("lid-a"));
        String fact = facts.get("lid-del");
        assertTrue(fact.contains("对照即证据"), "对照纪律文案应存在: " + fact);
        assertTrue(fact.contains("hasRole('USER')") && fact.contains("无") && fact.contains("@PermitAll"),
                "对照清单应列出全组成员标注: " + fact);
        assertTrue(fact.contains("/orders/{id}"));
    }

    @Test
    void 文件不可读入口_记未知且不入对照() throws Exception {
        ProjectArchiveSession session = openSession();
        List<EntryRecord> entries = new ArrayList<EntryRecord>();
        entries.add(entry("lid-x", "src/Absent.java", "x", 3, "/x", "GET", "Absent"));
        entries.add(entry("lid-y", "src/Absent.java", "y", 8, "/y", "GET", "Absent"));

        Map<String, String> facts = AuthzAnnotationMatrix.extractContrastFacts(session, entries);
        session.close();

        assertTrue(facts.isEmpty(), "不可读文件的入口记未知——未知不参与不一致判定");
    }
}
