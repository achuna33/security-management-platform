package com.codeaudit.code_audit_backend.audit.patrol.coverage;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.AuthzControlRegistry;
import com.codeaudit.code_audit_backend.scan.inventory.AuthzCoverageComputer;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-212/PR-C（TODO-215）：拦截器覆盖矩阵回归——提取（真实 zip 夹具）→ 三态匹配 → 事实文案纪律。
 */
class AuthzCoverageMatrixTest {

    @TempDir
    Path tempDir;

    private static final String WEB_CONFIG =
            "package demo;\n"
            + "public class WebConfig implements WebMvcConfigurer {\n"
            + "  @Override\n"
            + "  public void addInterceptors(InterceptorRegistry registry) {\n"
            + "    registry.addInterceptor(new AuthInterceptor())\n"
            + "        .addPathPatterns(\"/api/**\", \"/admin/**\")\n"
            + "        .excludePathPatterns(\"/api/public/**\");\n"
            + "  }\n"
            + "}\n";

    private static final String TRACE_FILTER =
            "package demo;\n"
            + "@WebFilter(urlPatterns = {\"/trace/*\"})\n"
            + "public class TraceFilter implements Filter {\n"
            + "}\n";

    private static final String WEB_XML =
            "<web-app>\n"
            + "  <filter-mapping><filter-name>legacy</filter-name>"
            + "<url-pattern>/legacy/*</url-pattern></filter-mapping>\n"
            + "  <security-constraint><web-resource-collection>"
            + "<url-pattern>/protected/*</url-pattern></web-resource-collection>"
            + "</security-constraint>\n"
            + "</web-app>\n";

    private AuthzControlRegistry extractRegistry() throws Exception {
        Path zipPath = tempDir.resolve("artifact.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zipPath), StandardCharsets.UTF_8)) {
            put(zos, "src/config/WebConfig.java", WEB_CONFIG);
            put(zos, "src/filter/TraceFilter.java", TRACE_FILTER);
            put(zos, "WEB-INF/web.xml", WEB_XML);
        }
        ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), "artifact.zip", null);
        assertTrue(session.isZipReady());
        AuthzControlRegistry registry = AuthzControlRegistry.extract(session);
        session.close();
        return registry;
    }

    private static void put(ZipOutputStream zos, String name, String content) throws Exception {
        zos.putNextEntry(new ZipEntry(name));
        zos.write(content.getBytes(StandardCharsets.UTF_8));
        zos.closeEntry();
    }

    @Test
    void 提取_四类注册齐全() throws Exception {
        AuthzControlRegistry registry = extractRegistry();

        assertEquals(4, registry.registrations().size(), "1 拦截器 + @WebFilter + filter-mapping + security-constraint");
        AuthzControlRegistry.Registration auth = registry.registrations().get(0);
        assertEquals(AuthzControlRegistry.ControlKind.INTERCEPTOR, auth.kind());
        assertEquals(2, auth.includePatterns().size());
        assertTrue(auth.includePatterns().contains("/api/**"));
        assertTrue(auth.includePatterns().contains("/admin/**"));
        assertEquals(1, auth.excludePatterns().size());
        assertTrue(auth.sourceRef().contains("WebConfig.java:L5"), "来源定位应指向 addInterceptor 行，实际: " + auth.sourceRef());

        assertEquals(AuthzControlRegistry.ControlKind.WEB_FILTER, registry.registrations().get(1).kind());
        assertEquals(AuthzControlRegistry.ControlKind.FILTER_MAPPING, registry.registrations().get(2).kind());
        assertEquals(AuthzControlRegistry.ControlKind.SECURITY_CONSTRAINT, registry.registrations().get(3).kind());
    }

    @Test
    void 提取_无路径注册_Spring语义拦截全部() throws Exception {
        Path zipPath = tempDir.resolve("all-interceptor.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zipPath), StandardCharsets.UTF_8)) {
            put(zos, "src/Cfg.java",
                    "public class Cfg {\n"
                    + "  void x(InterceptorRegistry r) {\n"
                    + "    r.addInterceptor(new LogInterceptor());\n"
                    + "  }\n"
                    + "}\n");
        }
        ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), "all-interceptor.zip", null);
        AuthzControlRegistry registry = AuthzControlRegistry.extract(session);
        session.close();

        assertEquals(1, registry.registrations().size());
        assertEquals("/**", registry.registrations().get(0).includePatterns().get(0),
                "无 addPathPatterns = Spring 语义拦截全部——覆盖事实按存在计，有效性交 LLM（control_effective）");
        assertEquals(AuthzCoverageComputer.Coverage.COVERED,
                AuthzCoverageComputer.coverageOf("/anything/here", registry).coverage());
    }

    @Test
    void 匹配_三态与路径变量字面段() throws Exception {
        AuthzControlRegistry registry = extractRegistry();

        assertEquals(AuthzCoverageComputer.Coverage.COVERED,
                AuthzCoverageComputer.coverageOf("/api/orders/{id}", registry).coverage(),
                "{id} 作为字面段应被 /api/** 匹配");
        assertEquals(AuthzCoverageComputer.Coverage.EXCLUDED,
                AuthzCoverageComputer.coverageOf("/api/public/health", registry).coverage(),
                "include 匹配但被 exclude 排除");
        assertEquals(AuthzCoverageComputer.Coverage.COVERED,
                AuthzCoverageComputer.coverageOf("/trace/a", registry).coverage());
        assertEquals(AuthzCoverageComputer.Coverage.COVERED,
                AuthzCoverageComputer.coverageOf("/legacy/b", registry).coverage());
        assertEquals(AuthzCoverageComputer.Coverage.COVERED,
                AuthzCoverageComputer.coverageOf("/protected/c", registry).coverage());
        assertEquals(AuthzCoverageComputer.Coverage.UNKNOWN,
                AuthzCoverageComputer.coverageOf("/orders/list", registry).coverage(),
                "无注册 include 匹配 = UNKNOWN（提取面内未见，非无防护）");
        assertEquals(AuthzCoverageComputer.Coverage.UNKNOWN,
                AuthzCoverageComputer.coverageOf(null, registry).coverage());
        assertEquals(AuthzCoverageComputer.Coverage.UNKNOWN,
                AuthzCoverageComputer.coverageOf("/any", AuthzControlRegistry.empty()).coverage());
    }

    @Test
    void 匹配_路由归一容错() throws Exception {
        AuthzControlRegistry registry = extractRegistry();
        assertEquals(AuthzCoverageComputer.Coverage.COVERED,
                AuthzCoverageComputer.coverageOf("api/orders/1", registry).coverage(),
                "缺前导斜杠应归一后匹配");
        assertEquals("/a", AuthzCoverageComputer.normalizeRoute("/a/"));
        assertEquals("/a", AuthzCoverageComputer.normalizeRoute("a?x=1"));
    }

    @Test
    void 事实文案_纪律三则() throws Exception {
        AuthzControlRegistry registry = extractRegistry();

        // COVERED：事实 + 剩余论证责任（control_effective）
        String covered = AuthzCoverageFacts.entryFact(entry("/api/orders/{id}", "lid-1"), registry);
        assertNotNull(covered);
        assertTrue(covered.contains("pathCandidate=COVERED"));
        assertTrue(covered.contains("control_effective"), "COVERED 事实须把论证责任转向有效性：\n" + covered);
        assertTrue(covered.contains("/api/**"));
        assertTrue(covered.contains("WebConfig.java"), "须带来源定位");

        // UNKNOWN：显式禁止「把矩阵没有当无防护」
        String unknown = AuthzCoverageFacts.entryFact(entry("/orders/list", "lid-2"), registry);
        assertNotNull(unknown);
        assertTrue(unknown.contains("pathCandidate=UNKNOWN"));
        assertTrue(unknown.contains("不代表无防护"), "UNKNOWN 文案必须防止硬判：\n" + unknown);
        assertTrue(unknown.contains("search_security_config"));

        // 无路由/空注册表：不注入（null）
        assertTrue(AuthzCoverageFacts.entryFact(entry(null, "lid-3"), registry).contains("UNRESOLVED"));
        assertTrue(AuthzCoverageFacts.entryFact(entry("/api/x", "lid-4"), AuthzControlRegistry.empty()).contains("PARTIAL"));
        assertFalse(covered.contains("存在性与层级"));
    }

    @Test
    void 批次事实_keyedByLogicalId() throws Exception {
        AuthzControlRegistry registry = extractRegistry();
        Map<String, String> facts = AuthzCoverageFacts.batchFacts(
                java.util.Arrays.asList(entry("/api/orders/{id}", "lid-1"), entry("/other", "lid-2")),
                registry);
        assertEquals(2, facts.size());
        assertTrue(facts.get("lid-1").contains("COVERED"));
        assertTrue(facts.get("lid-2").contains("UNKNOWN"));
    }

    @Test
    void 兼容logicalId聚合不覆盖同handler的不同路径() throws Exception {
        Map<String, String> facts = AuthzCoverageFacts.batchFacts(java.util.Arrays.asList(
                entry("/api/orders", "shared"), entry("/other", "shared")), extractRegistry());
        assertEquals(1, facts.size());
        assertTrue(facts.get("shared").contains("route=/api/orders"));
        assertTrue(facts.get("shared").contains("route=/other"));
        assertTrue(facts.get("shared").contains("pathCandidate=COVERED"));
        assertTrue(facts.get("shared").contains("pathCandidate=UNKNOWN"));
    }

    private static EntryRecord entry(String route, String logicalId) {
        EntryRecord record = new EntryRecord();
        record.setRoute(route);
        record.setLogicalId(logicalId);
        return record;
    }
}
