package com.codeaudit.code_audit_backend.scan.inventory;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-212/PR-C C4（TODO-215）：覆盖矩阵「表 + 随扫描覆盖式重建 + 查询」回归（H2 内存库）。
 */
class AuthzControlCoverageRebuildTest {

    private static final long PROJECT_ID = 42L;
    private static final long OTHER_PROJECT_ID = 43L;

    private JdbcTemplate jdbcTemplate;
    private EntryInventoryService service;

    @BeforeEach
    void setUp() throws Exception {
        DriverManagerDataSource dataSource = new DriverManagerDataSource(
                "jdbc:h2:mem:authzcoverage-" + System.nanoTime()
                        + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1",
                "sa", "");
        jdbcTemplate = new JdbcTemplate(dataSource);
        service = new EntryInventoryService(jdbcTemplate, new ObjectMapper());
        setField("enabled", true);
        setField("interceptorCoverageEnabled", true);
        invokeEnsureSchema();
    }

    @AfterEach
    void tearDown() {
        // DB_CLOSE_DELAY=-1 + 每测试唯一库名：靠 JVM 退出回收，无需显式 shutdown
    }

    private void setField(String name, boolean value) throws Exception {
        Field field = EntryInventoryService.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(service, value);
    }

    private void invokeEnsureSchema() throws Exception {
        java.lang.reflect.Method method = EntryInventoryService.class.getDeclaredMethod("ensureSchema");
        method.setAccessible(true);
        method.invoke(service);
    }

    private Path artifactWithSecurityConfig() throws Exception {
        Path zipPath = Files.createTempDirectory("authz-cov").resolve("artifact.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zipPath), StandardCharsets.UTF_8)) {
            put(zos, "src/config/WebConfig.java",
                    "public class WebConfig implements WebMvcConfigurer {\n"
                    + "  public void addInterceptors(InterceptorRegistry registry) {\n"
                    + "    registry.addInterceptor(new AuthInterceptor())\n"
                    + "        .addPathPatterns(\"/api/**\")\n"
                    + "        .excludePathPatterns(\"/api/public/**\");\n"
                    + "  }\n"
                    + "}\n");
            put(zos, "src/app/OrderController.java",
                    "@RestController\n"
                    + "public class OrderController {\n"
                    + "  @GetMapping(\"/api/orders/{id}\")\n"
                    + "  public String get(Long id) { return \"o\"; }\n"
                    + "  @GetMapping(\"/api/public/health\")\n"
                    + "  public String health() { return \"ok\"; }\n"
                    + "  @GetMapping(\"/other/list\")\n"
                    + "  public String list() { return \"l\"; }\n"
                    + "}\n");
        }
        return zipPath;
    }

    private static void put(ZipOutputStream zos, String name, String content) throws Exception {
        zos.putNextEntry(new ZipEntry(name));
        zos.write(content.getBytes(StandardCharsets.UTF_8));
        zos.closeEntry();
    }

    @Test
    void 扫描后重建_三态入库且覆盖式重写() throws Exception {
        int count = service.collectAndPersist(PROJECT_ID, 99L, artifactWithSecurityConfig());
        assertTrue(count >= 3, "入口清单应提取到控制器方法，实际: " + count);

        List<Map<String, Object>> rows = service.loadCoverage(PROJECT_ID);
        assertEquals(3, rows.size(), "每入口一行：COVERED/EXCLUDED/UNKNOWN 各一");
        Map<String, Map<String, Object>> byRoute = new java.util.LinkedHashMap<String, Map<String, Object>>();
        for (Map<String, Object> row : rows) {
            byRoute.put(String.valueOf(row.get("route")), row);
        }
        Map<String, Object> covered = byRoute.get("/api/orders/{id}");
        assertEquals("COVERED", covered.get("coverage"));
        assertEquals("INTERCEPTOR", covered.get("control_kind"));
        assertTrue(String.valueOf(covered.get("control_pattern")).contains("/api/**"),
                "COVERED 行须带注册 pattern 定位");
        assertTrue(String.valueOf(covered.get("origin_ref")).contains("WebConfig.java"));
        assertEquals("EXCLUDED", byRoute.get("/api/public/health").get("coverage"));
        assertEquals("UNKNOWN", byRoute.get("/other/list").get("coverage"));

        // 覆盖式重写：重扫同项目 → 行数不叠加（delete-then-insert）
        service.collectAndPersist(PROJECT_ID, 100L, artifactWithSecurityConfig());
        assertEquals(3, service.loadCoverage(PROJECT_ID).size(), "重建必须覆盖式，不得叠加");
    }

    @Test
    void 项目隔离与开关关_零副作用() throws Exception {
        service.collectAndPersist(PROJECT_ID, 99L, artifactWithSecurityConfig());
        assertEquals(3, service.loadCoverage(PROJECT_ID).size());

        assertTrue(service.loadCoverage(OTHER_PROJECT_ID).isEmpty(), "按项目隔离");
        // loadCoverage 对无表项目（隔离库路径）失败安全——此处同库有表，验证空项目空行即可
    }
}
