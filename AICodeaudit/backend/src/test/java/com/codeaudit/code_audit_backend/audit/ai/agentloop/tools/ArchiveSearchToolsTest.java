package com.codeaudit.code_audit_backend.audit.ai.agentloop.tools;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-212/PR-A（TODO-213）：ArchiveSearchTools 双宿主迁移回归
 * （原 PatrolArchiveTools 行为锁定——巡检轨道与主轨道控制范式缺陷共用同一实现）。
 */
class ArchiveSearchToolsTest {

    @TempDir
    Path tempDir;

    private static final String CONFIG_ENTRY = "src/main/java/demo/SecurityConfig.java";
    private static final String CONFIG_SOURCE =
            "package demo;\n"
            + "public class SecurityConfig implements WebMvcConfigurer {\n"
            + "  @RequiresPermission(\"order:read\")\n"
            + "  @Override\n"
            + "  public void addInterceptors(InterceptorRegistry registry) {\n"
            + "    registry.addInterceptor(new AuthInterceptor()).addPathPatterns(\"/api/**\");\n"
            + "  }\n"
            + "}\n";

    private ProjectArchiveSession openSession() throws Exception {
        Path zipPath = tempDir.resolve("artifact.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zipPath), StandardCharsets.UTF_8)) {
            zos.putNextEntry(new ZipEntry(CONFIG_ENTRY));
            zos.write(CONFIG_SOURCE.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), "artifact.zip", null);
        assertNotNull(session, "会话对象必须非空");
        assertTrue(session.isZipReady(), "真实 zip 夹具应打开为可用会话");
        return session;
    }

    @Test
    void 安全配置检索_命中文件与行号() throws Exception {
        ProjectArchiveSession session = openSession();
        AgentToolbox.Tool tool = ArchiveSearchTools.searchSecurityConfig(session);

        String out = tool.execute(new HashMap<String, Object>());

        assertTrue(out.contains("addInterceptor"), "应命中 addInterceptor 模式，实际:\n" + out);
        assertTrue(out.contains("SecurityConfig.java"), "命中须带文件定位");
        assertTrue(out.contains("#L"), "命中须带行号");
        session.close();
    }

    @Test
    void 安全配置检索_query聚焦单模式() throws Exception {
        ProjectArchiveSession session = openSession();
        AgentToolbox.Tool tool = ArchiveSearchTools.searchSecurityConfig(session);

        Map<String, Object> args = new HashMap<String, Object>();
        args.put("query", "WebMvcConfigurer");
        String out = tool.execute(args);

        assertTrue(out.contains("WebMvcConfigurer"), "聚焦检索应命中 query 模式");
        assertTrue(out.contains("#L2"), "命中行号应为第 2 行（类声明行）");
        session.close();
    }

    @Test
    void 安全配置检索_未命中返回NOT_FOUND证据附版本() throws Exception {
        ProjectArchiveSession session = openSession();
        AgentToolbox.Tool tool = ArchiveSearchTools.searchSecurityConfig(session);

        Map<String, Object> args = new HashMap<String, Object>();
        args.put("query", "totally-absent-pattern");
        String out = tool.execute(args);

        assertTrue(out.contains("NOT_FOUND"), "未命中须返回 NOT_FOUND 证据形态");
        assertTrue(out.contains(SecurityConfigPatternLibrary.builtin().version()),
                "NOT_FOUND 证据须附模式库版本（可追溯）");
        session.close();
    }

    @Test
    void PRB_正则增量条目命中自研注解() throws Exception {
        ProjectArchiveSession session = openSession();
        // 自研鉴权注解形态：内置 38 条子串模式全部不命中，仅正则增量可命中
        java.util.List<SecurityConfigPatternLibrary.Entry> overrides =
                SecurityConfigPatternLibrary.loadOverrides(writeOverridesFile("regex:@RequiresPerm\\w*"));
        SecurityConfigPatternLibrary merged =
                SecurityConfigPatternLibrary.merge(SecurityConfigPatternLibrary.builtin(), overrides);
        AgentToolbox.Tool tool = ArchiveSearchTools.searchSecurityConfig(session, merged);

        String out = tool.execute(new HashMap<String, Object>());

        assertTrue(out.contains("@RequiresPerm\\w*（regex）"), "正则条目命中须带（regex）块标，实际:\n" + out);
        assertTrue(out.contains("@RequiresPermission(\"order:read\")"),
                "应命中夹具中的自研注解行（trim 后原文），实际:\n" + out);
        session.close();
    }

    @Test
    void PRB_NOT_FOUND版本含增量计数() throws Exception {
        ProjectArchiveSession session = openZipSessionWithLines(java.util.Collections.singletonList(
                "int noop = 1;"));
        java.util.List<SecurityConfigPatternLibrary.Entry> overrides =
                SecurityConfigPatternLibrary.loadOverrides(writeOverridesFile("regex:@Nothing\\d+"));
        SecurityConfigPatternLibrary merged =
                SecurityConfigPatternLibrary.merge(SecurityConfigPatternLibrary.builtin(), overrides);
        AgentToolbox.Tool tool = ArchiveSearchTools.searchSecurityConfig(session, merged);

        Map<String, Object> args = new HashMap<String, Object>();
        args.put("query", "absent-again");
        String out = tool.execute(args);

        assertTrue(out.contains("NOT_FOUND"));
        assertTrue(out.contains("ovr-1"), "NOT_FOUND 版本须反映增量计数，实际: " + out);
        session.close();
    }

    @Test
    void PRB_注册类豁免全局截断() throws Exception {
        // 11 个非注册类模式 × 7 行（每模式 6 命中=66 > 60 全局预算）+ 注册类 addInterceptor 3 行：
        // 注册类块必须全量出现，非注册类触预算带截断说明
        String[] fillerPatterns = {
                "SecurityConfig", "WebSecurityConfigurerAdapter", "EnableWebSecurity",
                "WebMvcConfigurer", "HandlerInterceptor", "OncePerRequestFilter",
                "PreAuthorize", "permitAll", "authenticated()", "jwt", "shiro-spring"};
        java.util.List<String> lines = new java.util.ArrayList<String>();
        for (String pattern : fillerPatterns) {
            for (int i = 0; i < 7; i++) {
                lines.add("// filler " + pattern + " line " + i);
            }
        }
        lines.add("registry.addInterceptor(new AuthInterceptor());");
        lines.add("registry.addInterceptor(new AdminInterceptor());");
        lines.add("registry.addInterceptor(new ApiInterceptor());");
        ProjectArchiveSession session = openZipSessionWithLines(lines);

        AgentToolbox.Tool tool = ArchiveSearchTools.searchSecurityConfig(session);
        String out = tool.execute(new HashMap<String, Object>());

        assertTrue(out.contains("【addInterceptor（注册类）】"),
                "注册类块须带（注册类）标，实际:\n" + out);
        assertTrue(out.contains("AdminInterceptor") && out.contains("ApiInterceptor"),
                "注册类块不得被全局预算截掉");
        assertTrue(out.contains("截断"), "非注册类超预算须带截断说明");
        session.close();
    }

    private java.nio.file.Path writeOverridesFile(String content) throws Exception {
        java.nio.file.Path file = tempDir.resolve("overrides-" + System.nanoTime() + ".txt");
        java.nio.file.Files.write(file, content.getBytes(StandardCharsets.UTF_8));
        return file;
    }

    /** 构造只含给定行的 zip 会话（PR-B 场景夹具）。 */
    private ProjectArchiveSession openZipSessionWithLines(java.util.List<String> lines) throws Exception {
        StringBuilder sb = new StringBuilder();
        for (String line : lines) {
            sb.append(line).append('\n');
        }
        java.nio.file.Path zipPath = tempDir.resolve("artifact-" + System.nanoTime() + ".zip");
        try (java.util.zip.ZipOutputStream zos = new java.util.zip.ZipOutputStream(
                java.nio.file.Files.newOutputStream(zipPath), StandardCharsets.UTF_8)) {
            zos.putNextEntry(new java.util.zip.ZipEntry("src/main/java/demo/Big.java"));
            zos.write(sb.toString().getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), zipPath.getFileName().toString(), null);
        assertTrue(session.isZipReady());
        return session;
    }

    @Test
    void 读源文件_完整路径与类简单名回退() throws Exception {
        ProjectArchiveSession session = openSession();
        AgentToolbox.Tool tool = ArchiveSearchTools.readSourceFile(session);

        Map<String, Object> byPath = new HashMap<String, Object>();
        byPath.put("path", CONFIG_ENTRY);
        String out1 = tool.execute(byPath);
        assertTrue(out1.contains("addInterceptors"), "完整路径应读到源码");

        Map<String, Object> byName = new HashMap<String, Object>();
        byName.put("path", "SecurityConfig");
        String out2 = tool.execute(byName);
        assertTrue(out2.contains("addInterceptors"), "类简单名唯一命中应回传整类源码");
        session.close();
    }

    @Test
    void 读源文件_缺参必填引导() throws Exception {
        ProjectArchiveSession session = openSession();
        AgentToolbox.Tool tool = ArchiveSearchTools.readSourceFile(session);

        String out = tool.execute(new HashMap<String, Object>());
        assertTrue(out.contains("参数 path 必填"), "缺参须返回引导语，实际: " + out);
        session.close();
    }

    @Test
    void sourceRangeReturnsActualDeliveryReceiptsAndRejectsTraversal() throws Exception {
        try (ProjectArchiveSession session = openSession()) {
            Map<String, Object> args = new HashMap<String, Object>();
            args.put("path", CONFIG_ENTRY);
            args.put("startLine", 5);
            args.put("endLine", 6);
            args.put("maxChars", 20);
            com.alibaba.fastjson2.JSONObject output = com.alibaba.fastjson2.JSONObject.parseObject(
                    ArchiveSearchTools.readSourceFile(session).execute(args));
            assertEquals("FOUND", output.getString("resolution"));
            assertEquals("WINDOW", output.getString("extent"));
            assertTrue(output.getBooleanValue("truncated"));
            assertNotNull(output.getString("deliveryReceiptId"));
            args.put("path", "../" + CONFIG_ENTRY);
            output = com.alibaba.fastjson2.JSONObject.parseObject(ArchiveSearchTools.readSourceFile(session).execute(args));
            assertEquals("INVALID_PATH", output.getString("reasonCode"));
        }
    }

    @Test
    void runtimeClippingPreservesValidJsonAndUpdatesDeliveredRanges() throws Exception {
        try (ProjectArchiveSession session = openSession()) {
            Map<String, Object> args = new HashMap<String, Object>();
            args.put("path", CONFIG_ENTRY);
            String original = ArchiveSearchTools.readSourceFile(session).execute(args);
            com.alibaba.fastjson2.JSONObject before = com.alibaba.fastjson2.JSONObject.parseObject(original);
            assertFalse(before.getBooleanValue("truncated"));
            String clipped = AgentToolbox.capOutput(original, original.length() - 80);
            com.alibaba.fastjson2.JSONObject after = com.alibaba.fastjson2.JSONObject.parseObject(clipped);
            assertTrue(clipped.length() <= original.length() - 80);
            assertTrue(after.getBooleanValue("truncated"));
            assertEquals(before.getString("sourceSha256"), after.getString("sourceSha256"));
            assertTrue(after.getString("content").length() < before.getString("content").length());
        }
    }

    @Test
    void discoveryFindsNonServiceNamesAndPaginates() throws Exception {
        try (ProjectArchiveSession session = openSession()) {
            Map<String, Object> args = new HashMap<String, Object>();
            args.put("query", "SecurityConfig");
            args.put("limit", 1);
            com.alibaba.fastjson2.JSONObject result = com.alibaba.fastjson2.JSONObject.parseObject(
                    ArchiveSearchTools.discoverSource(session).execute(args));
            assertEquals(CONFIG_ENTRY, result.getJSONArray("paths").getString(0));
            assertFalse(result.getBooleanValue("hasMore"));
            assertFalse(result.getBooleanValue("inventoryLimited"));
            args.put("offset", 1);
            result = com.alibaba.fastjson2.JSONObject.parseObject(ArchiveSearchTools.discoverSource(session).execute(args));
            assertEquals(0, result.getJSONArray("paths").size());
        }
    }

    // ---- TODO-227 / W2（INV-P7）：配置文件可发现——三个检索工具的扫描面纳入配置条目 ----

    private ProjectArchiveSession openSessionWithConfig() throws Exception {
        Path zipPath = tempDir.resolve("artifact-cfg.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zipPath), StandardCharsets.UTF_8)) {
            zos.putNextEntry(new ZipEntry(CONFIG_ENTRY));
            zos.write(CONFIG_SOURCE.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
            zos.putNextEntry(new ZipEntry("src/main/resources/application.yml"));
            zos.write("mall:\n  console:\n    area-patterns: /api/console/**\n".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        return ProjectArchiveSession.open(tempDir.toString(), "artifact-cfg.zip", null);
    }

    @Test
    void 配置可发现_开启时三个检索工具都能命中配置文件() throws Exception {
        try (ProjectArchiveSession session = openSessionWithConfig()) {
            ProjectArchiveSession.setConfigDiscoveryEnabled(true);
            try {
                String discovered = ArchiveSearchTools.discoverSource(session).execute(
                        new HashMap<String, Object>(java.util.Collections.singletonMap("query", "application.yml")));
                assertTrue(discovered.contains("\"paths\":[\"src/main/resources/application.yml\"]"),
                        "discover_source 按文件名命中配置: " + discovered);

                String searched = ArchiveSearchTools.searchSecurityConfig(session).execute(
                        new HashMap<String, Object>(java.util.Collections.singletonMap("query", "area-patterns")));
                assertTrue(searched.contains("src/main/resources/application.yml#L3"),
                        "search_security_config 命中配置里的取值: " + searched);

                String grepped = ArchiveSearchTools.grepSource(session).execute(
                        new HashMap<String, Object>(java.util.Collections.singletonMap("pattern", "area-patterns")));
                assertTrue(grepped.contains("src/main/resources/application.yml#L3"), grepped);
            } finally {
                ProjectArchiveSession.setConfigDiscoveryEnabled(false);
            }
        }
    }

    @Test
    void 配置可发现_关闭时三个检索工具行为不变() throws Exception {
        try (ProjectArchiveSession session = openSessionWithConfig()) {
            ProjectArchiveSession.setConfigDiscoveryEnabled(false);
            String discovered = ArchiveSearchTools.discoverSource(session).execute(
                    new HashMap<String, Object>(java.util.Collections.singletonMap("query", "application.yml")));
            assertTrue(discovered.contains("\"matchedInInventory\":0"), discovered);
            String searched = ArchiveSearchTools.searchSecurityConfig(session).execute(
                    new HashMap<String, Object>(java.util.Collections.singletonMap("query", "area-patterns")));
            assertTrue(searched.contains("NOT_FOUND"), searched);
            String grepped = ArchiveSearchTools.grepSource(session).execute(
                    new HashMap<String, Object>(java.util.Collections.singletonMap("pattern", "area-patterns")));
            assertTrue(grepped.startsWith("无命中"), grepped);
        }
    }
}
