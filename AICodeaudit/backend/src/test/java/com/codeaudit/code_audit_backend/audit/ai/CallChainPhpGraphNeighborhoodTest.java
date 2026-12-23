package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.service.PhpGraphQueryService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class CallChainPhpGraphNeighborhoodTest {

    @TempDir
    Path tempDir;

    private CallChainCodeExtractor extractor;
    private PhpGraphQueryService graphQueryService;

    @BeforeEach
    void setUp() {
        extractor = new CallChainCodeExtractor();
        ReflectionTestUtils.setField(extractor, "uploadFilePath", tempDir.toString());
        ReflectionTestUtils.setField(extractor, "maxCodeChars", 48000);
        ReflectionTestUtils.setField(extractor, "fullCodeFrameCount", 6);
        ReflectionTestUtils.setField(extractor, "codePriorityMode", "sink-centric");
        ReflectionTestUtils.setField(extractor, "sinkNeighborFrames", 2);
        graphQueryService = mock(PhpGraphQueryService.class);
        extractor.setPhpGraphQueryService(graphQueryService);
    }

    @Test
    void phpContextIncludesNeighborhoodAndPromptSection() throws Exception {
        Map<String, Object> neighbor = new HashMap<String, Object>();
        neighbor.put("logicalId", "php:app/Http/Controllers/UserController.php#show");
        when(graphQueryService.queryNeighborhood(eq(34L),
                eq("php:app/Repositories/UserRepo.php#find"), eq(1), eq("in"), eq(true)))
                .thenReturn(Collections.singletonList(neighbor));

        CallChainAuditContext ctx = buildPhpContext(entryReachChain());
        assertNotNull(ctx);
        assertEquals("php", ctx.getLanguage());
        Map<String, Object> neighborhood = ctx.getPhpGraphNeighborhood();
        assertNotNull(neighborhood);
        assertEquals("php:app/Repositories/UserRepo.php#find", neighborhood.get("sinkLogicalId"));
        assertEquals("both", neighborhood.get("source"));
        @SuppressWarnings("unchecked")
        List<String> callers = (List<String>) neighborhood.get("callers");
        assertEquals(Collections.singletonList("php:app/Http/Controllers/UserController.php#show"),
                callers);
        assertTrue(String.valueOf(neighborhood.get("entryReachSummary"))
                .contains("php:app/Http/Controllers/UserController.php#show"));

        EnvVariableRepository repository = mock(EnvVariableRepository.class);
        when(repository.findByVarName("Audit_prompt")).thenReturn(Optional.empty());
        String prompt = new AuditPromptBuilder(repository).buildPrompt(ctx);
        assertTrue(prompt.contains("## 图邻域（调用方 Top5 / 入口可达）"));
        assertTrue(prompt.contains("php:app/Http/Controllers/UserController.php#show"));
        assertTrue(prompt.contains("source: both"));
    }

    @Test
    void neo4jFailureStillSucceedsUsingEntryReach() throws Exception {
        when(graphQueryService.queryNeighborhood(anyLong(), anyString(), anyInt(), anyString(), anyBoolean()))
                .thenThrow(new RuntimeException("neo4j down"));

        CallChainAuditContext ctx = buildPhpContext(entryReachChain());
        assertNotNull(ctx);
        Map<String, Object> neighborhood = ctx.getPhpGraphNeighborhood();
        assertNotNull(neighborhood);
        assertEquals("entryReach", neighborhood.get("source"));
        @SuppressWarnings("unchecked")
        List<String> callers = (List<String>) neighborhood.get("callers");
        assertTrue(callers == null || callers.isEmpty());
    }

    @Test
    void javaLanguageLeavesNeighborhoodNull() throws Exception {
        String source = "package com.example;\npublic class FileReadController {\n"
                + "  public String readFile(String p) { return p; }\n}\n";
        Path artifact = tempDir.resolve("java-app.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            output.putNextEntry(new ZipEntry("com/example/FileReadController.java"));
            output.write(source.getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }
        String callGraph = "{"
                + "\"relationship\":\"x->y\","
                + "\"x\":{\"properties\":{"
                + "\"logicalId\":\"com.example.FileReadController.readFile(Ljava/lang/String;)Ljava/lang/String;\","
                + "\"className\":\"com.example.FileReadController\","
                + "\"name\":\"readFile\",\"line\":\"2\"}},"
                + "\"y\":{\"properties\":{"
                + "\"logicalId\":\"java.io.FileReader.(Ljava/lang/String;)V\","
                + "\"className\":\"java.io.FileReader\",\"name\":\"\"}}"
                + "}";
        VulnerabilityDTO vuln = new VulnerabilityDTO();
        vuln.setId(1L);
        vuln.setProjectId(34L);
        vuln.setType("PATH_TRAVERSAL");
        vuln.setCallGraph(callGraph);
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), null)) {
            CallChainAuditContext ctx = extractor.buildContext(vuln, session);
            assertNotNull(ctx);
            assertNull(ctx.getPhpGraphNeighborhood());
        }
    }

    @Test
    void goContextIncludesNeighborhoodAndDropsRouteSyntheticAndVendorCallers() throws Exception {
        Map<String, Object> business = new HashMap<String, Object>();
        business.put("logicalId", "go:demo/internal/api.handler func()");
        Map<String, Object> routeNode = new HashMap<String, Object>();
        routeNode.put("logicalId", "go-route:GET /api/users");
        routeNode.put("synthetic", Boolean.TRUE);
        Map<String, Object> vendor = new HashMap<String, Object>();
        vendor.put("logicalId", "go:vendor/github.com/lib/x.Query func(string)");
        vendor.put("vendor", Boolean.TRUE);
        Map<String, Object> vendorByPath = new HashMap<String, Object>();
        // 旧图里的 vendor 节点没有 vendor 属性：按路径兜底剔除
        vendorByPath.put("logicalId", "php:vendor/laravel/framework/src/Support/Str.php#random");
        when(graphQueryService.queryNeighborhood(eq(34L),
                eq("go:demo/internal/db.query func(string)"), eq(1), eq("in"), eq(true)))
                .thenReturn(Arrays.asList(vendor, routeNode, business, vendorByPath));

        CallChainAuditContext ctx = buildScriptContext("go-project.zip", "handler.go", "package main\n",
                "go:demo/internal/api.handler func()", "go:demo/internal/db.query func(string)");
        assertEquals("go", ctx.getLanguage());
        Map<String, Object> neighborhood = ctx.getPhpGraphNeighborhood();
        assertNotNull(neighborhood, "图邻域不再只对 PHP 生效");
        assertEquals("go:demo/internal/db.query func(string)", neighborhood.get("sinkLogicalId"));
        // 路由合成节点与 vendor 符号不是代码里的调用方：不进「调用方 Top5」
        assertEquals(Collections.singletonList("go:demo/internal/api.handler func()"),
                neighborhood.get("callers"));
        // Go 没有 entryReach 投影：来源只记 neo4j
        assertEquals("neo4j", neighborhood.get("source"));

        EnvVariableRepository repository = mock(EnvVariableRepository.class);
        when(repository.findByVarName("Audit_prompt")).thenReturn(Optional.empty());
        String prompt = new AuditPromptBuilder(repository).buildPrompt(ctx);
        assertTrue(prompt.contains("## 图邻域（调用方 Top5 / 入口可达）"));
        assertTrue(prompt.contains("go:demo/internal/api.handler func()"));
        assertFalse(prompt.contains("go-route:"));
        assertFalse(prompt.contains("vendor/"));
    }

    @Test
    void pythonContextIncludesNeighborhoodWithoutEntryReach() throws Exception {
        Map<String, Object> caller = new HashMap<String, Object>();
        caller.put("logicalId", "python:app/views.py#UserService.query");
        Map<String, Object> routeNode = new HashMap<String, Object>();
        routeNode.put("logicalId", "python-route:GET /users");
        routeNode.put("synthetic", Boolean.TRUE);
        when(graphQueryService.queryNeighborhood(eq(34L), eq("python:app/models.py#run_sql"), eq(1), eq("in"), eq(true)))
                .thenReturn(Arrays.asList(routeNode, caller));

        CallChainAuditContext ctx = buildScriptContext("py-project.zip", "app/models.py", "import os\n",
                "python:app/views.py#UserService.query", "python:app/models.py#run_sql");
        assertEquals("python", ctx.getLanguage());
        Map<String, Object> neighborhood = ctx.getPhpGraphNeighborhood();
        assertNotNull(neighborhood);
        assertEquals(Collections.singletonList("python:app/views.py#UserService.query"),
                neighborhood.get("callers"));
        assertEquals("", neighborhood.get("entryReachSummary"));
    }

    @Test
    void vendorMarkedPhpCallerIsExcluded() throws Exception {
        Map<String, Object> vendor = new HashMap<String, Object>();
        vendor.put("logicalId", "php:app/Services/Helper.php#wrapped");
        vendor.put("vendor", Boolean.TRUE);
        Map<String, Object> business = new HashMap<String, Object>();
        business.put("logicalId", "php:app/Http/Controllers/UserController.php#show");
        when(graphQueryService.queryNeighborhood(eq(34L),
                eq("php:app/Repositories/UserRepo.php#find"), eq(1), eq("in"), eq(true)))
                .thenReturn(Arrays.asList(vendor, business));

        CallChainAuditContext ctx = buildPhpContext(entryReachChain());
        @SuppressWarnings("unchecked")
        List<String> callers = (List<String>) ctx.getPhpGraphNeighborhood().get("callers");
        assertEquals(Collections.singletonList("php:app/Http/Controllers/UserController.php#show"), callers);
    }

    /** 最小脚本项目：一个源文件 + relationship 形态的两帧调用图（语言由逻辑 ID 前缀决定）。 */
    private CallChainAuditContext buildScriptContext(String zipName, String entry, String source,
                                                     String callerId, String sinkId) throws Exception {
        Path artifact = tempDir.resolve(zipName);
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            output.putNextEntry(new ZipEntry(entry));
            output.write(source.getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }
        String callGraph = "{"
                + "\"relationship\":\"a->b\","
                + "\"a\":{\"properties\":{\"logicalId\":\"" + callerId + "\",\"name\":\"a\"}},"
                + "\"b\":{\"properties\":{\"logicalId\":\"" + sinkId + "\",\"name\":\"b\"}}"
                + "}";
        VulnerabilityDTO vuln = new VulnerabilityDTO();
        vuln.setId(11L);
        vuln.setProjectId(34L);
        vuln.setType("SQL_INJECTION");
        vuln.setCallGraph(callGraph);
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), null)) {
            return extractor.buildContext(vuln, session);
        }
    }

    private CallChainAuditContext buildPhpContext(List<Map<String, Object>> entryReach) throws Exception {
        String php = "<?php\nclass UserRepo { public function find($id) { return $id; } }\n";
        Path artifact = tempDir.resolve("php-app.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            output.putNextEntry(new ZipEntry("app/Repositories/UserRepo.php"));
            output.write(php.getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }
        String callGraph = "{"
                + "\"relationship\":\"a->b\","
                + "\"a\":{\"properties\":{"
                + "\"logicalId\":\"php:app/Http/Controllers/UserController.php#show\","
                + "\"className\":\"UserController\",\"name\":\"show\",\"line\":\"10\"}},"
                + "\"b\":{\"properties\":{"
                + "\"logicalId\":\"php:app/Repositories/UserRepo.php#find\","
                + "\"className\":\"UserRepo\",\"name\":\"find\",\"line\":\"20\"}}"
                + "}";
        VulnerabilityDTO vuln = new VulnerabilityDTO();
        vuln.setId(9L);
        vuln.setProjectId(34L);
        vuln.setType("SQL_INJECTION");
        vuln.setCallGraph(callGraph);
        vuln.setEntryReach(entryReach);
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), null)) {
            return extractor.buildContext(vuln, session);
        }
    }

    private static List<Map<String, Object>> entryReachChain() {
        Map<String, Object> chain = new LinkedHashMap<String, Object>();
        chain.put("entryLogicalId", "php:app/Http/Controllers/UserController.php#show");
        chain.put("sinkLogicalId", "php:app/Repositories/UserRepo.php#find");
        List<String> nodes = new ArrayList<String>();
        nodes.add("php:app/Http/Controllers/UserController.php#show");
        nodes.add("php:app/Repositories/UserRepo.php#find");
        chain.put("nodes", nodes);
        return Collections.singletonList(chain);
    }
}
