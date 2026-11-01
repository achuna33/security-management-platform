package com.codeaudit.code_audit_backend.audit.inspect;

import com.codeaudit.code_audit_backend.analysis.worker.JavaDeepWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.PhpAnalysisWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.WorkerInspectResponses;
import com.codeaudit.code_audit_backend.audit.cpg.CPGParserEngine;
import com.codeaudit.code_audit_backend.controller.FileUploadController;
import com.codeaudit.code_audit_backend.scan.ProjectGraphMutationGuard;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.service.Neo4jService;
import com.codeaudit.code_audit_backend.service.UploadPathHealingService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.ResponseEntity;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * /api/code-inspect/* 路由层关键契约：
 * ① PHP 调用链路在 Neo4j 图未命中时降级为引擎按需单文件调用图，
 *    且行结构与 /api/neo4j/call-graph/by-file 同构（m/r/other，前端零改消费）；
 * ② php 文本检视（ast/syntax-tree）转发 worker 并透传降级语义。
 */
class EngineInspectServiceTest {

    private FileUploadController fileUploadController;
    private PhpAnalysisWorkerClient phpAnalysisWorkerClient;
    private com.codeaudit.code_audit_backend.analysis.worker.PythonAnalysisWorkerClient pythonAnalysisWorkerClient;
    private JavaDeepWorkerClient javaDeepWorkerClient;
    private UploadPathHealingService uploadPathHealingService;
    private CPGParserEngine cpgParserEngine;
    private ProjectGraphMutationGuard graphGuard;
    private Neo4jService neo4jService;
    private EngineInspectService service;

    @TempDir
    Path tempDir;

    @BeforeEach
    void setUp() {
        fileUploadController = mock(FileUploadController.class);
        phpAnalysisWorkerClient = mock(PhpAnalysisWorkerClient.class);
        javaDeepWorkerClient = mock(JavaDeepWorkerClient.class);
        when(javaDeepWorkerClient.inspectAvailable()).thenReturn(false);
        uploadPathHealingService = mock(UploadPathHealingService.class);
        cpgParserEngine = mock(CPGParserEngine.class);
        neo4jService = mock(Neo4jService.class);
        graphGuard = new ProjectGraphMutationGuard(mock(AuditTaskRepository.class));
        pythonAnalysisWorkerClient = mock(com.codeaudit.code_audit_backend.analysis.worker
                .PythonAnalysisWorkerClient.class);
        service = new EngineInspectService(fileUploadController, phpAnalysisWorkerClient,
                pythonAnalysisWorkerClient, javaDeepWorkerClient, uploadPathHealingService,
                cpgParserEngine, graphGuard, neo4jService);
    }

    private Path zipWithPhpEntry() throws Exception {
        Path zip = tempDir.resolve("artifact.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zip))) {
            zos.putNextEntry(new ZipEntry("app/Service/UserService.php"));
            zos.write("<?php\nfunction load(): void {}\n".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        return zip;
    }

    @Test
    @SuppressWarnings("unchecked")
    void phpCallGraphFallsBackToEngineOnDemandWithNeo4jCompatibleRows() throws Exception {
        Path zip = zipWithPhpEntry();
        when(uploadPathHealingService.resolve("artifact.zip")).thenReturn(zip);
        when(neo4jService.executeQuery(anyString(), anyMap())).thenReturn(Collections.emptyList());

        WorkerInspectResponses.CallGraphResponse engine = new WorkerInspectResponses.CallGraphResponse();
        WorkerInspectResponses.CallGraphNode top = new WorkerInspectResponses.CallGraphNode();
        top.setId("top");
        top.setName("UserService.php（顶层代码）");
        top.setKind("top-level");
        top.setLine(1);
        WorkerInspectResponses.CallGraphNode fn = new WorkerInspectResponses.CallGraphNode();
        fn.setId("fn:load");
        fn.setName("load");
        fn.setKind("function");
        fn.setLine(2);
        WorkerInspectResponses.CallGraphNode external = new WorkerInspectResponses.CallGraphNode();
        external.setId("ext:0");
        external.setName("strlen()");
        external.setKind("external-function");
        external.setExternal(true);
        engine.setNodes(new ArrayList<WorkerInspectResponses.CallGraphNode>(
                java.util.Arrays.asList(top, fn, external)));
        WorkerInspectResponses.CallGraphEdge edge = new WorkerInspectResponses.CallGraphEdge();
        edge.setFrom("top");
        edge.setTo("ext:0");
        edge.setLine(2);
        engine.setEdges(new ArrayList<WorkerInspectResponses.CallGraphEdge>(
                java.util.Collections.singletonList(edge)));
        engine.setDotText("digraph \"UserService.php\" { }");
        when(phpAnalysisWorkerClient.inspectCallGraph(eq("app/Service/UserService.php"), anyString()))
                .thenReturn(engine);

        ResponseEntity<?> response = service.callGraph(7L, "artifact.zip",
                "app/Service/UserService.php", "php");

        assertEquals(200, response.getStatusCodeValue());
        Map<String, Object> body = (Map<String, Object>) response.getBody();
        assertEquals("ok", body.get("status"));
        List<Map<String, Object>> rows = (List<Map<String, Object>>) body.get("results");
        assertEquals(1, rows.size());
        Map<String, Object> row = rows.get(0);
        Map<String, Object> m = (Map<String, Object>) row.get("m");
        Map<String, Object> r = (Map<String, Object>) row.get("r");
        Map<String, Object> other = (Map<String, Object>) row.get("other");
        assertNotNull(m);
        assertNotNull(r);
        assertEquals("CALLS", r.get("type"));
        assertEquals(m.get("id"), r.get("startNodeId"));
        assertEquals(other.get("id"), r.get("endNodeId"));
        assertEquals("Method", ((List<String>) m.get("labels")).get(0));
        Map<String, Object> properties = (Map<String, Object>) other.get("properties");
        assertEquals(Boolean.TRUE, properties.get("external"));
        @SuppressWarnings("unchecked")
        Map<String, Object> meta = (Map<String, Object>) body.get("meta");
        assertEquals("engine", meta.get("source"));
        assertEquals("engine-on-demand", meta.get("queryMode"));
        assertTrue(((String) meta.get("dotText")).contains("digraph"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void phpAstForwardsWorkerResultAndMarksSource() throws Exception {
        Path zip = zipWithPhpEntry();
        when(uploadPathHealingService.resolve("artifact.zip")).thenReturn(zip);

        WorkerInspectResponses.AstResponse ast = new WorkerInspectResponses.AstResponse();
        ast.setAstText("Stmt_Function name=load (line 2)");
        ast.setParseError(false);
        when(phpAnalysisWorkerClient.inspectAst(eq("app/Service/UserService.php"), anyString()))
                .thenReturn(ast);

        ResponseEntity<?> response = service.ast("artifact.zip", "app/Service/UserService.php");

        assertEquals(200, response.getStatusCodeValue());
        Map<String, Object> body = (Map<String, Object>) response.getBody();
        assertEquals("Stmt_Function name=load (line 2)", body.get("content"));
        assertEquals("engine", body.get("source"));
        assertEquals("PHP_SAST", body.get("engine"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void phpAstReturnsReadableDegradedTextWhenWorkerDown() throws Exception {
        Path zip = zipWithPhpEntry();
        when(uploadPathHealingService.resolve("artifact.zip")).thenReturn(zip);
        when(phpAnalysisWorkerClient.inspectAst(anyString(), anyString()))
                .thenThrow(new IllegalStateException("connect refused"));

        ResponseEntity<?> response = service.ast("artifact.zip", "app/Service/UserService.php");

        assertEquals(200, response.getStatusCodeValue());
        Map<String, Object> body = (Map<String, Object>) response.getBody();
        String content = (String) body.get("content");
        assertTrue(content.contains("php-analysis-worker"));
        assertEquals(Boolean.TRUE, body.get("engineUnavailable"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void javaSourceAstUsesWorkerWhenAvailable() throws Exception {
        Path zip = tempDir.resolve("java-src.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zip))) {
            zos.putNextEntry(new ZipEntry("src/Demo.java"));
            zos.write("class Demo { void hello() {} }".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        when(uploadPathHealingService.resolve("java-src.zip")).thenReturn(zip);
        when(javaDeepWorkerClient.inspectAvailable()).thenReturn(true);
        WorkerInspectResponses.AstResponse ast = new WorkerInspectResponses.AstResponse();
        ast.setAstText("CompilationUnit\n  class Demo\n    method hello()");
        ast.setParseError(false);
        when(javaDeepWorkerClient.inspectAst(eq("src/Demo.java"), anyString())).thenReturn(ast);

        ResponseEntity<?> response = service.ast("java-src.zip", "src/Demo.java");

        assertEquals(200, response.getStatusCodeValue());
        Map<String, Object> body = (Map<String, Object>) response.getBody();
        assertEquals("engine", body.get("source"));
        assertEquals("JAVA_DEEP", body.get("engine"));
        assertTrue(String.valueOf(body.get("content")).contains("class Demo"));
        assertEquals(Boolean.FALSE, body.get("parseError"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void javaSourceSyntaxTreeUsesWorkerWhenAvailable() throws Exception {
        Path zip = tempDir.resolve("java-syntax.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zip))) {
            zos.putNextEntry(new ZipEntry("src/Demo.java"));
            zos.write("class Demo {}".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        when(uploadPathHealingService.resolve("java-syntax.zip")).thenReturn(zip);
        when(javaDeepWorkerClient.inspectAvailable()).thenReturn(true);
        WorkerInspectResponses.AstResponse ast = new WorkerInspectResponses.AstResponse();
        ast.setAstText("CompilationUnit\n  ClassOrInterfaceDeclaration");
        ast.setParseError(false);
        when(javaDeepWorkerClient.inspectSyntaxTree(eq("src/Demo.java"), anyString())).thenReturn(ast);

        ResponseEntity<?> response = service.syntaxTree("java-syntax.zip", "src/Demo.java");

        assertEquals(200, response.getStatusCodeValue());
        Map<String, Object> body = (Map<String, Object>) response.getBody();
        assertEquals("engine", body.get("source"));
        assertEquals("JAVA_DEEP", body.get("engine"));
        assertTrue(String.valueOf(body.get("content")).contains("CompilationUnit"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void javaSourceCpgUsesWorkerWhenAvailable() throws Exception {
        Path zip = tempDir.resolve("java-cpg.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zip))) {
            zos.putNextEntry(new ZipEntry("src/Demo.java"));
            zos.write("class Demo { void hello() {} }".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        when(uploadPathHealingService.resolve("java-cpg.zip")).thenReturn(zip);
        when(javaDeepWorkerClient.inspectAvailable()).thenReturn(true);
        WorkerInspectResponses.CpgResponse cpg = new WorkerInspectResponses.CpgResponse();
        cpg.setParseError(false);
        cpg.setNodeCount(2);
        cpg.setEdgeCount(1);
        WorkerInspectResponses.CpgNode file = new WorkerInspectResponses.CpgNode();
        file.setId("file:src/Demo.java");
        file.setType("File");
        file.setName("src/Demo.java");
        cpg.getNodes().add(file);
        when(javaDeepWorkerClient.inspectCpg(eq("src/Demo.java"), anyString())).thenReturn(cpg);

        ResponseEntity<?> response = service.cpg(null, "java-cpg.zip", "src/Demo.java");

        assertEquals(200, response.getStatusCodeValue());
        Map<String, Object> body = (Map<String, Object>) response.getBody();
        assertEquals("engine", body.get("source"));
        assertEquals("JAVA_DEEP", body.get("engine"));
        assertEquals(Boolean.TRUE, body.get("success"));
        assertEquals(2, body.get("nodeCount"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void javaClassCpgUsesWorkerWhenAvailable() throws Exception {
        Path zip = tempDir.resolve("java-class.zip");
        byte[] fakeClass = new byte[] {(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE, 0, 0, 0, 1};
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zip))) {
            zos.putNextEntry(new ZipEntry("com/example/Demo.class"));
            zos.write(fakeClass);
            zos.closeEntry();
        }
        when(uploadPathHealingService.resolve("java-class.zip")).thenReturn(zip);
        when(javaDeepWorkerClient.inspectAvailable()).thenReturn(true);
        WorkerInspectResponses.CpgResponse cpg = new WorkerInspectResponses.CpgResponse();
        cpg.setParseError(false);
        cpg.setNodeCount(1);
        cpg.setEdgeCount(0);
        when(javaDeepWorkerClient.inspectCpg(eq("com/example/Demo.class"), eq(null), anyString())).thenReturn(cpg);

        ResponseEntity<?> response = service.cpg(null, "java-class.zip", "com/example/Demo.class");

        assertEquals(200, response.getStatusCodeValue());
        Map<String, Object> body = (Map<String, Object>) response.getBody();
        assertEquals("engine", body.get("source"));
        assertEquals("JAVA_DEEP", body.get("engine"));
        assertEquals(Boolean.TRUE, body.get("success"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void javaClassAstUsesWorkerWhenAvailable() throws Exception {
        Path zip = tempDir.resolve("java-ast-class.zip");
        byte[] fakeClass = new byte[] {(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE};
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zip))) {
            zos.putNextEntry(new ZipEntry("com/example/Demo.class"));
            zos.write(fakeClass);
            zos.closeEntry();
        }
        when(uploadPathHealingService.resolve("java-ast-class.zip")).thenReturn(zip);
        when(javaDeepWorkerClient.inspectAvailable()).thenReturn(true);
        WorkerInspectResponses.AstResponse ast = new WorkerInspectResponses.AstResponse();
        ast.setAstText("ClassFile\n  class Demo\n    method hello()V");
        ast.setParseError(false);
        when(javaDeepWorkerClient.inspectAst(eq("com/example/Demo.class"), eq(null), anyString())).thenReturn(ast);

        ResponseEntity<?> response = service.ast("java-ast-class.zip", "com/example/Demo.class");

        assertEquals(200, response.getStatusCodeValue());
        Map<String, Object> body = (Map<String, Object>) response.getBody();
        assertEquals("engine", body.get("source"));
        assertEquals("JAVA_DEEP", body.get("engine"));
        assertTrue(String.valueOf(body.get("content")).contains("class Demo"));
    }

    @Test
    void languageHelpersMatchNeo4jControllerSemantics() {
        assertEquals("php", EngineInspectService.resolveCallGraphLanguage(null, "a/b/C.php"));
        assertEquals("java", EngineInspectService.resolveCallGraphLanguage(null, "a/b/C.class"));
        assertEquals("go", EngineInspectService.resolveCallGraphLanguage("GO", "x.go"));
        assertEquals("unknown", EngineInspectService.resolveCallGraphLanguage(null, "a.xml"));
        assertEquals("com.acme.User", EngineInspectService.entryNameToJvmClassName("BOOT-INF/classes/com/acme/User.class"));
        assertEquals("a/b/c.php", EngineInspectService.normalizeEntryPath(".//a/b/c.php"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void archiveJavaSourceCpgReturnsFailureNotEmptySuccess() throws Exception {
        Path zip = tempDir.resolve("artifact.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zip))) {
            zos.putNextEntry(new ZipEntry("src/Foo.java"));
            zos.write("class Foo {}".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        when(uploadPathHealingService.resolve("artifact.zip")).thenReturn(zip);

        ResponseEntity<?> response = service.cpg(null, "artifact.zip", "src/Foo.java");

        assertEquals(200, response.getStatusCodeValue());
        Map<String, Object> body = (Map<String, Object>) response.getBody();
        assertFalse(Boolean.TRUE.equals(body.get("success")));
        String message = String.valueOf(body.get("message"));
        assertTrue(message.contains(".java"));
        assertTrue(message.contains(".class"));
        assertEquals("server-jvm-facade", body.get("source"));
    }
}
