package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CallChainCodeExtractorTest {

    private CallChainCodeExtractor extractor;

    @TempDir
    Path tempDir;

    private static final String SAMPLE_GRAPH = "{"
            + "\"relationship\":\"x->y->z\","
            + "\"x\":{\"properties\":{"
            + "\"logicalId\":\"com.example.vuln.controller.FileReadController.readFile(Ljava/lang/String;)Ljava/lang/String;\","
            + "\"className\":\"com.example.vuln.controller.FileReadController\","
            + "\"name\":\"readFile\",\"line\":\"42\"}},"
            + "\"y\":{\"properties\":{"
            + "\"logicalId\":\"com.example.vuln.service.FileReadService.readFile(Ljava/lang/String;)Ljava/lang/String;\","
            + "\"className\":\"com.example.vuln.service.FileReadService\","
            + "\"name\":\"readFile\",\"line\":\"88\"}},"
            + "\"z\":{\"properties\":{"
            + "\"logicalId\":\"java.io.FileReader.(Ljava/lang/String;)V\","
            + "\"className\":\"java.io.FileReader\","
            + "\"name\":\"\",\"line\":\"\"}}"
            + "}";

    private static final String MULTI_PATH_GRAPH = "{"
            + "\"relationship\":\"a->b\","
            + "\"a\":{\"properties\":{\"logicalId\":\"com.example.Controller.one()V\",\"className\":\"com.example.Controller\",\"name\":\"one\",\"line\":\"10\"}},"
            + "\"b\":{\"properties\":{\"logicalId\":\"project#mapper\",\"className\":\"com.example.Mapper\",\"name\":\"select\",\"line\":\"20\"}},"
            + "\"mapperCallerGraph\":{\"chains\":["
            + "{\"relationship\":\"a->b\",\"a\":{\"properties\":{\"logicalId\":\"com.example.Controller.one()V\",\"className\":\"com.example.Controller\",\"name\":\"one\",\"line\":\"10\"}},\"b\":{\"properties\":{\"logicalId\":\"project#mapper\",\"className\":\"com.example.Mapper\",\"name\":\"select\",\"line\":\"20\"}}},"
            + "{\"relationship\":\"a->b\",\"a\":{\"properties\":{\"logicalId\":\"com.example.Controller.two()V\",\"className\":\"com.example.Controller\",\"name\":\"two\",\"line\":\"30\"}},\"b\":{\"properties\":{\"logicalId\":\"project#mapper\",\"className\":\"com.example.Mapper\",\"name\":\"select\",\"line\":\"20\"}}}"
            + "]}}";

    @BeforeEach
    void setUp() {
        extractor = new CallChainCodeExtractor();
        ReflectionTestUtils.setField(extractor, "uploadFilePath", "/tmp");
        ReflectionTestUtils.setField(extractor, "maxCodeChars", 48000);
        ReflectionTestUtils.setField(extractor, "fullCodeFrameCount", 6);
        ReflectionTestUtils.setField(extractor, "codePriorityMode", "sink-centric");
        ReflectionTestUtils.setField(extractor, "sinkNeighborFrames", 2);
    }

    @Test
    void parseCallChainNodes_preservesOrderAndMetadata() {
        List<CallChainNode> nodes = extractor.parseCallChainNodes(SAMPLE_GRAPH);
        assertEquals(3, nodes.size());
        assertEquals(0, nodes.get(0).getIndex());
        assertEquals(CallChainFrame.FrameRole.SOURCE, nodes.get(0).getRole());
        assertEquals("com.example.vuln.controller.FileReadController", nodes.get(0).getClassName());
        assertEquals("readFile", nodes.get(0).getMethodName());
        assertEquals(CallChainFrame.FrameRole.SINK, nodes.get(2).getRole());
        assertEquals("java.io.FileReader.(Ljava/lang/String;)V", nodes.get(2).getLogicalSignature());
    }

    @Test
    void normalizer_mapsConstructorSignature() {
        String raw = "java.io.FileReader.(Ljava/lang/String;)V";
        assertEquals("java.io.FileReader.<init>(Ljava/lang/String;)V",
                CallChainSignatureNormalizer.normalize(raw));
        assertTrue(CallChainSignatureNormalizer.lookupKeys(raw).contains(raw));
    }

    @Test
    void resolveFrameByMethodHint_disambiguatesReadFile() {
        List<CallChainFrame> chain = Arrays.asList(
                frame(0, "com.example.vuln.controller.FileReadController.readFile(Ljava/lang/String;)Ljava/lang/String;",
                        "FileReadController", "readFile", CallChainFrame.FrameRole.SOURCE),
                frame(1, "com.example.vuln.service.FileReadService.readFile(Ljava/lang/String;)Ljava/lang/String;",
                        "FileReadService", "readFile", CallChainFrame.FrameRole.INTERMEDIATE),
                frame(2, "java.io.FileReader.(Ljava/lang/String;)V",
                        "java.io.FileReader", "<init>", CallChainFrame.FrameRole.SINK)
        );
        CallChainAuditContext ctx = CallChainAuditContext.builder()
                .chainFrames(chain)
                .frames(chain)
                .build();

        CallChainFrame service = ctx.resolveFrameByMethodHint(
                "com.example.vuln.service.FileReadService.readFile");
        assertNotNull(service);
        assertEquals(1, service.getIndex());

        assertNull(ctx.resolveFrameByMethodHint("readFile"));
    }

    @Test
    void formatCodeBlocks_missingFrameShowsSignature() {
        CallChainFrame missing = frame(2, "java.io.FileReader.(Ljava/lang/String;)V",
                "java.io.FileReader", "<init>", CallChainFrame.FrameRole.SINK);
        missing.setCodeSource(CallChainFrame.CodeSource.MISSING);
        missing.setFullCode(false);
        missing.setMethodBlock(null);

        String blocks = extractor.formatCodeBlocks(Arrays.asList(missing));
        assertTrue(blocks.contains("java.io.FileReader.(Ljava/lang/String;)V"));
        assertTrue(blocks.contains("项目内未找到实现"));
    }

    @Test
    void buildContext_withoutZip_marksProjectFramesMissing() {
        VulnerabilityDTO vuln = new VulnerabilityDTO();
        vuln.setId(1L);
        vuln.setType("file_read");
        vuln.setDescription("path traversal");
        vuln.setSlink(".*FileReader.*");
        vuln.setCallGraph(SAMPLE_GRAPH);

        CallChainAuditContext ctx = extractor.buildContext(vuln, ProjectArchiveSession.open("/tmp", null, null));
        assertNotNull(ctx);
        assertEquals(3, ctx.getChainFrames().size());
        assertTrue(ctx.getStack().contains("调用链"));
        assertTrue(ctx.getType().contains("file_read"));
        assertTrue(ctx.getSlink().contains("FileReader"));
        for (CallChainFrame f : ctx.getChainFrames()) {
            assertEquals(CallChainFrame.CodeSource.MISSING, f.getCodeSource());
        }
    }

    @Test
    void buildContext_withoutCallGraphUsesEvidenceRelatedMethod() {
        VulnerabilityDTO vuln = new VulnerabilityDTO();
        vuln.setId(2L);
        vuln.setType("path_traversal");
        vuln.setFile("BenchmarkTest01239.java");
        vuln.setMethodName("doPost");
        vuln.setSlink("java.io.FileInputStream.<init>");

        AuditEvidenceContext evidence = AuditEvidenceContext.builder()
                .available(true)
                .evidenceComplete(false)
                .proofStatus("CANDIDATE")
                .formattedEvidence("engineProofStatus: CANDIDATE")
                .relatedMethods(Collections.singletonList(AuditEvidenceContext.MethodRef.builder()
                        .logicalSignature("org.example.Test.doSomething()Ljava/lang/String;")
                        .methodName("doSomething")
                        .role("PROPAGATION")
                        .build()))
                .build();

        CallChainAuditContext context = extractor.buildContext(
                vuln, ProjectArchiveSession.open("/tmp", null, null), evidence);

        assertNotNull(context);
        assertTrue(context.hasAuditContext());
        assertEquals(1, context.getRelatedFrames().size());
        assertEquals("doSomething", context.getRelatedFrames().get(0).getMethodName());
        assertTrue(context.getStack().contains("值依赖方法"));
    }

    @Test
    void buildContext_addsInnerClassValueProducerMissingFromControlCallChain() throws Exception {
        String source = "package org.owasp.benchmark.testcode;\n"
                + "public class BenchmarkTest01239 {\n"
                + "  public void doPost(String param) throws Exception {\n"
                + "    String bar = new Test().doSomething(param);\n"
                + "    String fileName = \"/tmp/\" + bar;\n"
                + "    new java.io.FileInputStream(fileName);\n"
                + "  }\n"
                + "  private class Test {\n"
                + "    public String doSomething(String param) {\n"
                + "      java.util.List<String> values = new java.util.ArrayList<String>();\n"
                + "      values.add(\"safe\"); values.add(param); values.add(\"moresafe\");\n"
                + "      values.remove(0);\n"
                + "      return values.get(1);\n"
                + "    }\n"
                + "  }\n"
                + "}\n";
        Path artifact = tempDir.resolve("benchmark.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            output.putNextEntry(new ZipEntry(
                    "org/owasp/benchmark/testcode/BenchmarkTest01239.java"));
            output.write(source.getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }

        String callGraph = "{"
                + "\"relationship\":\"caller->sink\","
                + "\"caller\":{\"properties\":{"
                + "\"logicalId\":\"org.owasp.benchmark.testcode.BenchmarkTest01239.doPost(Ljava/lang/String;)V\","
                + "\"className\":\"org.owasp.benchmark.testcode.BenchmarkTest01239\","
                + "\"name\":\"doPost\","
                + "\"file\":\"org/owasp/benchmark/testcode/BenchmarkTest01239.java\"}},"
                + "\"sink\":{\"properties\":{"
                + "\"logicalId\":\"java.io.FileInputStream.(Ljava/lang/String;)V\","
                + "\"className\":\"java.io.FileInputStream\","
                + "\"name\":\"<init>\"}}}"
                ;
        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setId(1239L);
        vulnerability.setType("PATH_TRAVERSAL");
        vulnerability.setCallGraph(callGraph);

        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), null)) {
            CallChainAuditContext context = extractor.buildContext(
                    vulnerability,
                    session,
                    AuditEvidenceContext.unavailable("CANDIDATE", "LEGACY_EVIDENCE"));

            assertNotNull(context);
            assertEquals(1, context.getRelatedFrames().size());
            CallChainFrame related = context.getRelatedFrames().get(0);
            assertEquals("doSomething", related.getMethodName());
            assertNotNull(related.getMethodBlock());
            assertTrue(related.getMethodBlock().contains("values.get(1)"), related.getMethodBlock());
            assertTrue(context.getUnresolvedRelatedMethods().isEmpty());
            CallChainFrame requestedInnerMethod = context.resolveFrameByMethodHint(
                    "org.owasp.benchmark.testcode.BenchmarkTest01239$Test.doSomething"
                            + "(Ljava/lang/String;)Ljava/lang/String;");
            assertNotNull(requestedInnerMethod,
                    "JNI inner-class request must resolve to the related source method");
            assertEquals("doSomething", requestedInnerMethod.getMethodName());
            assertTrue(requestedInnerMethod.getMethodBlock().contains("values.get(1)"));
            assertTrue(context.getStack().indexOf("doSomething")
                    < context.getStack().indexOf("FileInputStream"));
        }
    }

    @Test
    void buildSinkCentricOrder_prioritizesSinkAndEntry() {
        @SuppressWarnings("unchecked")
        List<Integer> order = (List<Integer>) ReflectionTestUtils.invokeMethod(
                extractor, "buildSinkCentricOrder", 3);
        assertEquals(Integer.valueOf(2), order.get(0));
        assertEquals(Integer.valueOf(0), order.get(1));
    }

    @Test
    void parseCallGraphVariants_includesNestedMapperPathsAndDeduplicatesOuterPath() {
        List<java.util.Map<String, Object>> variants = extractor.parseCallGraphVariants(MULTI_PATH_GRAPH);

        assertEquals(2, variants.size());
        assertEquals("a->b", variants.get(0).get("relationship"));
        assertTrue(com.alibaba.fastjson2.JSON.toJSONString(variants.get(1)).contains("Controller.two"));
    }

    @Test
    void buildContext_tracksAllNestedPaths() {
        VulnerabilityDTO vuln = new VulnerabilityDTO();
        vuln.setId(2L);
        vuln.setType("sql_injection");
        vuln.setDescription("SQL injection");
        vuln.setSlink(".*select.*");
        vuln.setCallGraph(MULTI_PATH_GRAPH);

        CallChainAuditContext ctx = extractor.buildContext(
                vuln, ProjectArchiveSession.open("/tmp", null, null));

        assertNotNull(ctx);
        assertEquals(2, ctx.getPathCount());
        assertEquals(2, ctx.getPathKeys().size());
        assertTrue(ctx.getPathDetails().contains("Controller.one"));
        assertTrue(ctx.getPathDetails().contains("Controller.two"));
    }

    @Test
    void buildContext_extractsGoWorkerEvidenceMethodsFromGoSourceArchive() throws Exception {
        Path artifact = tempDir.resolve("go-project.zip");
        String source = "package audit\n\n"
                + "func Handler(input string) {\n"
                + "\trunQuery(input)\n"
                + "}\n\n"
                + "func runQuery(query string) {\n"
                + "\tunsafeSQL(query)\n"
                + "}\n";
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            output.putNextEntry(new ZipEntry("handler.go"));
            output.write(source.getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }

        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setId(77L);
        vulnerability.setType("SQL_INJECTION");
        vulnerability.setDescription("Go SQL injection");
        vulnerability.setFile("handler.go");
        vulnerability.setMethodName("runQuery");
        AuditEvidenceContext evidence = AuditEvidenceContext.builder()
                .available(true)
                .evidenceComplete(false)
                .proofStatus("CANDIDATE")
                .formattedEvidence("engineProofStatus: CANDIDATE")
                .relatedMethods(Arrays.asList(
                        AuditEvidenceContext.MethodRef.builder()
                                .logicalSignature("go:example.com/audit#Handlerfunc(input string)")
                                .file("handler.go").line("3").methodName("Handler")
                                .role("SOURCE").build(),
                        AuditEvidenceContext.MethodRef.builder()
                                .logicalSignature("go:example.com/audit#runQueryfunc(query string)")
                                .file("handler.go").line("7").methodName("runQuery")
                                .role("SINK").build()))
                .build();

        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), null)) {
            CallChainAuditContext context = extractor.buildContext(vulnerability, session, evidence);

            assertNotNull(context);
            assertEquals(2, context.getChainFrames().size());
            assertEquals(CallChainFrame.CodeSource.PROJECT,
                    context.getChainFrames().get(0).getCodeSource());
            assertEquals(CallChainFrame.CodeSource.PROJECT,
                    context.getChainFrames().get(1).getCodeSource());
            assertTrue(context.getCodeBlocks().contains("func Handler(input string)"));
            assertTrue(context.getPrimaryCode().contains("func runQuery(query string)"));
            assertTrue(context.getUnresolvedRelatedMethods().isEmpty());
        }
    }

    /**
     * 2026-11-14 其他语言覆盖分析：js: 逻辑签名（js:相对路径#导出符号[#行]）此前
     * isJsSignature 全库零消费方——帧方法体恒空。镜像 PHP/Python 的脚本块切片行为。
     */
    @Test
    void loadFullMethodBlock_jsSignatureSlicesAroundFunctionDeclaration() throws Exception {
        StringBuilder js = new StringBuilder();
        for (int i = 0; i < 60; i++) {
            js.append("// padding line ").append(i).append('\n');
        }
        js.append("function getUser(id) {\n")
                .append("  return db.query('SELECT * FROM users WHERE id = ' + id);\n")
                .append("}\n");
        for (int i = 0; i < 60; i++) {
            js.append("// tail padding line ").append(i).append('\n');
        }
        js.append("const deleteUser = async (id) => {\n")
                .append("  return db.execute('DELETE FROM users WHERE id = ' + id);\n")
                .append("};\n");
        Path artifact = tempDir.resolve("js-project.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            output.putNextEntry(new ZipEntry("app/service/user.js"));
            output.write(js.toString().getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), null)) {
            assertTrue(session.isZipReady());

            // 函数声明形态：定位 getUser，±40 行窗口（不漏函数体，非整文件起点）
            String block = extractor.loadFullMethodBlock(session, "js:app/service/user.js#getUser");
            assertNotNull(block, "js: 签名应经脚本通道取到方法块");
            assertTrue(block.contains("function getUser(id)"));
            assertTrue(block.contains("db.query"));
            assertFalse(block.contains("// padding line 0\n"), "应为窗口切片而非整文件");

            // 箭头函数形态：const deleteUser = async (id) => {...}
            String arrow = extractor.loadFullMethodBlock(session, "js:app/service/user.js#deleteUser");
            assertNotNull(arrow);
            assertTrue(arrow.contains("deleteUser"), "箭头函数形态应可定位: " + arrow.substring(0, Math.min(80, arrow.length())));

            // 对象限定形态 obj.method → 末段定位
            String qualified = extractor.loadFullMethodBlock(session, "js:app/service/user.js#UserService.getUser");
            assertNotNull(qualified);
            assertTrue(qualified.contains("function getUser(id)"));

            // 未知符号：退整文件（不返回 null）
            String whole = extractor.loadFullMethodBlock(session, "js:app/service/user.js#nope");
            assertNotNull(whole);
            assertTrue(whole.contains("padding line 0"));
        }
    }

    /** 2026-11-14：Python 上下文围栏此前回落 java——语言标签修正。 */
    @Test
    void supplementFence_pythonContextUsesPythonFence() {
        assertEquals("python", CallChainAuditContext.builder()
                .language("python").build().supplementFence());
        assertEquals("javascript", CallChainAuditContext.builder()
                .language("javascript").build().supplementFence());
    }

    private static final String PHP_AFTER_GRAPH = "{"
            + "\"schemaVersion\":\"php-call-graph/v1\","
            + "\"language\":\"php\","
            + "\"relationship\":\"php0->php1\","
            + "\"php0\":{\"properties\":{\"logicalId\":\"php:vul/sqli/sqli.php#file-scope\",\"id\":\"php:vul/sqli/sqli.php#file-scope\",\"name\":\"file-scope\",\"className\":\"vul/sqli/sqli.php\",\"file\":\"vul/sqli/sqli.php\",\"language\":\"php\",\"line\":\"1\",\"entryType\":\"file\"}},"
            + "\"php1\":{\"properties\":{\"logicalId\":\"php:vul/sqli/sqli.php#insert\",\"id\":\"php:vul/sqli/sqli.php#insert\",\"name\":\"insert\",\"className\":\"vul/sqli/sqli.php\",\"file\":\"vul/sqli/sqli.php\",\"language\":\"php\",\"line\":\"48\"}},"
            + "\"entryReach\":[{\"entryType\":\"file\",\"nodes\":[\"php:vul/sqli/sqli.php#file-scope\",\"php:vul/sqli/sqli.php#insert\"]}],"
            + "\"mapperCallerGraph\":{\"schemaVersion\":\"mapper-caller-graph/v1\",\"pathCount\":1,\"limit\":8,\"truncated\":false,\"chains\":["
            + "{\"relationship\":\"php0->php1\",\"php0\":{\"properties\":{\"logicalId\":\"php:vul/sqli/sqli.php#file-scope\",\"name\":\"file-scope\",\"file\":\"vul/sqli/sqli.php\",\"line\":\"1\"}},\"php1\":{\"properties\":{\"logicalId\":\"php:vul/sqli/sqli.php#insert\",\"name\":\"insert\",\"file\":\"vul/sqli/sqli.php\",\"line\":\"48\"}}}"
            + "]}}";

    @Test
    void parseCallGraphVariants_phpAfterDeduplicatesRootAndChains() {
        List<java.util.Map<String, Object>> variants = extractor.parseCallGraphVariants(PHP_AFTER_GRAPH);
        assertEquals(1, variants.size());
    }

    @Test
    void parseCallGraphVariants_regexEmptyStringIsEmpty() {
        assertTrue(extractor.parseCallGraphVariants("").isEmpty());
        assertTrue(extractor.parseCallGraphVariants(null).isEmpty());
    }

    @Test
    void buildContext_phpFileScopeLoadsWholeFileAsProject() throws Exception {
        Path artifact = tempDir.resolve("pikachu.zip");
        String source = "<?php\n$id = $_GET['id'];\nmysqli_query($link, 'SELECT ' . $id);\n";
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            output.putNextEntry(new ZipEntry("vul/sqli/sqli.php"));
            output.write(source.getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }
        String graph = "{"
                + "\"relationship\":\"php0\","
                + "\"php0\":{\"properties\":{"
                + "\"logicalId\":\"php:vul/sqli/sqli.php#file-scope\","
                + "\"name\":\"file-scope\",\"file\":\"vul/sqli/sqli.php\","
                + "\"className\":\"vul/sqli/sqli.php\",\"language\":\"php\",\"line\":\"3\"}}}";
        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setId(60L);
        vulnerability.setType("SQL_INJECTION");
        vulnerability.setCallGraph(graph);
        vulnerability.setFile("vul/sqli/sqli.php");
        vulnerability.setEntryReach(java.util.Collections.singletonList(
                java.util.Collections.<String, Object>singletonMap("nodes",
                        java.util.Arrays.asList("php:vul/sqli/sqli.php#file-scope", "php:extra.php#nope"))));
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), null)) {
            CallChainAuditContext context = extractor.buildContext(vulnerability, session);
            assertNotNull(context);
            assertEquals(1, context.getPathKeys().size());
            assertEquals(CallChainFrame.CodeSource.PROJECT, context.getChainFrames().get(0).getCodeSource());
            assertTrue(context.getChainFrames().get(0).getMethodBlock().contains("mysqli_query"));
            assertTrue(context.getChainFrames().get(0).getMethodBlock().contains("$_GET"));
        }
    }

    @Test
    void buildContext_phpNamedFunctionSlicesAroundLine() throws Exception {
        Path artifact = tempDir.resolve("fn.zip");
        StringBuilder source = new StringBuilder("<?php\n");
        for (int i = 0; i < 50; i++) {
            source.append("// padding ").append(i).append("\n");
        }
        source.append("function insert($id) {\n    mysqli_query($link, $id);\n}\n");
        for (int i = 0; i < 50; i++) {
            source.append("// tail ").append(i).append("\n");
        }
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            output.putNextEntry(new ZipEntry("vul/sqli/sqli.php"));
            output.write(source.toString().getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }
        String graph = "{"
                + "\"relationship\":\"php0\","
                + "\"php0\":{\"properties\":{"
                + "\"logicalId\":\"php:vul/sqli/sqli.php#insert\","
                + "\"name\":\"insert\",\"file\":\"vul/sqli/sqli.php\","
                + "\"className\":\"vul/sqli/sqli.php\",\"language\":\"php\",\"line\":\"52\"}}}";
        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setId(61L);
        vulnerability.setType("SQL_INJECTION");
        vulnerability.setCallGraph(graph);
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), null)) {
            CallChainAuditContext context = extractor.buildContext(vulnerability, session);
            assertNotNull(context);
            String block = context.getChainFrames().get(0).getMethodBlock();
            assertTrue(block.contains("function insert"));
            assertEquals(CallChainFrame.CodeSource.PROJECT, context.getChainFrames().get(0).getCodeSource());
            assertFalse(block.contains("// padding 0"));
        }
    }

    // ── 帧取码按语法边界（PHP 花括号 / Python 缩进）：此前是行号 ±40 的窗口 ──

    @Test
    void buildContext_phpNamedFunctionReturnsWholeMethodInsteadOfLineWindow() throws Exception {
        Path artifact = tempDir.resolve("php-long.zip");
        StringBuilder source = new StringBuilder("<?php\nclass UserController {\n");
        source.append("    public function show($id) {\n");                       // line 3
        for (int i = 0; i < 120; i++) {
            source.append("        $step").append(i).append(" = $id;\n");
        }
        source.append("        return db()->query('select * from t where id = ' . $id);\n");   // line 124：sink
        source.append("    }\n");                                                 // line 125
        source.append("    public function other() { return 1; }\n");
        source.append("}\n");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            output.putNextEntry(new ZipEntry("app/Http/Controllers/UserController.php"));
            output.write(source.toString().getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }
        String graph = "{\"relationship\":\"php0\",\"php0\":{\"properties\":{"
                + "\"logicalId\":\"php:app/Http/Controllers/UserController.php#show#124\","
                + "\"name\":\"show\",\"file\":\"app/Http/Controllers/UserController.php\","
                + "\"className\":\"app/Http/Controllers/UserController.php\","
                + "\"language\":\"php\",\"line\":\"124\"}}}";
        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setId(62L);
        vulnerability.setType("SQL_INJECTION");
        vulnerability.setCallGraph(graph);

        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), null)) {
            CallChainAuditContext context = extractor.buildContext(vulnerability, session);
            assertNotNull(context);
            String block = context.getChainFrames().get(0).getMethodBlock();
            assertNotNull(block);
            // sink 行与签名行同时在场：±40 行的窗口只能保住 sink、丢掉签名
            assertTrue(block.startsWith("    public function show($id) {"));
            assertTrue(block.contains("db()->query('select * from t where id = ' . $id)"));
            assertTrue(block.trim().endsWith("}"));
            assertFalse(block.contains("function other"));
            assertEquals(CallChainFrame.CodeSource.PROJECT, context.getChainFrames().get(0).getCodeSource());
        }
    }

    @Test
    void buildContext_phpClassQualifiedLogicalIdResolvesTheOwningClass() throws Exception {
        Path artifact = tempDir.resolve("php-qualified.zip");
        String source = "<?php\n"                              // 1
                + "class OrderService {\n"                     // 2
                + "    public function total($id) {\n"         // 3
                + "        return (int) $id;\n"                // 4
                + "    }\n"                                    // 5
                + "}\n"                                        // 6
                + "class CartService {\n"                      // 7
                + "    public function total($items) {\n"      // 8
                + "        return count($items);\n"            // 9
                + "    }\n"                                    // 10
                + "}\n";                                       // 11
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            writeZipEntry(output, "app/Services/Orders.php", source);
        }
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), null)) {
            // worker 的类限定 logicalId 形态：此前拿 Class::method 整串当方法名，匹配不到任何声明，只能退整文件
            String cart = phpFrameBlock("php:app/Services/Orders.php#CartService::total", null);
            assertTrue(cart.startsWith("    public function total($items) {"));
            assertTrue(cart.contains("count($items)"));
            assertFalse(cart.contains("(int) $id"));

            // 无类限定 + 行号段：按行号落到 OrderService 的那一处
            String byLine = phpFrameBlock("php:app/Services/Orders.php#total#3", null);
            assertTrue(byLine.contains("(int) $id"));
            assertFalse(byLine.contains("count($items)"));

            // @L 行号写法同样生效（不让它混进方法名）
            String atLine = phpFrameBlock("php:app/Services/Orders.php#total@L9", null);
            assertTrue(atLine.contains("count($items)"));
            assertFalse(atLine.contains("(int) $id"));

            // 无类限定、无行号：第一个同名声明（内容库判歧义后走归档，结果与此一致）
            String first = phpFrameBlock("php:app/Services/Orders.php#total", null);
            assertTrue(first.startsWith("    public function total($id) {"));
        }
    }

    private static void writeZipEntry(ZipOutputStream output, String name, String content) throws Exception {
        output.putNextEntry(new ZipEntry(name));
        output.write(content.getBytes(StandardCharsets.UTF_8));
        output.closeEntry();
    }

    private String phpFrameBlock(String logicalSignature, String line) {
        String graph = "{\"relationship\":\"n0\",\"n0\":{\"properties\":{"
                + "\"logicalId\":\"" + logicalSignature + "\",\"name\":\"total\","
                + "\"file\":\"app/Services/Orders.php\",\"className\":\"app/Services/Orders.php\","
                + "\"language\":\"php\"" + (line == null ? "" : ",\"line\":\"" + line + "\"") + "}}}";
        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setId(66L);
        vulnerability.setType("SQL_INJECTION");
        vulnerability.setCallGraph(graph);
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), "php-qualified.zip", null)) {
            return extractor.buildContext(vulnerability, session).getChainFrames().get(0).getMethodBlock();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void buildContext_pythonFrameUsesClassChainAndRefusesToGuessOutsideDefinitions() throws Exception {
        Path artifact = tempDir.resolve("py-frames.zip");
        String source = "import os\n"
                + "\n"
                + "class OrderService:\n"                                     // line 3
                + "    def get(self, oid):\n"                                // line 4
                + "        return \"order:\" + str(oid)\n"                    // line 5
                + "\n"
                + "class UserService:\n"                                     // line 7
                + "    def get(self, uid):\n"                                // line 8
                + "        return db.execute(\"select * from users where id = \" + str(uid))\n"   // line 9
                + "\n"
                + "config = {\"a\": 1}\n"                                    // line 11：模块级代码
                + "\n";
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            output.putNextEntry(new ZipEntry("app/services.py"));
            output.write(source.getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), null)) {
            // 带类链的限定名：同文件两个类的同名 def 取对类
            VulnerabilityDTO qualified = new VulnerabilityDTO();
            qualified.setId(63L);
            qualified.setType("SQL_INJECTION");
            qualified.setCallGraph("{\"relationship\":\"n0\",\"n0\":{\"properties\":{"
                    + "\"logicalId\":\"python:app/services.py#UserService.get\","
                    + "\"name\":\"get\",\"file\":\"app/services.py\","
                    + "\"language\":\"python\",\"line\":\"9\"}}}");
            String block = extractor.buildContext(qualified, session).getChainFrames().get(0).getMethodBlock();
            assertNotNull(block);
            assertTrue(block.startsWith("    def get(self, uid):"));
            assertTrue(block.contains("db.execute("));
            assertFalse(block.contains("order:"));

            // 裸函数名 + 行号落在同名方法的体里：取那个方法（不是「第一个 def get」）
            VulnerabilityDTO byLine = new VulnerabilityDTO();
            byLine.setId(64L);
            byLine.setType("SQL_INJECTION");
            byLine.setCallGraph("{\"relationship\":\"n0\",\"n0\":{\"properties\":{"
                    + "\"logicalId\":\"python:app/services.py#get\","
                    + "\"name\":\"get\",\"file\":\"app/services.py\","
                    + "\"language\":\"python\",\"line\":\"9\"}}}");
            String byLineBlock = extractor.buildContext(byLine, session).getChainFrames().get(0).getMethodBlock();
            assertTrue(byLineBlock.contains("db.execute("));
            assertFalse(byLineBlock.contains("order:"));

            // 行号不在任何同名定义里（模块级代码）：不猜成某个 def，退回窗口，sink 行仍在场
            VulnerabilityDTO topLevel = new VulnerabilityDTO();
            topLevel.setId(65L);
            topLevel.setType("SQL_INJECTION");
            topLevel.setCallGraph("{\"relationship\":\"n0\",\"n0\":{\"properties\":{"
                    + "\"logicalId\":\"python:app/services.py#get\","
                    + "\"name\":\"get\",\"file\":\"app/services.py\","
                    + "\"language\":\"python\",\"line\":\"11\"}}}");
            String topLevelBlock = extractor.buildContext(topLevel, session).getChainFrames().get(0).getMethodBlock();
            assertTrue(topLevelBlock.contains("config = {"));
        }
    }

    // ── 整改待办第 14 条（2026-12-21）：位置型逻辑键「路径[#方法]#行号」与帧取码的定位兜底 ──
    // 现网：规则命中行的调用图节点没有 file / language（文件路径写在 className 里），帧取码落到 Java 类模型必然取空——
    // 5,805 次已完成的审计里至少 908 次上下文代码为 0 字符；.env 能进脚本分支但不在脚本扩展名名单里，同样取空。

    private static void assertLocation(String[] location, String file, String line) {
        assertNotNull(location);
        assertEquals(file, location[0]);
        assertEquals(line, location[1]);
    }

    @Test
    void splitLocationSignature_recognizesPathLineFormsOnly() {
        // 规则命中行落库的两种形状
        assertLocation(CallChainCodeExtractor.splitLocationSignature("config/buildadmin.php##45"),
                "config/buildadmin.php", "45");
        assertLocation(CallChainCodeExtractor.splitLocationSignature("app/admin/library/crud/AIChat.php##118"),
                "app/admin/library/crud/AIChat.php", "118");
        // 约定形态：文件#方法#起始行；没有行号的只给文件
        assertLocation(CallChainCodeExtractor.splitLocationSignature("src/app/Main.java#run#12"),
                "src/app/Main.java", "12");
        assertLocation(CallChainCodeExtractor.splitLocationSignature("mapper/UserMapper.xml#selectUser"),
                "mapper/UserMapper.xml", null);
        // Java 签名、不带扩展名的伪键、带语言前缀的键都不认
        assertNull(CallChainCodeExtractor.splitLocationSignature(
                "com.example.vuln.service.FileReadService.readFile(Ljava/lang/String;)Ljava/lang/String;"));
        assertNull(CallChainCodeExtractor.splitLocationSignature("project#mapper"));
        assertNull(CallChainCodeExtractor.splitLocationSignature("php:vul/sqli/sqli.php#file-scope"));
        assertNull(CallChainCodeExtractor.splitLocationSignature(" "));
    }

    @Test
    void parseCallChainNodes_keepsLocationSignatureNodesUnchanged() {
        // 节点的 file / line 参与「路径键」（VulnerabilityAuditPathService#buildPathKey → pathKeyHash）：
        // 取码时要的文件 / 行号只在 resolveChainFrames 里推导，不回写节点，否则存量路径行会对不上
        String graph = "{"
                + "\"relationship\":\"x\","
                + "\"x\":{\"properties\":{"
                + "\"logicalId\":\"config/buildadmin.php##45\",\"name\":\"\","
                + "\"className\":\"config/buildadmin.php\",\"line\":\"45\",\"id\":\"config/buildadmin.php##45\"}}}";
        CallChainNode node = extractor.parseCallChainNodes(graph).get(0);
        assertNull(node.getFile());
        assertEquals("45", node.getLine());
        assertEquals("config/buildadmin.php", node.getClassName());
    }

    private static void writeZip(Path artifact, String entryName, String content) throws Exception {
        writeZip(artifact, entryName, content.getBytes(StandardCharsets.UTF_8));
    }

    private static void writeZip(Path artifact, String entryName, byte[] content) throws Exception {
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            output.putNextEntry(new ZipEntry(entryName));
            output.write(content);
            output.closeEntry();
        }
    }

    private static VulnerabilityDTO locationVulnerability(long id, String graph, String file) {
        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setId(id);
        vulnerability.setType("HARDCODED_CREDENTIALS");
        vulnerability.setCallGraph(graph);
        vulnerability.setFile(file);
        return vulnerability;
    }

    private CallChainFrame firstFrame(Path artifact, VulnerabilityDTO vulnerability) throws Exception {
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), null)) {
            CallChainAuditContext context = extractor.buildContext(vulnerability, session);
            assertNotNull(context);
            assertEquals(1, context.getChainFrames().size());
            return context.getChainFrames().get(0);
        }
    }

    @Test
    void buildContext_locationSignatureWithoutFilePropertyLoadsPhpFile() throws Exception {
        // #162692（config/buildadmin.php:45）：节点没有 file / language，此前帧代码恒空
        Path artifact = tempDir.resolve("cfg.zip");
        writeZip(artifact, "config/buildadmin.php",
                "<?php\nreturn [\n    'token' => [\n        'key' => 'FIXTURE_SECRET_KEY_32_BYTES_LONG!!',\n    ],\n];\n");
        String graph = "{"
                + "\"relationship\":\"x\","
                + "\"x\":{\"properties\":{"
                + "\"logicalId\":\"config/buildadmin.php##45\",\"line\":\"45\",\"name\":\"\","
                + "\"className\":\"config/buildadmin.php\",\"id\":\"config/buildadmin.php##45\"}}}";
        CallChainFrame frame = firstFrame(artifact, locationVulnerability(162692L, graph, "config/buildadmin.php"));
        assertEquals(CallChainFrame.CodeSource.PROJECT, frame.getCodeSource());
        // 代码取到了；帧上的 file 仍是节点原值（空），路径键不受影响
        assertNull(frame.getFile());
        assertTrue(frame.getMethodBlock().contains("FIXTURE_SECRET_KEY"));
    }

    @Test
    void buildContext_envFileFallsBackToLocationWindow() throws Exception {
        // .env 的逻辑键能进脚本分支，但 .env 不在脚本扩展名名单里 → 各分支都取不到 → 按文件位置兜底
        Path artifact = tempDir.resolve("env.zip");
        writeZip(artifact, ".env", "APP_DEBUG=true\nDB_PASSWORD=fixture-password\n");
        String graph = "{"
                + "\"relationship\":\"x\","
                + "\"x\":{\"properties\":{"
                + "\"logicalId\":\"php:.env#file-scope\",\"name\":\"file-scope\","
                + "\"className\":\".env\",\"language\":\"php\",\"id\":\"php:.env#file-scope\"}}}";
        CallChainFrame frame = firstFrame(artifact, locationVulnerability(162700L, graph, ".env"));
        assertEquals(CallChainFrame.CodeSource.PROJECT, frame.getCodeSource());
        assertTrue(frame.getMethodBlock().contains("APP_DEBUG=true"));
    }

    @Test
    void buildContext_xmlMapperWithoutLineReadsFromStart() throws Exception {
        Path artifact = tempDir.resolve("mapper.zip");
        writeZip(artifact, "mapper/UserMapper.xml",
                "<?xml version=\"1.0\"?>\n<mapper>\n  <select id=\"selectUser\">SELECT * FROM user</select>\n</mapper>\n");
        String graph = "{"
                + "\"relationship\":\"x\","
                + "\"x\":{\"properties\":{"
                + "\"logicalId\":\"mapper/UserMapper.xml#selectUser\","
                + "\"className\":\"mapper/UserMapper.xml\",\"id\":\"mapper/UserMapper.xml#selectUser\"}}}";
        CallChainFrame frame = firstFrame(artifact, locationVulnerability(162701L, graph, "mapper/UserMapper.xml"));
        assertEquals(CallChainFrame.CodeSource.PROJECT, frame.getCodeSource());
        assertTrue(frame.getMethodBlock().contains("selectUser"));
    }

    @Test
    void buildContext_locationFallbackSkipsBinaryAndMissingFiles() throws Exception {
        Path artifact = tempDir.resolve("bin.zip");
        writeZip(artifact, "lib/Foo.class", new byte[] {(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE, 0, 1, 2});
        String binary = "{"
                + "\"relationship\":\"x\","
                + "\"x\":{\"properties\":{"
                + "\"logicalId\":\"lib/Foo.class##10\",\"className\":\"lib/Foo.class\",\"line\":\"10\","
                + "\"id\":\"lib/Foo.class##10\"}}}";
        CallChainFrame skipped = firstFrame(artifact, locationVulnerability(162702L, binary, "lib/Foo.class"));
        assertEquals(CallChainFrame.CodeSource.MISSING, skipped.getCodeSource());

        String absent = "{"
                + "\"relationship\":\"x\","
                + "\"x\":{\"properties\":{"
                + "\"logicalId\":\"config/missing.php##1\",\"className\":\"config/missing.php\","
                + "\"id\":\"config/missing.php##1\"}}}";
        CallChainFrame missing = firstFrame(artifact, locationVulnerability(162703L, absent, "config/missing.php"));
        assertEquals(CallChainFrame.CodeSource.MISSING, missing.getCodeSource());
    }

    @Test
    void buildContext_fileHintWithLineAnchorStillLoadsScript() throws Exception {
        // 文件提示带行号锚：此前 endsWith(".php") 判不上，落到 Java 类模型取空
        Path artifact = tempDir.resolve("anchor.zip");
        writeZip(artifact, "vul/sqli/sqli.php", "<?php\n$id = $_GET['id'];\nmysqli_query($link, 'SELECT ' . $id);\n");
        String graph = "{"
                + "\"relationship\":\"x\","
                + "\"x\":{\"properties\":{"
                + "\"logicalId\":\"vul/sqli/sqli.php##2\",\"name\":\"\","
                + "\"file\":\"vul/sqli/sqli.php##2\",\"className\":\"vul/sqli/sqli.php\",\"line\":\"2\","
                + "\"id\":\"vul/sqli/sqli.php##2\"}}}";
        CallChainFrame frame = firstFrame(artifact, locationVulnerability(162704L, graph, "vul/sqli/sqli.php"));
        assertEquals(CallChainFrame.CodeSource.PROJECT, frame.getCodeSource());
        assertTrue(frame.getMethodBlock().contains("mysqli_query"));
    }

    private static CallChainFrame frame(int index, String sig, String className, String methodName,
                                        CallChainFrame.FrameRole role) {
        return CallChainFrame.builder()
                .index(index)
                .logicalSignature(sig)
                .normalizedSignature(CallChainSignatureNormalizer.normalize(sig))
                .className(className)
                .methodName(methodName)
                .role(role)
                .codeSource(CallChainFrame.CodeSource.PROJECT)
                .fullCode(false)
                .build();
    }
}
