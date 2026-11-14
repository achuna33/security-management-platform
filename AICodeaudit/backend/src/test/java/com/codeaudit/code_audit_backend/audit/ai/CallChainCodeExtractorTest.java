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
