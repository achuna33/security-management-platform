package com.codeaudit.code_audit_backend.audit.ai;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle;
import com.codeaudit.code_audit_backend.audit.ai.evidence.SourceMethodBoundary;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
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
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 脚本语言（Python / PHP / Go）链帧的「完整方法」回执。
 *
 * 此前缺陷审计用的普通归档会话不带方法边界事实，{@code SourceMethodResolver} 对非 Java 文件只认边界事实，
 * 这些帧恒为「取码范围 WINDOW、完整方法交付 false」，编排器随之恒判 CODE_EXTENT_UNPROVEN。
 * 现在 finding 的调用图包络里带着 worker 的 {@code sourceBoundary}，取出来挂到会话上即可解析出 METHOD_COMPLETE。
 * 夹具是真实 worker 产物（python-analysis-worker / php-analysis-worker / go-analysis-worker），不是手写的边界。
 */
class ScriptFrameMethodEvidenceTest {

    private static final String FIXTURE = "/script-boundary-facts/";
    private static final String APP_BLOCK =
            "def place_order():\n    buyer = request.args.get('buyer')\n    return process_order(buyer)";
    private static final String SVC_BLOCK =
            "def process_order(buyer):\n    query = \"SELECT * FROM orders WHERE buyer = '\" + buyer + \"'\"\n    return execute_report(query)";
    private static final String REPO_BLOCK =
            "def execute_report(query):\n    conn = sqlite3.connect('/tmp/orders.db')\n    try:\n"
            + "        return conn.execute(query).fetchall()\n    finally:\n        conn.close()";
    private static final String PHP_ORDER_TOTAL = "public function total($id)\n    {\n        return (int) $id;\n    }";
    private static final String PHP_CART_TOTAL = "public function total($items)\n    {\n        return count($items);\n    }";
    private static final String GO_ORDER_FIND = "func (r *OrderRepo) Find(id string) error {\n"
            + "\t_, err := r.db.Query(\"select * from orders where id = \" + id)\n\treturn err\n}";
    private static final String GO_CART_FIND = "func (r *CartRepo) Find(id string) error {\n"
            + "\t_, err := r.db.Query(\"select * from cart where id = ?\", id)\n\treturn err\n}";
    private static final String SHA_OF_NOTHING = String.join("", Collections.nCopies(64, "0"));

    @TempDir
    Path tempDir;

    private CallChainCodeExtractor extractor;

    @BeforeEach
    void setUp() {
        extractor = new CallChainCodeExtractor();
        ReflectionTestUtils.setField(extractor, "uploadFilePath", "/tmp");
        ReflectionTestUtils.setField(extractor, "maxCodeChars", 48000);
        ReflectionTestUtils.setField(extractor, "fullCodeFrameCount", 6);
        ReflectionTestUtils.setField(extractor, "codePriorityMode", "sink-centric");
        ReflectionTestUtils.setField(extractor, "sinkNeighborFrames", 2);
    }

    // ── Python：跨文件三跳链，真实 symbols 的边界事实 ──

    @Test
    void pythonChainFramesEarnCompleteMethodReceiptsFromEnvelopeBoundaries() throws Exception {
        Path zip = archive("py.zip", "pyctx/", pythonSources(false));
        VulnerabilityDTO vulnerability = pythonFinding(pythonSymbols());

        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), zip.getFileName().toString(), null)) {
            CallChainAuditContext context = extractor.buildContext(vulnerability, session);
            assertNotNull(context);

            CallChainFrame entry = frame(context, "python:app.py#place_order");
            CallChainFrame service = frame(context, "python:svc.py#process_order");
            CallChainFrame sink = frame(context, "python:repo.py#execute_report");
            assertNotNull(entry);
            assertNotNull(service);
            assertNotNull(sink);

            for (CallChainFrame frame : Arrays.asList(entry, service, sink)) {
                assertTrue(frame.isFullCode(), frame.getLogicalSignature() + " 应拿到完整方法回执");
                assertEquals("METHOD_COMPLETE", frame.getCodeExtent());
                assertEquals(CallChainFrame.CodeSource.PROJECT, frame.getCodeSource());
                assertNotNull(frame.getSourceEvidence());
                assertEquals("FOUND", frame.getSourceEvidence().getResolution());
                assertEquals("python/ast/3.14.0/boundary-v2", frame.getSourceEvidence().getExtractorVersion());
                assertFalse(frame.getSourceEvidence().isTruncated());
                assertEquals(frame.getSourceEvidence().getResolvedMethodRange(),
                        frame.getSourceEvidence().getDeliveredRange());
            }
            // 交付的就是 worker 认定的方法字节区间本身：从 def 到函数体末行，不多一行注释、不少一行收尾
            assertEquals(APP_BLOCK, entry.getMethodBlock());
            assertEquals(SVC_BLOCK, service.getMethodBlock());
            assertEquals(REPO_BLOCK, sink.getMethodBlock());

            // 模型看到的代码块标注随之变化：不再写「方法边界或交付范围尚未证明完整」
            assertTrue(context.getCodeBlocks().contains("取码范围: METHOD_COMPLETE；完整方法交付: true"));
            assertFalse(context.getCodeBlocks().contains("完整方法交付: false"));
            assertFalse(context.getCodeBlocks().contains("尚未证明完整"));
            assertEquals(3, session.getMethodBoundaries().size());
        }
    }

    @Test
    void boundariesAreAttachedOnceAndOnlyToTheSessionThatSawThem() throws Exception {
        Path zip = archive("py.zip", "pyctx/", pythonSources(false));
        VulnerabilityDTO vulnerability = pythonFinding(pythonSymbols());
        String zipName = zip.getFileName().toString();

        try (ProjectArchiveSession session = ProjectArchiveSession.open(tempDir.toString(), zipName, null)) {
            assertNotNull(extractor.buildContext(vulnerability, session));
            assertNotNull(extractor.buildContext(vulnerability, session));
            assertEquals(3, session.getMethodBoundaries().size(), "同一批事实重复挂载不累加");
        }
        try (ProjectArchiveSession other = ProjectArchiveSession.open(tempDir.toString(), zipName, null)) {
            assertTrue(other.getMethodBoundaries().isEmpty(), "事实只属于挂过它的会话");
        }
    }

    @Test
    void staleBoundaryNeverCertifiesChangedSource() throws Exception {
        Path zip = archive("py-stale.zip", "pyctx/", pythonSources(true));
        VulnerabilityDTO vulnerability = pythonFinding(pythonSymbols());

        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), zip.getFileName().toString(), null)) {
            CallChainAuditContext context = extractor.buildContext(vulnerability, session);
            assertNotNull(context);

            CallChainFrame service = frame(context, "python:svc.py#process_order");
            assertFalse(service.isFullCode(), "svc.py 已被改动，旧事实不能证明它是完整方法");
            assertEquals("WINDOW", service.getCodeExtent());
            assertNull(service.getSourceEvidence());
            assertTrue(service.getMethodBlock().startsWith("def process_order(buyer):"), "照旧按语法窗口取码");

            CallChainFrame entry = frame(context, "python:app.py#place_order");
            assertTrue(entry.isFullCode(), "没改过的文件不受影响");
            assertEquals(APP_BLOCK, entry.getMethodBlock());
        }
    }

    @Test
    void withoutBoundaryFactsScriptFramesStayWindows() throws Exception {
        Path zip = archive("py-legacy.zip", "pyctx/", pythonSources(false));
        VulnerabilityDTO vulnerability = pythonFinding(null);

        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), zip.getFileName().toString(), null)) {
            CallChainAuditContext context = extractor.buildContext(vulnerability, session);
            assertNotNull(context);
            assertTrue(session.getMethodBoundaries().isEmpty());

            // 旧 finding（包络里没有边界事实）：行为与改动前一致，不凭空声称完整
            String[][] expected = {
                    {"python:app.py#place_order", "def place_order():"},
                    {"python:svc.py#process_order", "def process_order(buyer):"},
                    {"python:repo.py#execute_report", "def execute_report(query):"}};
            for (String[] item : expected) {
                CallChainFrame frame = frame(context, item[0]);
                assertNotNull(frame);
                assertFalse(frame.isFullCode(), item[0]);
                assertEquals("WINDOW", frame.getCodeExtent());
                assertNull(frame.getSourceEvidence());
                assertTrue(frame.getMethodBlock().contains(item[1]),
                        item[0] + " 的窗口取码应含定义行，实际块：\n" + frame.getMethodBlock());
            }
            assertTrue(context.getCodeBlocks().contains("取码范围: WINDOW；完整方法交付: false"));
            assertTrue(context.getCodeBlocks().contains("方法边界或交付范围尚未证明完整"));
        }
    }

    // ── PHP：同文件两个类各有 total。短名歧义时靠 logicalId 的类限定段（或锚点行）消歧 ──

    @Test
    void phpSameNameMethodsResolveThroughClassQualifiedLogicalId() throws Exception {
        Path zip = archive("php.zip", "shop/", Collections.<String, byte[]>singletonMap(
                "app/Services/Orders.php", bytes("php/Orders.php")));
        List<Object> symbols = rows("php/symbols.json", "symbols");
        String order = "php:app/Services/Orders.php#OrderService::total";
        String cart = "php:app/Services/Orders.php#CartService::total";
        String bare = "php:app/Services/Orders.php#total";
        String file = "app/Services/Orders.php";

        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), zip.getFileName().toString(), null)) {
            // 帧带调用点行号：锚点落在 CartService::total 的区间里
            CallChainFrame byAnchor = frame(extractor.buildContext(finding(envelope("n0", frames(
                    frame("n0", cart, "total", file, 17, "php")), symbols)), session), cart);
            assertTrue(byAnchor.isFullCode());
            assertEquals("METHOD_COMPLETE", byAnchor.getCodeExtent());
            assertEquals("nikic/php-parser/v5.8.0/boundary-v2", byAnchor.getSourceEvidence().getExtractorVersion());
            assertEquals(PHP_CART_TOTAL, byAnchor.getMethodBlock());

            // 帧没有行号：短名 total 命中两条事实，按 logicalId 的限定段 OrderService::total 再找一次
            //（worker 的 qualifiedName 带命名空间：App\Services\OrderService::total）
            CallChainFrame byQualifier = frame(extractor.buildContext(finding(envelope("n0", frames(
                    frame("n0", order, "total", file, null, "php")), symbols)), session), order);
            assertTrue(byQualifier.isFullCode());
            assertEquals("METHOD_COMPLETE", byQualifier.getCodeExtent());
            assertEquals(PHP_ORDER_TOTAL, byQualifier.getMethodBlock());

            // 只带短名、又没有行号的旧 logicalId：两条事实都叫 total，是歧义——不挑第一条冒充完整方法
            CallChainFrame ambiguous = frame(extractor.buildContext(finding(envelope("n0", frames(
                    frame("n0", bare, "total", file, null, "php")), symbols)), session), bare);
            assertFalse(ambiguous.isFullCode());
            assertEquals("WINDOW", ambiguous.getCodeExtent());
            assertNull(ambiguous.getSourceEvidence());

            // 短名但锚点行只落在其中一个方法里：锚点足以消歧
            CallChainFrame byLine = frame(extractor.buildContext(finding(envelope("n0", frames(
                    frame("n0", bare, "total", file, 9, "php")), symbols)), session), bare);
            assertTrue(byLine.isFullCode());
            assertEquals(PHP_ORDER_TOTAL, byLine.getMethodBlock());
        }
    }

    @Test
    void signatureOnlyBoundaryIsLabelledButNeverCountsAsFullCode() throws Exception {
        String source = "<?php\ninterface Totals\n{\n    public function total($id);\n}\n";
        byte[] sourceBytes = source.getBytes(StandardCharsets.UTF_8);
        Map<String, Object> boundary = new LinkedHashMap<>();
        boundary.put("contractVersion", 2);
        boundary.put("file", "app/Totals.php");
        boundary.put("methodName", "total");
        boundary.put("qualifiedName", "Totals::total");
        boundary.put("sourceSha256", SourceEvidenceBundle.sha256(sourceBytes));
        boundary.put("byteStart", source.indexOf("    public function total"));
        boundary.put("byteEndExclusive", source.indexOf(";", source.indexOf("public function total")) + 1);
        boundary.put("parser", "nikic/php-parser");
        boundary.put("parserVersion", "v5.8.0");
        boundary.put("parseStatus", "PARSED");
        boundary.put("bodyState", "SIGNATURE_ONLY");
        Path zip = archive("php-interface.zip", "shop/", Collections.<String, byte[]>singletonMap(
                "app/Totals.php", sourceBytes));

        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), zip.getFileName().toString(), null)) {
            CallChainFrame frame = frame(extractor.buildContext(finding(envelope("n0", frames(
                    frame("n0", "php:app/Totals.php#total", "total", "app/Totals.php", 4, "php")),
                    Collections.<Object>singletonList(
                            Collections.singletonMap("sourceBoundary", boundary)))), session),
                    "php:app/Totals.php#total");
            assertNotNull(frame);
            assertEquals("SIGNATURE_ONLY", frame.getCodeExtent());
            assertFalse(frame.isFullCode(), "只有签名没有方法体，不算完整方法交付");
        }
    }

    // ── Go：同文件两个接收者各有 Find，短名歧义时按 logicalId 的接收者限定段消歧 ──

    @Test
    void goReceiverMethodsResolveThroughQualifiedLogicalId() throws Exception {
        Path zip = archive("go.zip", "mod/", Collections.<String, byte[]>singletonMap(
                "code.go", bytes("go/orders.go")));
        List<Object> nodes = rows("go/graph-nodes.json", "nodes");
        String order = "go:artifact/gofix#*OrderRepo.Findfunc(id string) error";
        String cart = "go:artifact/gofix#*CartRepo.Findfunc(id string) error";

        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), zip.getFileName().toString(), null)) {
            // 帧带调用点行号：锚点消歧
            CallChainFrame byAnchor = frame(extractor.buildContext(finding(envelope("n0", frames(
                    frame("n0", order, "Find", "code.go", 13, "go")), nodes)), session), order);
            assertTrue(byAnchor.isFullCode());
            assertEquals("METHOD_COMPLETE", byAnchor.getCodeExtent());
            assertEquals("go/parser/go1.26.1/boundary-v2", byAnchor.getSourceEvidence().getExtractorVersion());
            assertEquals(GO_ORDER_FIND, byAnchor.getMethodBlock());

            // 帧没有行号：短名 Find 命中两条事实，按限定段 *CartRepo.Find 再找一次
            CallChainFrame byQualifier = frame(extractor.buildContext(finding(envelope("n0", frames(
                    frame("n0", cart, "Find", "code.go", null, "go")), nodes)), session), cart);
            assertTrue(byQualifier.isFullCode());
            assertEquals("METHOD_COMPLETE", byQualifier.getCodeExtent());
            assertEquals(GO_CART_FIND, byQualifier.getMethodBlock());
        }
    }

    // ── 会话层：归档条目带顶层目录、事实记的是相对路径 ──

    @Test
    void sessionMatchesBoundariesByEntryTailAndRejectsStaleDuplicates() throws Exception {
        Map<String, byte[]> entries = pythonSources(false);
        entries.put("docs/app.py", ("def place_order():\n"
                + "    return 'another file that happens to share the name'\n").getBytes(StandardCharsets.UTF_8));
        Path zip = archive("py.zip", "pyctx/", entries);
        List<SourceMethodBoundary> facts = CallChainCodeExtractor.methodBoundariesOf(
                JSON.toJSONString(Collections.singletonMap("workerGraph",
                        Collections.singletonMap("nodes", pythonSymbols()))));
        assertEquals(3, facts.size());

        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), zip.getFileName().toString(), null)) {
            SourceEvidenceBundle missing = session.readEntryMethod("pyctx/app.py", "place_order", 9, 24000);
            assertEquals("UNSUPPORTED", missing.getResolution());
            assertEquals("METHOD_BOUNDARY_FACTS_MISSING", missing.getReasonCode());

            session.attachMethodBoundaries(facts);
            // 归档条目带顶层目录（pyctx/app.py），事实记的是 worker 眼里的相对路径（app.py）
            SourceEvidenceBundle entry = session.readEntryMethod("pyctx/app.py", "place_order", 9, 24000);
            assertEquals("FOUND", entry.getResolution(), "原因码=" + entry.getReasonCode());
            assertEquals("METHOD_COMPLETE", entry.getExtent());
            assertEquals(APP_BLOCK, entry.getContent());
            assertEquals(7, entry.getResolvedMethodRange().getStartLine());
            assertEquals(9, entry.getResolvedMethodRange().getEndLine());

            SourceEvidenceBundle sink = session.readEntryMethod("pyctx/repo.py", "execute_report", null, 24000);
            assertEquals("METHOD_COMPLETE", sink.getExtent());
            assertEquals(REPO_BLOCK, sink.getContent());

            // 锚点行不在方法区间内：不把这个方法交给请求方
            assertEquals("UNSUPPORTED",
                    session.readEntryMethod("pyctx/repo.py", "execute_report", 1, 24000).getResolution());

            // 尾段匹配只放宽路径、不放宽内容：另一个目录下同名、内容不同的文件拿不到这份回执
            SourceEvidenceBundle twin = session.readEntryMethod("pyctx/docs/app.py", "place_order", 1, 24000);
            assertEquals("UNSUPPORTED", twin.getResolution());
            assertEquals("METHOD_BOUNDARY_SOURCE_MISMATCH", twin.getReasonCode());

            // 同一文件再挂一条陈旧事实：陈旧的按 sha256 被拒，有效的那条照常交付
            session.attachMethodBoundaries(Collections.singletonList(staleFact("app.py")));
            assertEquals(4, session.getMethodBoundaries().size());
            SourceEvidenceBundle stillValid = session.readEntryMethod("pyctx/app.py", "place_order", 9, 24000);
            assertEquals("FOUND", stillValid.getResolution());
            assertEquals(APP_BLOCK, stillValid.getContent());
        }
    }

    private static SourceMethodBoundary staleFact(String file) {
        SourceMethodBoundary stale = new SourceMethodBoundary();
        stale.setContractVersion(2);
        stale.setFile(file);
        stale.setMethodName("place_order");
        stale.setQualifiedName("place_order");
        stale.setSourceSha256(SHA_OF_NOTHING);
        stale.setByteStart(159);
        stale.setByteEndExclusive(247);
        stale.setParser("python/ast");
        stale.setParserVersion("3.14.0");
        stale.setParseStatus("PARSED");
        stale.setBodyState("BODY_PRESENT");
        return stale;
    }

    // ── 包络解析：不认形态，收集所有 nodes 列表；坏输入给空表 ──

    @Test
    void methodBoundariesOfReadsEveryNodeListWhateverTheEnvelopeShape() {
        Map<String, Object> boundary = new LinkedHashMap<>();
        boundary.put("contractVersion", 2);
        boundary.put("file", "a.py");
        boundary.put("methodName", "run");
        boundary.put("sourceSha256", "s");
        boundary.put("byteStart", 1);
        boundary.put("byteEndExclusive", 9);
        boundary.put("parser", "python/ast");
        boundary.put("parserVersion", "3.14.0");
        boundary.put("parseStatus", "PARSED");
        boundary.put("bodyState", "BODY_PRESENT");

        // v1（go-call-graph/v1）：顶层 workerGraph.nodes
        Map<String, Object> node = new LinkedHashMap<>();
        node.put("logicalId", "python:a.py#run");
        node.put("sourceBoundary", boundary);
        List<SourceMethodBoundary> v1 = CallChainCodeExtractor.methodBoundariesOf(JSON.toJSONString(
                Collections.singletonMap("workerGraph", Collections.singletonMap("nodes",
                        Collections.singletonList(node)))));
        assertEquals(1, v1.size());
        assertEquals("run", v1.get(0).getMethodName());
        assertEquals("a.py", v1.get(0).getFile());
        assertEquals(Integer.valueOf(9), v1.get(0).getByteEndExclusive());

        // 组会话：成员链挂在 mapperCallerGraph.chains 下，事实也可能在 properties 里
        Map<String, Object> inProperties = new HashMap<>();
        inProperties.put("logicalId", "python:a.py#run");
        inProperties.put("properties", Collections.singletonMap("sourceBoundary", boundary));
        List<SourceMethodBoundary> nested = CallChainCodeExtractor.methodBoundariesOf(JSON.toJSONString(
                Collections.singletonMap("mapperCallerGraph", Collections.singletonMap("chains",
                        Collections.singletonList(Collections.singletonMap("nodes",
                                Arrays.asList(inProperties, node, "not-a-node")))))));
        assertEquals(2, nested.size(), "两处各带一份事实，都收到；去重发生在挂到会话时");

        // 没有 sourceBoundary 的节点行不计入
        assertTrue(CallChainCodeExtractor.methodBoundariesOf(
                "{\"workerGraph\":{\"nodes\":[{\"logicalId\":\"python:a.py#run\"}]}}").isEmpty());
    }

    @Test
    void methodBoundariesOfIgnoresGarbageAndOversizedFacts() {
        assertTrue(CallChainCodeExtractor.methodBoundariesOf(null).isEmpty());
        assertTrue(CallChainCodeExtractor.methodBoundariesOf("  ").isEmpty());
        assertTrue(CallChainCodeExtractor.methodBoundariesOf("{not json").isEmpty());
        assertTrue(CallChainCodeExtractor.methodBoundariesOf("{\"workerGraph\":{\"nodes\":\"nope\"}}").isEmpty());
        assertTrue(CallChainCodeExtractor.methodBoundariesOf(
                "{\"workerGraph\":{\"nodes\":[{\"sourceBoundary\":\"nope\"}]}}").isEmpty());

        List<Object> tooMany = new ArrayList<Object>();
        for (int i = 0; i < 50001; i++) {
            Map<String, Object> row = new HashMap<>();
            row.put("sourceBoundary", new HashMap<String, Object>());
            tooMany.add(row);
        }
        assertTrue(CallChainCodeExtractor.methodBoundariesOf(JSON.toJSONString(
                Collections.singletonMap("nodes", tooMany))).isEmpty(), "事实超限：只是拿不到回执");
    }

    @Test
    void qualifiedNameOfCutsTheQualifierBeforeSignatureOrLineSegments() {
        assertEquals("CartService::total", CallChainCodeExtractor.qualifiedNameOf(
                "php:app/Services/Orders.php#CartService::total"));
        assertEquals("total", CallChainCodeExtractor.qualifiedNameOf("php:app/Services/Orders.php#total#17"));
        assertEquals("total", CallChainCodeExtractor.qualifiedNameOf("php:app/Services/Orders.php#total@L17"));
        assertEquals("OrderService.save", CallChainCodeExtractor.qualifiedNameOf("python:app/svc.py#OrderService.save"));
        assertEquals("*OrderRepo.Find", CallChainCodeExtractor.qualifiedNameOf(
                "go:artifact/gofix#*OrderRepo.Findfunc(id string) error"));
        assertEquals("Handler", CallChainCodeExtractor.qualifiedNameOf(
                "go:artifact/demo#Handlerfunc(w http.ResponseWriter, r *http.Request)"));
        assertNull(CallChainCodeExtractor.qualifiedNameOf("com.example.Service.readFile()V"));
        assertNull(CallChainCodeExtractor.qualifiedNameOf("python:a.py#"));
        assertNull(CallChainCodeExtractor.qualifiedNameOf(null));
    }

    // ── 夹具与小工具 ──

    private static byte[] bytes(String resource) throws IOException {
        try (InputStream in = ScriptFrameMethodEvidenceTest.class.getResourceAsStream(FIXTURE + resource)) {
            assertNotNull(in, "夹具缺失: " + resource);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            for (int read = in.read(buffer); read >= 0; read = in.read(buffer)) {
                out.write(buffer, 0, read);
            }
            return out.toByteArray();
        }
    }

    @SuppressWarnings("unchecked")
    private static List<Object> rows(String resource, String key) throws IOException {
        return (List<Object>) JSON.parseObject(new String(bytes(resource), StandardCharsets.UTF_8), Map.class).get(key);
    }

    /** 归档：条目一律放在 prefix 目录下，模拟带顶层目录的 zip（帧里的 file 是 worker 眼里的相对路径） */
    private Path archive(String zipName, String prefix, Map<String, byte[]> entries) throws IOException {
        Path zip = tempDir.resolve(zipName);
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(zip))) {
            for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
                out.putNextEntry(new ZipEntry(prefix + entry.getKey()));
                out.write(entry.getValue());
                out.closeEntry();
            }
        }
        return zip;
    }

    private static Map<String, byte[]> pythonSources(boolean touchSvc) throws IOException {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        for (String file : Arrays.asList("app.py", "repo.py", "svc.py")) {
            byte[] content = bytes("python/" + file);
            if (touchSvc && "svc.py".equals(file)) {
                content = (new String(content, StandardCharsets.UTF_8) + "# patched after scan\n")
                        .getBytes(StandardCharsets.UTF_8);
            }
            entries.put(file, content);
        }
        return entries;
    }

    private static List<Object> pythonSymbols() throws IOException {
        return rows("python/symbols.json", "symbols");
    }

    private static VulnerabilityDTO pythonFinding(List<Object> workerNodes) {
        return finding(envelope("n0->n1->n2", frames(
                frame("n0", "python:app.py#place_order", "place_order", "app.py", 9, "python"),
                frame("n1", "python:svc.py#process_order", "process_order", "svc.py", 6, "python"),
                frame("n2", "python:repo.py#execute_report", "execute_report", "repo.py", 7, "python")),
                workerNodes));
    }

    private static Object[] frame(String key, String logicalId, String name, String file, Integer line, String language) {
        return new Object[]{key, logicalId, name, file, line, language};
    }

    private static List<Object> frames(Object[]... frames) {
        return Arrays.asList(frames);
    }

    /** 调用图包络：relationship 投影 + 可选的 workerGraph（原始节点行，带 sourceBoundary）。 */
    private static String envelope(String relationship, List<Object> frames, List<Object> workerGraphNodes) {
        Map<String, Object> graph = new LinkedHashMap<>();
        graph.put("schemaVersion", "worker-call-graph/v2");
        graph.put("relationship", relationship);
        for (Object item : frames) {
            Object[] frame = (Object[]) item;
            Map<String, Object> properties = new LinkedHashMap<>();
            properties.put("logicalId", frame[1]);
            properties.put("name", frame[2]);
            properties.put("file", frame[3]);
            properties.put("className", frame[3]);
            properties.put("language", frame[5]);
            if (frame[4] != null) {
                properties.put("line", String.valueOf(frame[4]));
            }
            graph.put((String) frame[0], Collections.singletonMap("properties", properties));
        }
        if (workerGraphNodes != null) {
            Map<String, Object> workerGraph = new LinkedHashMap<>();
            workerGraph.put("nodes", workerGraphNodes);
            workerGraph.put("edges", Collections.emptyList());
            graph.put("workerGraph", workerGraph);
        }
        return JSON.toJSONString(graph);
    }

    private static VulnerabilityDTO finding(String callGraph) {
        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setId(7001L);
        vulnerability.setType("SQL_INJECTION");
        vulnerability.setCallGraph(callGraph);
        return vulnerability;
    }

    private static CallChainFrame frame(CallChainAuditContext context, String logicalSignature) {
        if (context == null) {
            return null;
        }
        for (CallChainFrame frame : context.getChainFrames()) {
            if (logicalSignature.equals(frame.getLogicalSignature())) {
                return frame;
            }
        }
        return null;
    }
}
