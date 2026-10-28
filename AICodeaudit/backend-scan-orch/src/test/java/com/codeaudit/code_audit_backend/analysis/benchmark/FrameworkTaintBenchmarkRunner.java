package com.codeaudit.code_audit_backend.analysis.benchmark;

import com.codeaudit.code_audit_backend.audit.SimpleAuditEngine;
import com.codeaudit.code_audit_backend.audit.cpg.taint.SingleMethodTaintAnalyzer;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintSinkCatalog;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintSinkSpec;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * TODO-185 Java 多框架统计基准 runner——OWASP 198 统计口径（单方法污点核 P/R/F1 +
 * golden 门禁）在框架维度的扩展，双口径分列：
 * <ul>
 *   <li><b>taint 口径</b>：与 {@link BenchmarkTaintEngineRunner} 同核
 *       （DefaultCodeParser + SingleMethodTaintAnalyzer），入口方法按 manifest 的
 *       entryMethod 逐例声明（框架入口非 doPost 单一形态）；sink 规格共享六类 +
 *       框架轨道新增 ssrf（Socket 构造）与 deser（readObject——无参接收者污点，
 *       单方法模型结构性不覆盖时按 recall=0 如实计）。</li>
 *   <li><b>line 口径</b>：SimpleAuditEngine 行级检测（生产检测器），manifest 的
 *       ruleCode 映射类目才计分（sqli/cmdi/pathtraver/deser 有行级规则映射，
 *       xss/ssrf/ldapi/xpathi 无 Java 行级规则不参与）。</li>
 * </ul>
 * 双维分解：perFramework（jaxrs/struts2/.../dubbo-xml，本基准的独特维度）+
 * perCategory。Struts setter→execute 跨方法形态对单方法核是已知边界（行级口径
 * 补位，dvja 实证）；JSP 脚本段对 Java 解析器预期 parse 失败（行级口径补位）。
 * 纯 JVM 确定性执行——baseline.json 即 golden。
 */
public final class FrameworkTaintBenchmarkRunner {

    static final File CORPUS_DIR = new File("src/test/resources/benchmark/java-frameworks-stat");
    static final File GOLDEN_FILE = new File(CORPUS_DIR, "baseline.json");

    private static final Map<String, List<TaintSinkSpec>> SINK_SPECS =
            new LinkedHashMap<String, List<TaintSinkSpec>>();

    static {
        SINK_SPECS.putAll(BenchmarkTaintEngineRunner.sinkSpecs());
        // 框架轨道新增：SSRF（Socket 构造——host 槽位 0 污点，与 FileInputStream 同形）
        SINK_SPECS.put("ssrf", Arrays.asList(
                spec(9101, "java\\.net\\.Socket.*", "java.net.Socket.<init>(Ljava/lang/String;I)V")));
        // 反序列化：readObject 无参、污点在接收者链（ObjectInputStream 由污点流构造）——
        // 单方法模型的危险槽位以实参为载体，接收者污点结构性不覆盖（如实计 recall=0，
        // 能力边界而非语料问题；行级口径 UNSAFE_DESERIALIZATION 补位）
        SINK_SPECS.put("deser", Arrays.asList(
                spec(9102, "java\\.io\\.ObjectInputStream.*", "java.io.ObjectInputStream.readObject()Ljava/lang/Object;")));
        // TODO-186② Vert.x Web 输出面：RoutingContext.response().end(String)——链式
        // 调用的 sink target 为脱类型文本（ctx.response().end(...)），模式按链式片段
        // find 匹配；HttpServerResponse 直调形态（response 变量）由 matchesSink 的
        // 接收者类型表回退覆盖。复制追加（不改 OWASP 共享 xss 表）
        List<TaintSinkSpec> xss = new ArrayList<TaintSinkSpec>(
                BenchmarkTaintEngineRunner.sinkSpecs().get("xss"));
        xss.add(spec(9103, "\\.response\\(\\)\\.end\\(",
                "io.vertx.ext.web.HttpServerResponse.end(Ljava/lang/String;)V"));
        SINK_SPECS.put("xss", xss);
    }

    private FrameworkTaintBenchmarkRunner() {
    }

    private static TaintSinkSpec spec(long ruleId, String pattern, String logicalId) {
        return new TaintSinkSpec(ruleId, pattern, null, logicalId);
    }

    // ------------------------------------------------------------------
    // manifest
    // ------------------------------------------------------------------

    static final class CaseEntry {
        final String name;
        final String framework;
        final String category;
        final String ruleCode;
        final String entryMethod;
        final String file;
        final boolean vulnerable;

        CaseEntry(JsonNode node) {
            this.name = node.path("name").asText("");
            this.framework = node.path("framework").asText("");
            this.category = node.path("category").asText("");
            this.ruleCode = node.path("ruleCode").asText("");
            this.entryMethod = node.path("entryMethod").asText("");
            this.file = node.path("file").asText("");
            this.vulnerable = node.path("realVulnerability").asBoolean(false);
        }
    }

    static List<CaseEntry> manifestCases() throws Exception {
        JsonNode manifest = readJson(new File(CORPUS_DIR, "manifest.json"));
        JsonNode cases = manifest.get("cases");
        if (cases == null || cases.size() == 0) {
            throw new IllegalStateException("框架统计基准 manifest 为空: " + CORPUS_DIR);
        }
        List<CaseEntry> entries = new ArrayList<CaseEntry>();
        for (JsonNode item : cases) {
            entries.add(new CaseEntry(item));
        }
        return entries;
    }

    // ------------------------------------------------------------------
    // 主流程：双口径逐例评分
    // ------------------------------------------------------------------

    public static Report run() throws Exception {
        List<CaseEntry> cases = manifestCases();
        Report report = new Report();
        report.caseCount = cases.size();
        report.manifestSha256 = sha256(new File(CORPUS_DIR, "manifest.json"));
        String prevCatalogPath = System.getProperty(TaintSinkCatalog.EXTERNAL_PATH_PROPERTY);
        TaintSinkCatalog.resetForTests();
        System.setProperty(TaintSinkCatalog.EXTERNAL_PATH_PROPERTY,
                "src/test/resources/benchmark/benchmark-sink-catalog.json");
        SimpleAuditEngine lineEngine = new SimpleAuditEngine();
        try {
            for (CaseEntry c : cases) {
                File f = new File(CORPUS_DIR, c.file);
                String source = new String(java.nio.file.Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);

                // taint 口径：单方法污点核（入口方法逐例声明）
                boolean taintDetected;
                try {
                    CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(source);
                    taintDetected = detectTaint(parsed, source, c);
                } catch (Exception parseError) {
                    report.parseErrors++; // JSP 脚本段等预期形态：解析失败按未检出如实计
                    taintDetected = false;
                }
                score(report.taint, c, taintDetected);

                // line 口径：仅 ruleCode 有行级映射的类目计分
                if (!c.ruleCode.isEmpty()) {
                    List<VulnerabilityDTO> findings =
                            lineEngine.auditArtifactSecurityRules(source, "java", c.file);
                    boolean lineHit = hasType(findings, c.ruleCode);
                    score(report.line, c, lineHit);
                    if (Boolean.getBoolean("framework.benchmark.detail") && lineHit != c.vulnerable) {
                        System.out.println("[fw-bench-detail] LINE " + (lineHit ? "FP " : "FN ")
                                + c.name + " (" + c.framework + "/" + c.category + ")");
                    }
                } else {
                    report.lineSkipped++;
                }
                if (Boolean.getBoolean("framework.benchmark.detail") && taintDetected != c.vulnerable) {
                    System.out.println("[fw-bench-detail] TAINT " + (taintDetected ? "FP " : "FN ")
                            + c.name + " (" + c.framework + "/" + c.category + ")");
                }
            }
        } finally {
            TaintSinkCatalog.resetForTests();
            if (prevCatalogPath != null) {
                System.setProperty(TaintSinkCatalog.EXTERNAL_PATH_PROPERTY, prevCatalogPath);
            } else {
                System.clearProperty(TaintSinkCatalog.EXTERNAL_PATH_PROPERTY);
            }
        }
        return report;
    }

    private static void score(MetricTree tree, CaseEntry c, boolean detected) {
        countInto(tree.overall, c.vulnerable, detected);
        countInto(tree.perCategory.computeIfAbsent(c.category,
                k -> new BenchmarkTaintEngineRunner.Cell()), c.vulnerable, detected);
        countInto(tree.perFramework.computeIfAbsent(c.framework,
                k -> new BenchmarkTaintEngineRunner.Cell()), c.vulnerable, detected);
    }

    private static void countInto(BenchmarkTaintEngineRunner.Cell cell, boolean vulnerable, boolean detected) {
        if (detected && vulnerable) {
            cell.tp++;
        } else if (detected) {
            cell.fp++;
        } else if (vulnerable) {
            cell.fn++;
        } else {
            cell.tn++;
        }
    }

    private static boolean detectTaint(CodeParser.ParseResult parsed, String source, CaseEntry c) {
        List<TaintSinkSpec> specs = SINK_SPECS.get(c.category);
        if (specs == null) {
            return false;
        }
        for (TaintSinkSpec spec : specs) {
            try {
                SingleMethodTaintAnalyzer.Result result =
                        SingleMethodTaintAnalyzer.analyze(parsed, source, c.entryMethod, spec);
                if (result != null && result.getVerdict() != null) {
                    com.codeaudit.code_audit_backend.analysis.FindingVerdict verdict = result.getVerdict();
                    if (verdict == com.codeaudit.code_audit_backend.analysis.FindingVerdict.PROVEN
                            || verdict == com.codeaudit.code_audit_backend.analysis.FindingVerdict.CANDIDATE) {
                        return true;
                    }
                }
            } catch (Exception ignored) {
                // 单条规格异常按未命中继续
            }
        }
        return false;
    }

    private static boolean hasType(List<VulnerabilityDTO> findings, String expectedType) {
        if (findings == null) {
            return false;
        }
        for (VulnerabilityDTO finding : findings) {
            if (finding != null && expectedType.equals(finding.getType())) {
                return true;
            }
        }
        return false;
    }

    private static String sha256(File file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest(java.nio.file.Files.readAllBytes(file.toPath()));
        StringBuilder sb = new StringBuilder();
        for (byte b : hash) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private static JsonNode readJson(File file) throws Exception {
        try (InputStream input = java.nio.file.Files.newInputStream(file.toPath())) {
            return new ObjectMapper().readTree(input);
        }
    }

    // ------------------------------------------------------------------
    // 报告与 baseline
    // ------------------------------------------------------------------

    static final class MetricTree {
        final BenchmarkTaintEngineRunner.Cell overall = new BenchmarkTaintEngineRunner.Cell();
        final Map<String, BenchmarkTaintEngineRunner.Cell> perCategory =
                new java.util.TreeMap<String, BenchmarkTaintEngineRunner.Cell>();
        final Map<String, BenchmarkTaintEngineRunner.Cell> perFramework =
                new java.util.TreeMap<String, BenchmarkTaintEngineRunner.Cell>();
    }

    public static final class Report {
        public int caseCount;
        public int parseErrors;
        public int lineSkipped;
        public String manifestSha256;
        public final MetricTree taint = new MetricTree();
        public final MetricTree line = new MetricTree();

        public String toBaselineJson() {
            Map<String, Object> root = new LinkedHashMap<String, Object>();
            root.put("schema", "framework-stat-baseline/1");
            root.put("scope", "java-frameworks-stat/55@v1");
            root.put("manifestSha256", manifestSha256);
            root.put("caseCount", caseCount);
            root.put("parseErrors", parseErrors);
            root.put("lineSkipped", lineSkipped);
            root.put("taint", treeJson(taint, true));
            root.put("line", treeJson(line, false));
            return com.alibaba.fastjson2.JSON.toJSONString(root, com.alibaba.fastjson2.JSONWriter.Feature.PrettyFormat);
        }

        private Map<String, Object> treeJson(MetricTree tree, boolean withSinkModeled) {
            Map<String, Object> map = new LinkedHashMap<String, Object>();
            map.put("overall", tree.overall.toJson());
            Map<String, Object> cats = new LinkedHashMap<String, Object>();
            for (Map.Entry<String, BenchmarkTaintEngineRunner.Cell> e : tree.perCategory.entrySet()) {
                Map<String, Object> cat = e.getValue().toJson();
                if (withSinkModeled) {
                    cat.put("sinkModeled", SINK_SPECS.containsKey(e.getKey()));
                }
                cats.put(e.getKey(), cat);
            }
            map.put("perCategory", cats);
            Map<String, Object> fws = new LinkedHashMap<String, Object>();
            for (Map.Entry<String, BenchmarkTaintEngineRunner.Cell> e : tree.perFramework.entrySet()) {
                fws.put(e.getKey(), e.getValue().toJson());
            }
            map.put("perFramework", fws);
            return map;
        }
    }
}
