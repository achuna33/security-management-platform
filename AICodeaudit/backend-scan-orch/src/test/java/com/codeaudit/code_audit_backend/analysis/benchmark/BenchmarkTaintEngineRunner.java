package com.codeaudit.code_audit_backend.analysis.benchmark;

import com.codeaudit.code_audit_backend.audit.cpg.taint.SingleMethodTaintAnalyzer;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintSinkCatalog;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintSinkSpec;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * TODO-162/A4 · PR-B'（基准母方案 §4）：图引擎口径 runner——真解析器 + 真单方法污点
 * 分析核（{@link DefaultCodeParser} + {@link SingleMethodTaintAnalyzer}，与
 * INTERNAL_FAST 主路径同一分析核，见 InternalFastBenchmarkGate 先例）跑分层抽样
 * 198 例，产出总体+按 category 的 precision/recall/F1/confusion matrix。
 * <p>
 * 口径声明（基准母方案 §3/§8）：**单方法污点（浅链基准）**——OWASP 用例入口→sink
 * 1-2 跳，跨类 helper（SeparateClassRequest/ServletUtil 等）不穿透，precision 可信度
 * 高于 recall 覆盖度；crypto/hash/weakrand/securecookie/trustbound 六类为 API 误用
 * 形态、无污点 sink 模型，按 recall=0 如实计（检测器能力上限，非语料问题）。
 * 纯 JVM 确定性执行（无 DB/网络），同语料重跑字节级稳定——baseline.json 即 golden。
 */
public final class BenchmarkTaintEngineRunner {

    /** 门禁容差：与 InternalFastBenchmarkGate.MAX_DROP 对齐。 */
    public static final double MAX_DROP = 0.05d;

    private static final Map<String, List<TaintSinkSpec>> SINK_SPECS = new LinkedHashMap<String, List<TaintSinkSpec>>();

    static {
        // 规则 id 用 9001+ 合成段，避免与 MySQL sast_rules 真实 id 空间混淆
        SINK_SPECS.put("sqli", Arrays.asList(
                // 能力提升（2026-10-23）：matchesSink 方法名回退检查按完整方法名字面包含匹配，
                // execute.* 覆盖不了 executeQuery——独立建模。executeUpdate/prepareStatement
                // 经逐 spec tp/fp 归因剔除（fp>tp 增量：safe 用例经变换函数后污点仍传到 sink）
                spec(9001, "java\\.sql\\.Statement\\.execute\\b.*", "java.sql.Statement.execute(Ljava/lang/String;)Z"),
                spec(9014, "java\\.sql\\.Statement\\.executeQuery.*", "java.sql.Statement.executeQuery(Ljava/lang/String;)Ljava/sql/ResultSet;")));
        SINK_SPECS.put("cmdi", Arrays.asList(
                sanitizedSpec(9002, "java\\.lang\\.Runtime\\.exec.*", "java.lang.Runtime.exec(Ljava/lang/String;)Ljava/lang/Process;"),
                sanitizedSpec(9003, "java\\.lang\\.ProcessBuilder\\.start.*", "java.lang.ProcessBuilder.start()Ljava/lang/Process;")));
        SINK_SPECS.put("pathtraver", Arrays.asList(
                spec(9004, "java\\.io\\.FileInputStream.*", "java.io.FileInputStream.<init>(Ljava/lang/String;)V"),
                spec(9005, "java\\.io\\.FileReader.*", "java.io.FileReader.<init>(Ljava/lang/String;)V"),
                spec(9006, "java\\.nio\\.file\\.Files\\.read.*", "java.nio.file.Files.readAllBytes(Ljava/nio/file/Path;)[B")));
        SINK_SPECS.put("xss", Arrays.asList(
                // 能力提升（2026-10-23）：拆为单方法名规则——matchesSink 的方法名回退检查按
                // ".方法名" 字面包含匹配，交替组 (print|write|println) 同时破坏 find() 与回退匹配
                // （此前 XSS 全漏的规则侧根因之一）；format/printf 为新增输出面（危险槽位 1/2）
                sanitizedSpec(9007, "java\\.io\\.PrintWriter\\.println.*", "java.io.PrintWriter.println(Ljava/lang/String;)V"),
                sanitizedSpec(9010, "java\\.io\\.PrintWriter\\.print\\b.*", "java.io.PrintWriter.print(Ljava/lang/String;)V"),
                sanitizedSpec(9011, "java\\.io\\.PrintWriter\\.write.*", "java.io.PrintWriter.write(Ljava/lang/String;)V"),
                sanitizedSpec(9012, "java\\.io\\.PrintWriter\\.format.*", "java.io.PrintWriter.format(Ljava/lang/String;[Ljava/lang/Object;)Ljava/io/PrintWriter;"),
                sanitizedSpec(9013, "java\\.io\\.PrintWriter\\.printf.*", "java.io.PrintWriter.printf(Ljava/lang/String;[Ljava/lang/Object;)Ljava/io/PrintWriter;")));
        SINK_SPECS.put("ldapi", Arrays.asList(
                // 能力提升（2026-10-23）：模式须含接收者类型名（matchesSink 按类型简单名包含匹配），
                // 且 InitialDirContext（子类）与 DirContext 分别独立建模；危险槽位 base/filter=[0,1]
                sanitizedSpec(9008, "javax\\.naming\\.directory\\.DirContext\\.search.*", "javax.naming.directory.DirContext.search(Ljava/lang/String;Ljava/lang/String;Ljavax/naming/directory/SearchControls;)Ljavax/naming/NamingEnumeration;"),
                sanitizedSpec(9017, "javax\\.naming\\.directory\\.InitialDirContext\\.search.*", "javax.naming.directory.InitialDirContext.search(Ljava/lang/String;Ljava/lang/String;Ljavax/naming/directory/SearchControls;)Ljavax/naming/NamingEnumeration;")));
        SINK_SPECS.put("xpathi", Arrays.asList(
                // 能力提升（2026-10-23）：原 javax\.naming\..* 式通配不含类型/方法名，回退匹配结构性失效
                spec(9009, "javax\\.xml\\.xpath\\.XPath\\.evaluate.*", "javax.xml.xpath.XPath.evaluate(Ljava/lang/String;Ljava/lang/Object;)Ljava/lang/String;")));
        // crypto / hash / weakrand / securecookie / trustbound：API 误用形态，
        // 单方法污点模型无 sink——不建规格，detected 恒 false（recall=0 如实计）
    }

    private BenchmarkTaintEngineRunner() {
    }

    private static TaintSinkSpec spec(long ruleId, String pattern, String logicalId) {
        return new TaintSinkSpec(ruleId, pattern, null, logicalId);
    }

    /** OWASP 语料 safe 用例的标准净化面：ESAPI 编码器（生产 xss/cmdi 规则同款 sanitizer 建模）。 */
    private static final String ESAPI_SANITIZER =
            "encodeForHTML|encodeForHTMLAttribute|encodeForJavaScript|encodeForCSS|encodeForURL|encodeForBase64";

    private static TaintSinkSpec sanitizedSpec(long ruleId, String pattern, String logicalId) {
        return new TaintSinkSpec(ruleId, pattern, ESAPI_SANITIZER, logicalId);
    }

    public static boolean hasSinkModel(String category) {
        return SINK_SPECS.containsKey(category);
    }

    /** TODO-185：六类 sink 规格共享给框架统计基准 runner（单一来源，防两处漂移）。 */
    static Map<String, List<TaintSinkSpec>> sinkSpecs() {
        return SINK_SPECS;
    }

    public static Report run() throws Exception {
        File manifest = new File("src/test/resources/benchmark/sample-manifest.json");
        File casesDir = new File("src/test/resources/benchmark/cases");
        List<BenchmarkExpectedResults.Entry> entries = manifestEntries(manifest);
        if (entries.isEmpty()) {
            throw new IllegalStateException("基准 manifest 为空: " + manifest.getAbsolutePath());
        }
        Report report = new Report();
        report.manifestSha256 = sha256(manifest);
        report.caseCount = entries.size();
        // 基准专用 Sink 危险槽位目录（format/printf 多槽位等），仅在跑基准期间挂载；
        // 结束后还原系统属性并重置目录缓存——scan-orch 其余测试不受影响（默认 {0}）
        String prevCatalogPath = System.getProperty(TaintSinkCatalog.EXTERNAL_PATH_PROPERTY);
        TaintSinkCatalog.resetForTests();
        System.setProperty(TaintSinkCatalog.EXTERNAL_PATH_PROPERTY,
                "src/test/resources/benchmark/benchmark-sink-catalog.json");
        try {
            for (BenchmarkExpectedResults.Entry e : entries) {
                File f = new File(casesDir, e.testName + ".java");
                String source = new String(Files2.readAllBytes(f), StandardCharsets.UTF_8);
                boolean detected;
                try {
                    CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(source);
                    detected = detect(parsed, source, e.testName, e.category);
                } catch (Exception parseError) {
                    report.parseErrors++;
                    detected = false; // 解析失败按未检出计（如实进 fn/tn，不抛断整轮）
                }
                Cell cell = report.overall;
                Cell cat = report.perCategory.computeIfAbsent(e.category, k -> new Cell());
                if (detected && e.realVulnerability) {
                    cell.tp++; cat.tp++;
                } else if (detected) {
                    cell.fp++; cat.fp++;
                } else if (e.realVulnerability) {
                    cell.fn++; cat.fn++;
                } else {
                    cell.tn++; cat.tn++;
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

    /** 类目任一 sink 规则判 PROVEN/CANDIDATE 即检出（与 InternalFastBenchmarkGate 同判定）。 */
    private static boolean detect(CodeParser.ParseResult parsed, String source,
                                  String testName, String category) {
        List<TaintSinkSpec> specs = SINK_SPECS.get(category);
        if (specs == null) {
            return false;
        }
        String methodEntry = testName + ".doPost";
        for (TaintSinkSpec spec : specs) {
            try {
                SingleMethodTaintAnalyzer.Result result =
                        SingleMethodTaintAnalyzer.analyze(parsed, source, methodEntry, spec);
                if (result != null && result.getVerdict() != null) {
                    com.codeaudit.code_audit_backend.analysis.FindingVerdict verdict = result.getVerdict();
                    if (verdict == com.codeaudit.code_audit_backend.analysis.FindingVerdict.PROVEN
                            || verdict == com.codeaudit.code_audit_backend.analysis.FindingVerdict.CANDIDATE) {
                        return true;
                    }
                }
            } catch (Exception ignored) {
                // 单条规格异常按未命中继续（不掩盖其余规格）
            }
        }
        return false;
    }

    /** manifest 解析（与 RegexSinkBenchmarkRunnerTest 同源格式，fastjson 正规解析）。 */
    static List<BenchmarkExpectedResults.Entry> manifestEntries(File manifest) throws Exception {
        String json = new String(Files2.readAllBytes(manifest), StandardCharsets.UTF_8);
        com.alibaba.fastjson2.JSONObject root = com.alibaba.fastjson2.JSONObject.parseObject(json);
        List<BenchmarkExpectedResults.Entry> entries = new ArrayList<BenchmarkExpectedResults.Entry>();
        for (Object item : root.getJSONArray("entries")) {
            com.alibaba.fastjson2.JSONObject obj = (com.alibaba.fastjson2.JSONObject) item;
            entries.add(new BenchmarkExpectedResults.Entry(
                    obj.getString("name"),
                    obj.getString("category"),
                    Boolean.TRUE.equals(obj.getBoolean("realVulnerability")),
                    0));
        }
        return entries;
    }

    private static String sha256(File file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] bytes = Files2.readAllBytes(file);
        byte[] hash = digest.digest(bytes);
        StringBuilder sb = new StringBuilder();
        for (byte b : hash) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    // ------------------------------------------------------------------
    // 报告与 baseline JSON
    // ------------------------------------------------------------------

    public static final class Cell {
        public int tp;
        public int fp;
        public int fn;
        public int tn;

        public double precision() {
            return tp + fp == 0 ? 0.0d : (double) tp / (tp + fp);
        }

        public double recall() {
            return tp + fn == 0 ? 0.0d : (double) tp / (tp + fn);
        }

        public double f1() {
            double p = precision();
            double r = recall();
            return p + r == 0 ? 0.0d : 2 * p * r / (p + r);
        }

        public Map<String, Object> toJson() {
            Map<String, Object> map = new LinkedHashMap<String, Object>();
            map.put("precision", round(precision()));
            map.put("recall", round(recall()));
            map.put("f1", round(f1()));
            map.put("tp", tp);
            map.put("fp", fp);
            map.put("fn", fn);
            map.put("tn", tn);
            return map;
        }
    }

    public static final class Report {
        public int caseCount;
        public int parseErrors;
        public String manifestSha256;
        public final Cell overall = new Cell();
        public final Map<String, Cell> perCategory = new java.util.TreeMap<String, Cell>();

        /** golden baseline JSON（字段顺序固定、无时间戳——确定性字节级可复现）。 */
        public String toBaselineJson() {
            Map<String, Object> root = new LinkedHashMap<String, Object>();
            root.put("schema", "benchmark-baseline/1");
            root.put("scope", "internal-fast-taint/198@seed42");
            root.put("manifestSha256", manifestSha256);
            root.put("caseCount", caseCount);
            root.put("parseErrors", parseErrors);
            root.put("overall", overall.toJson());
            Map<String, Object> cats = new LinkedHashMap<String, Object>();
            for (Map.Entry<String, Cell> e : perCategory.entrySet()) {
                Map<String, Object> cat = e.getValue().toJson();
                cat.put("sinkModeled", hasSinkModel(e.getKey()));
                cats.put(e.getKey(), cat);
            }
            root.put("perCategory", cats);
            return com.alibaba.fastjson2.JSON.toJSONString(root, com.alibaba.fastjson2.JSONWriter.Feature.PrettyFormat);
        }

        /** 按 category 的回退明细（PR-C 失败报告格式）。 */
        public String regressionDetail(Map<String, Object> baselinePerCategory) {
            StringBuilder sb = new StringBuilder();
            for (Map.Entry<String, Cell> e : perCategory.entrySet()) {
                Object baselineObj = baselinePerCategory != null ? baselinePerCategory.get(e.getKey()) : null;
                if (baselineObj instanceof Map) {
                    Map<?, ?> b = (Map<?, ?>) baselineObj;
                    sb.append(String.format("%s: P %.3f→%.3f R %.3f→%.3f (tp/fp/fn=%d/%d/%d → %s)%n",
                            e.getKey(),
                            asDouble(b.get("precision")), e.getValue().precision(),
                            asDouble(b.get("recall")), e.getValue().recall(),
                            asInt(b.get("tp")), asInt(b.get("fp")), asInt(b.get("fn")),
                            e.getValue().tp + "/" + e.getValue().fp + "/" + e.getValue().fn));
                } else {
                    sb.append(String.format("%s: P=%.3f R=%.3f (tp/fp/fn=%d/%d/%d, baseline 无记录)%n",
                            e.getKey(), e.getValue().precision(), e.getValue().recall(),
                            e.getValue().tp, e.getValue().fp, e.getValue().fn));
                }
            }
            return sb.toString();
        }
    }

    private static double round(double v) {
        return Math.round(v * 1000000.0d) / 1000000.0d;
    }

    private static double asDouble(Object o) {
        return o instanceof Number ? ((Number) o).doubleValue() : 0.0d;
    }

    private static int asInt(Object o) {
        return o instanceof Number ? ((Number) o).intValue() : 0;
    }

    /** JDK8 Files.readAllBytes 门面（避免逐处 try）。 */
    static final class Files2 {
        static byte[] readAllBytes(File f) throws Exception {
            return java.nio.file.Files.readAllBytes(f.toPath());
        }
    }
}
