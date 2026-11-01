package com.codeaudit.code_audit_backend.analysis.benchmark;

import com.codeaudit.code_audit_backend.audit.SimpleAuditEngine;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * TODO-190 权限绕过/越权/逻辑漏洞统计基准 runner。
 *
 * <p>与前序基准的口径分工：越权 / 未授权 / 会话固定 / 弱口令比较 / 异常回显这类
 * 「缺失某种安全控制」的漏洞没有 taint sink 可言，污点核（BenchmarkTaintEngineRunner
 * 同核）结构性不适用——本基准<b>单口径</b>：行级检测器（{@link SimpleAuditEngine}
 * → SecurityIssueDetector 集合，含 JavaWebAccessControlDetector 与
 * GoAuthMiddlewareBypassDetector/GoJwtAuthMisuseDetector），manifest 的 ruleCode
 * 映射类型命中即计分。纯 JVM 确定性执行——baseline.json 即 golden。</p>
 *
 * <p>三维分解：perGroup（authz-bypass 权限绕过 / idor 越权 / logic 逻辑漏洞——
 * 本基准的独特维度）+ perCategory（7 规则类目）+ perFramework（spring/jaxrs/
 * servlet/solon/vertx/gin/echo/nethttp 入口形态 8 维）。</p>
 *
 * <p>已知边界（如实计 FN，基准驱动下轮靶点）：</p>
 * <ul>
 *   <li>Servlet getParameter 形态外部 ID（ServletIdorParamVuln）——检测器仅识别
 *       注解注入参数（@PathVariable/@PathParam/@RequestParam）；</li>
 *   <li>方法块切分对泛型返回类型含空格形态（Map&lt;String, Object&gt;）不识别——
 *       方法级规则整体失明（语料规避为 boolean/无空格泛型形态）；</li>
 *   <li>Go JWT 无算法白名单但 Keyfunc 中含 token.Method 比较（未建模形态）。</li>
 * </ul>
 */
public final class AuthzLogicStatBenchmarkRunner {

    static final File CORPUS_DIR = new File("src/test/resources/benchmark/authz-logic-stat");
    static final File GOLDEN_FILE = new File(CORPUS_DIR, "baseline.json");

    private AuthzLogicStatBenchmarkRunner() {
    }

    // ------------------------------------------------------------------
    // manifest
    // ------------------------------------------------------------------

    static final class CaseEntry {
        final String name;
        final String language;
        final String group;
        final String framework;
        final String category;
        final String ruleCode;
        final String file;
        final boolean vulnerable;

        CaseEntry(JsonNode node) {
            this.name = node.path("name").asText("");
            this.language = node.path("language").asText("");
            this.group = node.path("group").asText("");
            this.framework = node.path("framework").asText("");
            this.category = node.path("category").asText("");
            this.ruleCode = node.path("ruleCode").asText("");
            this.file = node.path("file").asText("");
            this.vulnerable = node.path("realVulnerability").asBoolean(false);
        }
    }

    static List<CaseEntry> manifestCases() throws Exception {
        JsonNode manifest = readJson(new File(CORPUS_DIR, "manifest.json"));
        JsonNode cases = manifest.get("cases");
        if (cases == null || cases.size() == 0) {
            throw new IllegalStateException("authz-logic 基准 manifest 为空: " + CORPUS_DIR);
        }
        List<CaseEntry> entries = new ArrayList<CaseEntry>();
        for (JsonNode item : cases) {
            entries.add(new CaseEntry(item));
        }
        return entries;
    }

    // ------------------------------------------------------------------
    // 主流程：行级口径逐例评分
    // ------------------------------------------------------------------

    public static Report run() throws Exception {
        List<CaseEntry> cases = manifestCases();
        Report report = new Report();
        report.caseCount = cases.size();
        report.manifestSha256 = sha256(new File(CORPUS_DIR, "manifest.json"));
        SimpleAuditEngine engine = new SimpleAuditEngine();
        for (CaseEntry c : cases) {
            File f = new File(CORPUS_DIR, c.file);
            String source = new String(java.nio.file.Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
            List<VulnerabilityDTO> findings = engine.auditArtifactSecurityRules(source, c.language, c.file);
            boolean detected = hasType(findings, c.ruleCode);
            score(report, c, detected);
            if (Boolean.getBoolean("framework.benchmark.detail") && detected != c.vulnerable) {
                System.out.println("[authz-bench-detail] " + (detected ? "FP " : "FN ")
                        + c.name + " (" + c.group + "/" + c.framework + "/" + c.category + ")");
            }
        }
        return report;
    }

    private static void score(Report report, CaseEntry c, boolean detected) {
        countInto(report.overall, c.vulnerable, detected);
        countInto(report.perGroup.computeIfAbsent(c.group, k -> new BenchmarkTaintEngineRunner.Cell()),
                c.vulnerable, detected);
        countInto(report.perCategory.computeIfAbsent(c.category, k -> new BenchmarkTaintEngineRunner.Cell()),
                c.vulnerable, detected);
        countInto(report.perFramework.computeIfAbsent(c.framework, k -> new BenchmarkTaintEngineRunner.Cell()),
                c.vulnerable, detected);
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

    public static final class Report {
        public int caseCount;
        public String manifestSha256;
        public final BenchmarkTaintEngineRunner.Cell overall = new BenchmarkTaintEngineRunner.Cell();
        public final Map<String, BenchmarkTaintEngineRunner.Cell> perGroup =
                new TreeMap<String, BenchmarkTaintEngineRunner.Cell>();
        public final Map<String, BenchmarkTaintEngineRunner.Cell> perCategory =
                new TreeMap<String, BenchmarkTaintEngineRunner.Cell>();
        public final Map<String, BenchmarkTaintEngineRunner.Cell> perFramework =
                new TreeMap<String, BenchmarkTaintEngineRunner.Cell>();

        /** golden baseline JSON（字段顺序固定、无时间戳——确定性字节级可复现）。 */
        public String toBaselineJson() {
            Map<String, Object> root = new LinkedHashMap<String, Object>();
            root.put("schema", "authz-logic-baseline/1");
            root.put("scope", "authz-logic-stat/33@v1");
            root.put("manifestSha256", manifestSha256);
            root.put("caseCount", caseCount);
            root.put("overall", overall.toJson());
            root.put("perGroup", cellsJson(perGroup));
            root.put("perCategory", cellsJson(perCategory));
            root.put("perFramework", cellsJson(perFramework));
            return com.alibaba.fastjson2.JSON.toJSONString(root, com.alibaba.fastjson2.JSONWriter.Feature.PrettyFormat);
        }

        private Map<String, Object> cellsJson(Map<String, BenchmarkTaintEngineRunner.Cell> cells) {
            Map<String, Object> map = new LinkedHashMap<String, Object>();
            for (Map.Entry<String, BenchmarkTaintEngineRunner.Cell> e : cells.entrySet()) {
                map.put(e.getKey(), e.getValue().toJson());
            }
            return map;
        }
    }
}
