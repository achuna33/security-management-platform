package com.codeaudit.code_audit_backend.analysis.benchmark;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;

import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * TODO-162 多语言专属基准 · P3：Go 引擎（GoDeep worker）基准 runner。
 *
 * <p>经 worker HTTP 契约（POST /worker/v1/analysis-runs + inlineTextArtifacts，与
 * {@code GoDeepRulePreviewService} 同款内联通道）逐例真跑 go-analysis-worker，
 * 产出按类目 precision/recall 与 verdict 分布（golden 门禁见 GateTest）。
 * Worker URL：系统属性 {@code go.benchmark.worker.url}（默认 http://127.0.0.1:18085）；
 * 不在线时由 GateTest 的 Assumptions 显式 SKIPPED（不静默绿）。
 */
public final class GoEngineBenchmarkRunner {

    public static final double MAX_DROP = 0.05d;
    static final String WORKER_URL_PROPERTY = "go.benchmark.worker.url";
    static final String DEFAULT_WORKER_URL = "http://127.0.0.1:18085";
    static final File DATASETS_DIR = new File("../go-analysis-worker/eval/datasets");

    private GoEngineBenchmarkRunner() {
    }

    public static String workerUrl() {
        return System.getProperty(WORKER_URL_PROPERTY, DEFAULT_WORKER_URL);
    }

    /** worker 在线性探测（capabilities 端点，2s 超时）。 */
    public static boolean workerReachable() {
        try {
            HttpURLConnection conn = (HttpURLConnection) new URL(workerUrl() + "/worker/v1/capabilities")
                    .openConnection();
            conn.setConnectTimeout(2000);
            conn.setReadTimeout(2000);
            return conn.getResponseCode() == 200;
        } catch (Exception e) {
            return false;
        }
    }

    public static Report run() throws Exception {
        if (!DATASETS_DIR.isDirectory()) {
            throw new IllegalStateException("Go 基准语料缺失: " + DATASETS_DIR);
        }
        Report report = new Report();
        for (File sampleDir : DATASETS_DIR.listFiles()) {
            if (!sampleDir.isDirectory()) {
                continue;
            }
            File code = new File(sampleDir, "code.go");
            File labelFile = new File(sampleDir, "label.json");
            if (!code.isFile() || !labelFile.isFile()) {
                continue;
            }
            JSONObject meta = JSONObject.parseObject(
                    new String(Files.readAllBytes(labelFile.toPath()), StandardCharsets.UTF_8));
            String category = meta.getString("category");
            boolean vulnerable = Boolean.TRUE.equals(meta.getBoolean("vulnerable"));
            // TODO-202 语料先行解冻：pending 靶点（countsTowardMetrics=false，暂缓形态）不进主指标，
            // 单独落 pendingCategories——"有靶点没引擎"的 fn 如实落档，作为 P4 解冻批的 recall 基线
            boolean countsTowardMetrics = !meta.containsKey("countsTowardMetrics")
                    || Boolean.TRUE.equals(meta.getBoolean("countsTowardMetrics"));
            String source = new String(Files.readAllBytes(code.toPath()), StandardCharsets.UTF_8);

            JSONArray findings = analyzeInline(sampleDir.getName(), source);
            int proven = 0;
            int candidate = 0;
            int sanitized = 0;
            for (int i = 0; i < findings.size(); i++) {
                String verdict = findings.getJSONObject(i).getString("proofStatus");
                if ("PROVEN".equals(verdict)) {
                    proven++;
                } else if ("CANDIDATE".equals(verdict)) {
                    candidate++;
                } else if ("SANITIZED".equals(verdict)) {
                    sanitized++;
                }
            }
            boolean detected = proven + candidate > 0;
            Cell cell;
            if (countsTowardMetrics) {
                report.sampleCount++;
                cell = report.overall;
            } else {
                report.pendingSampleCount++;
                cell = null;
            }
            Cell cat = countsTowardMetrics
                    ? report.perCategory.computeIfAbsent(category, k -> new Cell())
                    : report.pendingCategories.computeIfAbsent(category, k -> new Cell());
            if (detected && vulnerable) {
                if (cell != null) {
                    cell.tp++;
                }
                cat.tp++;
            } else if (detected) {
                if (cell != null) {
                    cell.fp++;
                    report.fpSamples.add(sampleDir.getName() + "(" + proven + "/" + candidate + ")");
                } else {
                    report.pendingFpSamples.add(sampleDir.getName() + "(" + proven + "/" + candidate + ")");
                }
                cat.fp++;
            } else if (vulnerable) {
                if (cell != null) {
                    cell.fn++;
                    report.fnSamples.add(sampleDir.getName());
                } else {
                    report.pendingFnSamples.add(sampleDir.getName());
                }
                cat.fn++;
            } else {
                if (cell != null) {
                    cell.tn++;
                }
                cat.tn++;
            }
            report.verdictCounts.merge(proven + "P/" + candidate + "C/" + sanitized + "S", 1, Integer::sum);
        }
        return report;
    }

    /** 内联单文件分析：提交 analysis-run → 轮询 → collect，返回 findings 数组。 */
    private static JSONArray analyzeInline(String sampleId, String source) throws Exception {
        JSONObject inline = new JSONObject(new LinkedHashMap<String, Object>());
        inline.put("path", "code.go");
        inline.put("content", source);
        JSONArray inlineList = new JSONArray();
        inlineList.add(inline);
        JSONObject options = new JSONObject();
        options.put("timeoutSeconds", 30);
        JSONObject analyzerOptions = new JSONObject();
        analyzerOptions.put("inlineTextArtifacts", inlineList);
        analyzerOptions.put("options", options);
        // 规则包：内建检测器码（无 sink → 内建污点/AST 匹配路径）+ 无内建的类目自定义 sink 正则。
        // 无规则包时 worker 走 defaultRules——基准预测表全漏（0/91）证实其不可作为基准驱动面
        analyzerOptions.put("rulePack", benchRulePack());
        JSONObject request = new JSONObject();
        request.put("analysisRunId", "bench:GO_DEEP:" + sampleId + ":" + System.nanoTime());
        request.put("engine", "GO_DEEP");
        request.put("language", "go");
        request.put("profile", "DEEP");
        request.put("analyzerOptions", analyzerOptions);

        JSONObject handle = httpJson("POST", "/worker/v1/analysis-runs", request);
        String runId = handle != null ? handle.getString("analysisRunId") : null;
        if (runId == null || runId.isEmpty()) {
            throw new IllegalStateException("worker 未返回 analysisRunId: " + sampleId);
        }
        long deadline = System.currentTimeMillis() + 60_000L;
        while (System.currentTimeMillis() < deadline) {
            JSONObject status = httpJson("GET", "/worker/v1/analysis-runs/" + runId, null);
            String state = status != null ? status.getString("state") : null;
            if ("COMPLETED".equals(state)) {
                JSONObject result = httpJson("GET", "/worker/v1/analysis-runs/" + runId + "/result", null);
                JSONArray findings = result != null && result.getJSONArray("findings") != null
                        ? result.getJSONArray("findings") : new JSONArray();
                return findings;
            }
            if ("FAILED".equals(state) || "CANCELLED".equals(state) || "TIMEOUT".equals(state)) {
                throw new IllegalStateException("worker 分析失败 " + sampleId + ": " + state
                        + (status.getString("message") != null ? " " + status.getString("message") : ""));
            }
            Thread.sleep(150);
        }
        throw new IllegalStateException("worker 轮询超时: " + sampleId);
    }

    /** 基准规则包：8 个内建检测器码 + 2 个无内建类目的 sink 正则规则（与 go-sink-catalog 对齐）。 */
    private static JSONObject benchRulePack() {
        JSONObject pack = new JSONObject();
        pack.put("version", "go-bench@1");
        JSONArray rules = new JSONArray();
        String[][] builtins = {
                {"go-sql-injection", "SQL 注入"}, {"go-command-injection", "命令注入"},
                {"go-path-traversal", "路径穿越"}, {"go-ssrf", "SSRF"},
                {"go-xss", "XSS"}, {"go-open-redirect", "开放重定向"},
                {"go-information-leak", "信息泄露"}, {"go-idor", "越权"},
        };
        for (String[] b : builtins) {
            JSONObject rule = new JSONObject();
            rule.put("ruleCode", b[0]);
            rule.put("name", b[1]);
            rule.put("severity", "HIGH");
            rules.add(rule);
        }
        JSONObject regexpRule = new JSONObject();
        regexpRule.put("ruleCode", "go-bench-regexp-injection");
        regexpRule.put("name", "正则注入");
        regexpRule.put("severity", "MEDIUM");
        regexpRule.put("sinkPatterns", new JSONArray(java.util.Collections.singletonList("Compile")));
        rules.add(regexpRule);
        JSONObject writeRule = new JSONObject();
        writeRule.put("ruleCode", "go-bench-arbitrary-write");
        writeRule.put("name", "任意文件写");
        writeRule.put("severity", "HIGH");
        writeRule.put("sinkPatterns", new JSONArray(java.util.Collections.singletonList("\\.WriteFile|os\\.Create")));
        rules.add(writeRule);
        pack.put("rules", rules);
        return pack;
    }

    private static JSONObject httpJson(String method, String path, JSONObject body) throws Exception {
        HttpURLConnection conn = (HttpURLConnection) new URL(workerUrl() + path).openConnection();
        conn.setRequestMethod(method);
        conn.setConnectTimeout(5000);
        conn.setReadTimeout(30_000);
        if (body != null) {
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            try (OutputStream out = conn.getOutputStream()) {
                out.write(body.toJSONString().getBytes(StandardCharsets.UTF_8));
            }
        }
        int code = conn.getResponseCode();
        InputStream stream = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
        String text = stream != null
                ? new String(readAll(stream), StandardCharsets.UTF_8) : "";
        if (code >= 400) {
            throw new IllegalStateException("worker HTTP " + code + " " + path + ": "
                    + text.substring(0, Math.min(300, text.length())));
        }
        return text.trim().isEmpty() ? new JSONObject() : JSONObject.parseObject(text);
    }

    private static byte[] readAll(InputStream in) throws Exception {
        java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
        byte[] chunk = new byte[4096];
        int n;
        while ((n = in.read(chunk)) > 0) {
            buffer.write(chunk, 0, n);
        }
        return buffer.toByteArray();
    }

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

        public Map<String, Object> toJson() {
            Map<String, Object> map = new LinkedHashMap<String, Object>();
            map.put("precision", Math.round(precision() * 1000000.0d) / 1000000.0d);
            map.put("recall", Math.round(recall() * 1000000.0d) / 1000000.0d);
            map.put("tp", tp);
            map.put("fp", fp);
            map.put("fn", fn);
            map.put("tn", tn);
            return map;
        }
    }

    public static final class Report {
        public int sampleCount;
        public int pendingSampleCount;
        public final Cell overall = new Cell();
        public final Map<String, Cell> perCategory = new TreeMap<String, Cell>();
        /** 暂缓形态靶点（TODO-202）：不进主指标，"有靶点没引擎"现状落档（解冻批的 recall 基线）。 */
        public final Map<String, Cell> pendingCategories = new TreeMap<String, Cell>();
        public final List<String> fpSamples = new ArrayList<String>();
        public final List<String> fnSamples = new ArrayList<String>();
        public final List<String> pendingFnSamples = new ArrayList<String>();
        public final List<String> pendingFpSamples = new ArrayList<String>();
        public final Map<String, Integer> verdictCounts = new TreeMap<String, Integer>();

        public String toBaselineJson() {
            Map<String, Object> root = new LinkedHashMap<String, Object>();
            root.put("schema", "go-engine-baseline/1");
            root.put("scope", "go-deep-worker/112@enumerate+16@pending");
            root.put("sampleCount", sampleCount);
            root.put("pendingSampleCount", pendingSampleCount);
            root.put("overall", overall.toJson());
            Map<String, Object> cats = new LinkedHashMap<String, Object>();
            for (Map.Entry<String, Cell> e : perCategory.entrySet()) {
                cats.put(e.getKey(), e.getValue().toJson());
            }
            root.put("perCategory", cats);
            Map<String, Object> pending = new LinkedHashMap<String, Object>();
            for (Map.Entry<String, Cell> e : pendingCategories.entrySet()) {
                pending.put(e.getKey(), e.getValue().toJson());
            }
            root.put("pendingCategories", pending);
            root.put("pendingFnSamples", pendingFnSamples);
            root.put("pendingFpSamples", pendingFpSamples);
            root.put("verdictCounts", verdictCounts);
            return com.alibaba.fastjson2.JSON.toJSONString(root,
                    com.alibaba.fastjson2.JSONWriter.Feature.PrettyFormat);
        }
    }
}
