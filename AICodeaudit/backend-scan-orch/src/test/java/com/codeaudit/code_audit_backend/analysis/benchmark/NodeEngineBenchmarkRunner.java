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
 * TODO-162 多语言专属基准 · P3：Node 引擎（NODE_SAST worker）基准 runner。
 *
 * <p>经 worker HTTP 契约（POST /worker/v1/analysis-runs + inlineTextArtifacts，与
 * {@code GoDeepRulePreviewService} 同款内联通道）逐例真跑 go-analysis-worker，
 * 产出按类目 precision/recall 与 verdict 分布（golden 门禁见 GateTest）。
 * Worker URL：系统属性 {@code node.benchmark.worker.url}（默认 http://127.0.0.1:18089）；
 * 不在线时由 GateTest 的 Assumptions 显式 SKIPPED（不静默绿）。
 */
public final class NodeEngineBenchmarkRunner {

    public static final double MAX_DROP = 0.05d;
    static final String WORKER_URL_PROPERTY = "node.benchmark.worker.url";
    static final String DEFAULT_WORKER_URL = "http://127.0.0.1:18089";
    static final File DATASETS_DIR = new File(System.getProperty("node.benchmark.datasets.dir",
            "../node-analysis-worker/eval/datasets")); // TODO-188：容器内跑（repo 挂载）经属性注入 /repo 路径
    /** 提交用制品路径（worker 侧可见路径；repo 挂载容器时注入 /repo/...，缺省同宿主路径）。 */
    static final String DATASETS_ARTIFACT = System.getProperty("node.benchmark.datasets.artifact",
            DATASETS_DIR.getAbsolutePath());

    private NodeEngineBenchmarkRunner() {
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
            throw new IllegalStateException("Node 基准语料缺失: " + DATASETS_DIR);
        }
        // Node worker 吃磁盘 artifactPath（无内联通道）：整目录一次分析 + 按 finding.file 归因
        Map<String, JSONArray> findingsBySample = analyzeAll();
        Report report = new Report();
        for (File sampleDir : DATASETS_DIR.listFiles()) {
            if (!sampleDir.isDirectory()) {
                continue;
            }
            File code = new File(sampleDir, "code.js");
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
            // 与验收增量来源；引擎补齐后生成器翻 true 进主指标（golden 同步再生）
            boolean countsTowardMetrics = !meta.containsKey("countsTowardMetrics")
                    || Boolean.TRUE.equals(meta.getBoolean("countsTowardMetrics"));

            JSONArray findings = findingsBySample.get(sampleDir.getName());
            if (findings == null) {
                findings = new JSONArray();
            }
            int proven = 0;
            int candidate = 0;
            for (int i = 0; i < findings.size(); i++) {
                String verdict = findings.getJSONObject(i).getString("verdict");
                if (verdict != null && !verdict.isEmpty()) {
                    Integer prev = report.verdictCounts.get(verdict);
                    report.verdictCounts.put(verdict, prev == null ? 1 : prev + 1);
                }
                if ("PROVEN".equals(verdict)) {
                    proven++;
                } else if ("CANDIDATE".equals(verdict)) {
                    candidate++;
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
        }
        return report;
    }

    /** 整目录分析：提交 → 轮询 → collect，按 finding.file 首段（样本目录名）归因。 */
    private static Map<String, JSONArray> analyzeAll() throws Exception {
        JSONObject request = new JSONObject();
        request.put("analysisRunId", "bench:NODE_SAST:all:" + System.nanoTime());
        request.put("engine", "NODE_SAST");
        request.put("language", "javascript");
        request.put("profile", "DEEP");
        request.put("artifactPath", DATASETS_ARTIFACT);
        // Node worker 的规则选择取 body.ruleCodes（server.js: enabledRules = pack.enabledRules || body.ruleCodes）；
        // result 结构为 {facts:{findings}}——与 Go worker 的 {findings} 不同（首跑 0/58 的两处根因）
        request.put("ruleCodes", benchRuleCodes());

        JSONObject handle = httpJson("POST", "/worker/v1/analysis-runs", request);
        String runId = handle != null ? handle.getString("analysisRunId") : null;
        if (runId == null || runId.isEmpty()) {
            throw new IllegalStateException("worker 未返回 analysisRunId");
        }
        long deadline = System.currentTimeMillis() + 300_000L;
        while (System.currentTimeMillis() < deadline) {
            JSONObject status = httpJson("GET", "/worker/v1/analysis-runs/" + runId, null);
            String state = status != null ? status.getString("state") : null;
            if ("COMPLETED".equals(state)) {
                JSONObject result = httpJson("GET", "/worker/v1/analysis-runs/" + runId + "/result", null);
                Map<String, JSONArray> bySample = new java.util.HashMap<String, JSONArray>();
                // Node worker 的 result 结构：{state, engine, facts:{...findings}}——findings 在 facts 内
                JSONObject facts = result != null && result.getJSONObject("facts") != null
                        ? result.getJSONObject("facts") : new JSONObject();
                JSONArray findings = facts.getJSONArray("findings") != null
                        ? facts.getJSONArray("findings") : new JSONArray();
                for (int i = 0; i < findings.size(); i++) {
                    JSONObject f = findings.getJSONObject(i);
                    String file = f.getString("file");
                    if (file == null) {
                        continue;
                    }
                    String normalized = file.replace("\\", "/").replace("./", "");
                    int slash = normalized.indexOf('/');
                    String sampleId = slash > 0 ? normalized.substring(0, slash) : normalized;
                    JSONArray list = bySample.get(sampleId);
                    if (list == null) {
                        list = new JSONArray();
                        bySample.put(sampleId, list);
                    }
                    list.add(f);
                }
                return bySample;
            }
            if ("FAILED".equals(state) || "CANCELLED".equals(state) || "TIMEOUT".equals(state)) {
                throw new IllegalStateException("worker 整目录分析失败: " + state);
            }
            Thread.sleep(300);
        }
        throw new IllegalStateException("worker 轮询超时");
    }

    /** 基准规则码白名单（node worker 内建检测器，经 body.ruleCodes 下发）。 */
    private static JSONArray benchRuleCodes() {
        return new JSONArray(java.util.Arrays.asList(
                "js-sql-injection", "js-command-injection", "js-code-execution", "js-path-traversal",
                "js-ssrf", "js-open-redirect", "js-nosql-injection", "js-unsafe-deserialize",
                "js-template-injection", "js-prototype-pollution"));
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
        public int parseErrors;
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
            root.put("schema", "node-engine-baseline/1");
            root.put("scope", "node-sast-worker/58@enumerate+12@pending");
            root.put("sampleCount", sampleCount);
            root.put("pendingSampleCount", pendingSampleCount);
            root.put("parseErrors", parseErrors);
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
