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
 * TODO-201 Python 专属引擎基准 · runner（docs/各语言引擎污点分析增强方案.md §3.1）。
 *
 * <p>经 worker HTTP 契约（POST /worker/v1/analysis-runs，artifactPath 整目录一次分析 +
 * 按 finding.file 归因——与 {@link NodeEngineBenchmarkRunner} 同款整目录模式）真跑
 * python-analysis-worker，产出按类目 precision/recall 与 verdict 分布（golden 门禁见
 * {@link PythonEngineBenchmarkGateTest}）。
 *
 * <p>与既有 {@code MultiLangFrameworkBenchmarkRunner} 的 python 轨道（21 例框架统计口径）
 * 分工：本 runner 是**专属引擎基准**（97 例生成器语料，源形态矩阵 ×9 类目——参数注入/
 * import 别名/Request 载体三守护形态直接进矩阵），语料在 worker 同仓
 * {@code python-analysis-worker/eval/datasets}（生成器 {@code eval/generate-datasets.py}）。
 *
 * <p>契约注意（对齐 python worker {@code src/server.py}）：analysisRunId 白名单
 * [A-Za-z0-9._-]——冒号会被静默替换为 '_'（C# 轨同款差异，runId 不用冒号）；
 * result 结构为 {state, engine, facts:{...findings}}——findings 在 facts 内（与 Go 的
 * 顶层 findings 不同）；规则选择 {@code rulePack.enabledRules} 优先、body.ruleCodes 兜底。
 * Worker URL：系统属性 {@code python.benchmark.worker.url}（默认 http://127.0.0.1:18090）；
 * 不在线时由 GateTest 的 Assumptions 显式 SKIPPED（不静默绿）。
 */
public final class PythonEngineBenchmarkRunner {

    public static final double MAX_DROP = 0.05d;
    static final String WORKER_URL_PROPERTY = "python.benchmark.worker.url";
    static final String DEFAULT_WORKER_URL = "http://127.0.0.1:18090";
    static final File DATASETS_DIR = new File(System.getProperty("python.benchmark.datasets.dir",
            "../python-analysis-worker/eval/datasets")); // CI 容器内跑（repo 挂载）经属性注入 /repo 路径
    /** 提交用制品路径（worker 侧可见路径；repo 挂载容器时注入 /repo/...，缺省同宿主路径）。 */
    static final String DATASETS_ARTIFACT = System.getProperty("python.benchmark.datasets.artifact",
            DATASETS_DIR.getAbsolutePath());

    private PythonEngineBenchmarkRunner() {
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
            throw new IllegalStateException("Python 基准语料缺失: " + DATASETS_DIR
                    + "——先在 python-analysis-worker/eval 跑 generate-datasets.py 再生");
        }
        // python worker 吃磁盘 artifactPath：整目录一次分析 + 按 finding.file 归因（Node 同款）
        Map<String, JSONArray> findingsBySample = analyzeAll();
        Report report = new Report();
        for (File sampleDir : DATASETS_DIR.listFiles()) {
            if (!sampleDir.isDirectory()) {
                continue;
            }
            File code = new File(sampleDir, "code.py");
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
                    // verdict 分布进 golden（Go 轨先例：CANDIDATE 降级标注可归因，避免被 overall 平均掩盖）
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
                    // pending safe 例被检出 = 暂缓形态在无源机制下误报（撞名/浅层）——落档防静默
                    report.pendingFpSamples.add(sampleDir.getName() + "(" + proven + "/" + candidate + ")");
                }
                cat.fp++;
            } else if (vulnerable) {
                if (cell != null) {
                    cell.fn++;
                    report.fnSamples.add(sampleDir.getName());
                }
                cat.fn++;
                if (!countsTowardMetrics) {
                    // pending fn 明细进 golden——解冻批逐例对账锚点
                    report.pendingFnSamples.add(sampleDir.getName());
                }
            } else {
                if (cell != null) {
                    cell.tn++;
                }
                cat.tn++;
            }
        }
        return report;
    }

    /** 整目录分析：提交 → 轮询 → result，按 finding.file 首段（样本目录名）归因。 */
    private static Map<String, JSONArray> analyzeAll() throws Exception {
        JSONObject request = new JSONObject();
        // runId 白名单 [A-Za-z0-9._-]：冒号会被 server 静默替换为 '_'——直接不用冒号（C# 轨同款契约差异）
        request.put("analysisRunId", "bench-PYTHON_SAST-all-" + System.nanoTime());
        request.put("engine", "PYTHON_SAST");
        request.put("artifactPath", DATASETS_ARTIFACT);
        // 11 条 TAINT 规则白名单（对齐 MultiLangFrameworkBenchmarkRunner#pythonBenchRuleCodes——
        // 刻意排除 3 条 PATTERN 规则，防语料外的模式命中搅浑 safe 判定）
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
                // python worker result 结构：{state, engine, facts:{...findings}}——findings 在 facts 内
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

    /** 基准规则码白名单（11 条 TAINT 规则；PATTERN 三条刻意排除）。 */
    static JSONArray benchRuleCodes() {
        return new JSONArray(java.util.Arrays.asList(
                "python-sql-injection-raw-execute", "python-sql-injection-sqlalchemy-text",
                "python-command-injection", "python-code-execution", "python-path-traversal",
                "python-pickle-deserialization", "python-yaml-deserialization",
                "python-ssrf", "python-xss-template", "python-xxe", "python-open-redirect"));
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
            root.put("schema", "python-engine-baseline/1");
            root.put("scope", "python-sast-worker/109@enumerate+12@pending");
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
