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
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * TODO-187 多语言框架统计基准 runner——Java 框架统计基线（FrameworkTaintBenchmarkRunner）
 * 的跨语言扩展：Node（Express/Koa/Fastify）/ Go（Gin/Echo/Beego）/ C#（ASP.NET Core）
 * 三语言框架维度语料经各自 worker HTTP 契约（analysis-runs + inlineTextArtifacts）逐例
 * 真跑，perFramework/perCategory P/R + golden 门禁。
 *
 * <p>worker 契约与三个既有引擎基准 runner（Node/Go/Csharp EngineBenchmarkRunner）同款，
 * URL 复用同一系统属性（node/go/csharp.benchmark.worker.url，CI/本地零新增配置）；
 * 鉴权新增可选 token 属性（node/go/csharp.benchmark.worker.token——CI 起 worker 不带
 * token，本地栈 worker 带 token 时传入）。PHP 的框架维度评测已由
 * {@code eval/php-sast}（210 例，laravel/thinkphp/vanilla 标注）独立承载，不在本轨道重复。
 * Worker 不在线时由 GateTest 的 Assumptions 显式 SKIPPED（不静默绿）。</p>
 */
public final class MultiLangFrameworkBenchmarkRunner {

    public static final double MAX_DROP = 0.05d;
    static final File CORPUS_ROOT = new File("src/test/resources/benchmark/multilang-frameworks");

    /** 语言轨道描述：URL/token 属性沿用既有 runner 的属性名，CI 传参零新增。 */
    private enum Track {
        NODE("node", "node.benchmark.worker.url", "http://127.0.0.1:18089",
                "node.benchmark.worker.token", "NODE_SAST", "javascript", "code.js", "/worker/v1/analysis-runs"),
        GO("go", "go.benchmark.worker.url", "http://127.0.0.1:18085",
                "go.benchmark.worker.token", "GO_DEEP", "go", "code.go", "/worker/v1/analysis-runs"),
        CSHARP("csharp", "csharp.benchmark.worker.url", "http://127.0.0.1:18088",
                "csharp.benchmark.worker.token", "CSHARP_SAST", "csharp", "code.cs", "/worker/v1/analysis-runs"),
        PYTHON("python", "python.benchmark.worker.url", "http://127.0.0.1:18090",
                "python.benchmark.worker.token", "PYTHON_SAST", "python", "code.py", "/worker/v1/analysis-runs");

        final String dir;
        final String urlProperty;
        final String defaultUrl;
        final String tokenProperty;
        final String engine;
        final String language;
        final String inlinePath;
        final String runsPath;

        Track(String dir, String urlProperty, String defaultUrl, String tokenProperty,
              String engine, String language, String inlinePath, String runsPath) {
            this.dir = dir;
            this.urlProperty = urlProperty;
            this.defaultUrl = defaultUrl;
            this.tokenProperty = tokenProperty;
            this.engine = engine;
            this.language = language;
            this.inlinePath = inlinePath;
            this.runsPath = runsPath;
        }

        static Track of(String name) {
            for (Track t : values()) {
                if (t.dir.equals(name)) {
                    return t;
                }
            }
            throw new IllegalArgumentException("未知语言轨道: " + name);
        }
    }

    private MultiLangFrameworkBenchmarkRunner() {
    }

    static List<String> trackNames() {
        return Arrays.asList("node", "go", "csharp", "python");
    }

    static String workerUrl(Track track) {
        return System.getProperty(track.urlProperty, track.defaultUrl);
    }

    static boolean workerReachable(Track track) {
        try {
            HttpURLConnection conn = (HttpURLConnection) new URL(workerUrl(track)
                    + "/worker/v1/capabilities").openConnection();
            conn.setConnectTimeout(2000);
            conn.setReadTimeout(2000);
            applyToken(track, conn);
            return conn.getResponseCode() == 200;
        } catch (Exception e) {
            return false;
        }
    }

    /** 按轨道名探活（GateTest 接线用）。 */
    public static boolean workerReachable(String trackName) {
        try {
            return workerReachable(Track.of(trackName));
        } catch (Exception e) {
            return false;
        }
    }

    private static void applyToken(Track track, HttpURLConnection conn) {
        String token = System.getProperty(track.tokenProperty, "");
        if (!token.trim().isEmpty()) {
            conn.setRequestProperty("X-Worker-Token", token.trim());
        }
    }

    // ------------------------------------------------------------------
    // manifest 与主流程
    // ------------------------------------------------------------------

    static final class CaseEntry {
        final String name;
        final String framework;
        final String category;
        final String ruleCode;
        final String file;
        final boolean vulnerable;

        CaseEntry(JSONObject obj) {
            this.name = obj.getString("name");
            this.framework = obj.getString("framework");
            this.category = obj.getString("category");
            this.ruleCode = obj.getString("ruleCode");
            this.file = obj.getString("file");
            this.vulnerable = Boolean.TRUE.equals(obj.getBoolean("vulnerable"));
        }
    }

    public static Report run(String trackName) throws Exception {
        Track track = Track.of(trackName);
        File dir = new File(CORPUS_ROOT, track.dir);
        File manifestFile = new File(dir, "manifest.json");
        JSONObject manifest = JSONObject.parseObject(
                new String(Files.readAllBytes(manifestFile.toPath()), StandardCharsets.UTF_8));
        JSONArray cases = manifest.getJSONArray("cases");
        if (cases == null || cases.isEmpty()) {
            throw new IllegalStateException(trackName + " 框架语料 manifest 为空: " + manifestFile);
        }
        Report report = new Report();
        report.track = track.dir;
        report.language = manifest.getString("language");
        report.engine = manifest.getString("engine");
        report.caseCount = cases.size();
        report.manifestSha256 = sha256(manifestFile);
        if (track != Track.GO) {
            // node/csharp/python worker 契约：artifactPath 磁盘目录整目录一次 + findings.file 归因
            //（NodeEngineBenchmarkRunner/CsharpEngineBenchmarkRunner 同模式；容器侧路径经
            // <lang>.benchmark.artifact.path 注入——CI/本地起容器时挂载 repo 到 /repo）
            String artifactPath = System.getProperty(track.dir + ".benchmark.artifact.path",
                    dir.getAbsolutePath());
            Map<String, JSONArray> byCase = analyzeDirectoryArtifact(track, artifactPath);
            for (int i = 0; i < cases.size(); i++) {
                CaseEntry c = new CaseEntry(cases.getJSONObject(i));
                JSONArray findings = byCase.get(c.name);
                boolean detected = hitRule(findings, c.ruleCode);
                score(report, c, detected);
                if (Boolean.getBoolean("framework.benchmark.detail") && detected != c.vulnerable) {
                    System.out.println("[mlfw-detail] " + track.dir.toUpperCase() + " "
                            + (detected ? "FP " : "FN ") + c.name + " (" + c.framework + "/" + c.category + ")");
                }
            }
            return report;
        }
        for (int i = 0; i < cases.size(); i++) {
            CaseEntry c = new CaseEntry(cases.getJSONObject(i));
            File file = new File(dir, c.file);
            String source = new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
            JSONArray findings = analyzeInline(track, c.name, source);
            boolean detected = hitRule(findings, c.ruleCode);
            score(report, c, detected);
            if (Boolean.getBoolean("framework.benchmark.detail") && detected != c.vulnerable) {
                System.out.println("[mlfw-detail] " + track.dir.toUpperCase() + " "
                        + (detected ? "FP " : "FN ") + c.name + " (" + c.framework + "/" + c.category
                        + ") findings=" + ruleCodesOf(findings));
            }
        }
        return report;
    }

    /** node/csharp 整目录分析：单次提交 → findings 按 file 名归因到 case（文件名即用例名）。 */
    private static Map<String, JSONArray> analyzeDirectoryArtifact(Track track, String artifactPath)
            throws Exception {
        JSONObject request = new JSONObject(new LinkedHashMap<String, Object>());
        request.put("analysisRunId", ("bench-" + track.engine + "-mlfw-" + System.nanoTime())
                .replaceAll("[^A-Za-z0-9._-]", "_"));
        request.put("engine", track.engine);
        request.put("language", track.language);
        request.put("profile", "DEEP");
        request.put("artifactPath", artifactPath);
        if (track == Track.NODE) {
            // node worker 规则白名单经 body.ruleCodes 下发（server.js 契约，目录模式同）
            request.put("ruleCodes", nodeBenchRuleCodes());
        }
        if (track == Track.PYTHON) {
            // python worker 规则白名单经 body.ruleCodes 下发（排除模式规则，防 safe 例误触）
            request.put("ruleCodes", pythonBenchRuleCodes());
        }
        JSONObject handle = httpJson(track, "POST", track.runsPath, request);
        String runId = handle != null ? handle.getString("analysisRunId") : null;
        if (runId == null || runId.isEmpty()) {
            throw new IllegalStateException(track.dir + " worker 未返回 analysisRunId");
        }
        long deadline = System.currentTimeMillis() + 300_000L;
        while (System.currentTimeMillis() < deadline) {
            JSONObject status = httpJson(track, "GET", track.runsPath + "/" + runId, null);
            String state = status != null ? status.getString("state") : null;
            if ("COMPLETED".equals(state)) {
                JSONObject result = httpJson(track, "GET", track.runsPath + "/" + runId + "/result", null);
                Map<String, JSONArray> byCase = new java.util.HashMap<String, JSONArray>();
                JSONArray findings = extractFindings(result);
                if (findings != null) {
                    for (int i = 0; i < findings.size(); i++) {
                        JSONObject f = findings.getJSONObject(i);
                        String file = f != null ? f.getString("file") : null;
                        if (file == null) {
                            continue;
                        }
                        String base = file;
                        int slash = Math.max(base.lastIndexOf('/'), base.lastIndexOf('\\'));
                        if (slash >= 0) {
                            base = base.substring(slash + 1);
                        }
                        int dot = base.lastIndexOf('.');
                        String caseName = dot > 0 ? base.substring(0, dot) : base;
                        byCase.computeIfAbsent(caseName, k -> new JSONArray()).add(f);
                    }
                }
                return byCase;
            }
            if ("FAILED".equals(state) || "CANCELLED".equals(state) || "TIMEOUT".equals(state)) {
                throw new IllegalStateException(track.dir + " worker 整目录分析失败: " + state
                        + (status.getString("message") != null ? " " + status.getString("message") : ""));
            }
            Thread.sleep(300);
        }
        throw new IllegalStateException(track.dir + " worker 轮询超时");
    }

    private static void score(Report report, CaseEntry c, boolean detected) {
        countInto(report.overall, c.vulnerable, detected);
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

    /** 命中判定：findings 中存在 case 声明 ruleCode 且判定为 PROVEN/CANDIDATE（无判定字段视为命中级）。 */
    private static boolean hitRule(JSONArray findings, String ruleCode) {
        if (findings == null) {
            return false;
        }
        for (int i = 0; i < findings.size(); i++) {
            JSONObject finding = findings.getJSONObject(i);
            if (finding == null) {
                continue;
            }
            String code = finding.getString("ruleCode");
            if (code == null) {
                code = finding.getString("rule");
            }
            if (!ruleCode.equals(code)) {
                continue;
            }
            String verdict = finding.getString("proofStatus");
            if (verdict == null) {
                verdict = finding.getString("verdict");
            }
            if (verdict == null || "PROVEN".equals(verdict) || "CANDIDATE".equals(verdict)) {
                return true;
            }
        }
        return false;
    }

    private static String ruleCodesOf(JSONArray findings) {
        StringBuilder sb = new StringBuilder("[");
        if (findings != null) {
            for (int i = 0; i < findings.size() && i < 8; i++) {
                JSONObject f = findings.getJSONObject(i);
                if (f != null) {
                    if (sb.length() > 1) {
                        sb.append(", ");
                    }
                    sb.append(f.getString("ruleCode") != null ? f.getString("ruleCode") : "?");
                }
            }
        }
        return sb.append("]").toString();
    }

    // ------------------------------------------------------------------
    // worker HTTP（与三个既有引擎基准 runner 同契约：inline 单文件 → 轮询 → findings）
    // ------------------------------------------------------------------

    private static JSONArray analyzeInline(Track track, String sampleId, String source) throws Exception {
        JSONObject inline = new JSONObject(new LinkedHashMap<String, Object>());
        inline.put("path", track.inlinePath);
        inline.put("content", source);
        JSONArray inlineList = new JSONArray();
        inlineList.add(inline);
        JSONObject options = new JSONObject();
        options.put("timeoutSeconds", 30);
        JSONObject analyzerOptions = new JSONObject();
        analyzerOptions.put("inlineTextArtifacts", inlineList);
        analyzerOptions.put("options", options);
        if (track == Track.GO) {
            analyzerOptions.put("rulePack", goBenchRulePack());
        }
        JSONObject request = new JSONObject(new LinkedHashMap<String, Object>());
        // runId 白名单 [A-Za-z0-9._-]（csharp 等 worker 校验，冒号→下划线——php client 同款契约）
        request.put("analysisRunId", ("bench-" + track.engine + "-" + sampleId + "-" + System.nanoTime())
                .replaceAll("[^A-Za-z0-9._-]", "_"));
        request.put("engine", track.engine);
        request.put("language", track.language);
        request.put("analyzerOptions", analyzerOptions);
        if (track == Track.NODE) {
            // node worker 规则白名单经 body.ruleCodes 下发（server.js 契约）
            request.put("ruleCodes", nodeBenchRuleCodes());
        }
        if (track == Track.PYTHON) {
            request.put("ruleCodes", pythonBenchRuleCodes());
        }
        if (track == Track.CSHARP) {
            request.put("profile", "DEEP");
        }

        JSONObject handle = httpJson(track, "POST", track.runsPath, request);
        String runId = handle != null ? handle.getString("analysisRunId") : null;
        if (runId == null || runId.isEmpty()) {
            throw new IllegalStateException("worker 未返回 analysisRunId: " + sampleId);
        }
        long deadline = System.currentTimeMillis() + 60_000L;
        while (System.currentTimeMillis() < deadline) {
            JSONObject status = httpJson(track, "GET", track.runsPath + "/" + runId, null);
            String state = status != null ? status.getString("state") : null;
            if ("COMPLETED".equals(state)) {
                JSONObject result = httpJson(track, "GET", track.runsPath + "/" + runId + "/result", null);
                JSONArray findings = extractFindings(result);
                return findings != null ? findings : new JSONArray();
            }
            if ("FAILED".equals(state) || "CANCELLED".equals(state) || "TIMEOUT".equals(state)) {
                throw new IllegalStateException("worker 分析失败 " + sampleId + ": " + state
                        + (status.getString("message") != null ? " " + status.getString("message") : ""));
            }
            Thread.sleep(150);
        }
        throw new IllegalStateException("worker 轮询超时: " + sampleId);
    }

    /** findings 兼容抽取：Go 为 result.findings；Node/C# 为 {facts:{findings}}（同构信封）。 */
    private static JSONArray extractFindings(JSONObject result) {
        if (result == null) {
            return null;
        }
        JSONArray findings = result.getJSONArray("findings");
        if (findings != null) {
            return findings;
        }
        JSONObject facts = result.getJSONObject("facts");
        return facts != null ? facts.getJSONArray("findings") : null;
    }

    /** Node 基准规则码白名单（NodeEngineBenchmarkRunner 同款）。 */
    private static JSONArray nodeBenchRuleCodes() {
        return new JSONArray(Arrays.asList(
                "js-sql-injection", "js-command-injection", "js-code-execution", "js-path-traversal",
                "js-ssrf", "js-open-redirect", "js-nosql-injection", "js-unsafe-deserialize",
                "js-template-injection", "js-prototype-pollution"));
    }

    /** Python 基准规则码白名单：污点规则全集（模式规则不入列，防 safe 例意外触发）。 */
    private static JSONArray pythonBenchRuleCodes() {
        return new JSONArray(Arrays.asList(
                "python-sql-injection-raw-execute", "python-sql-injection-sqlalchemy-text",
                "python-command-injection", "python-code-execution", "python-path-traversal",
                "python-pickle-deserialization", "python-yaml-deserialization", "python-ssrf",
                "python-xss-template", "python-xxe", "python-open-redirect"));
    }

    /** Go 基准规则包（GoEngineBenchmarkRunner 同款：8 内建检测器码）。 */
    private static JSONObject goBenchRulePack() {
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
        pack.put("rules", rules);
        return pack;
    }

    private static JSONObject httpJson(Track track, String method, String path, JSONObject body) throws Exception {
        HttpURLConnection conn = (HttpURLConnection) new URL(workerUrl(track) + path).openConnection();
        conn.setRequestMethod(method);
        conn.setConnectTimeout(5000);
        conn.setReadTimeout(30_000);
        applyToken(track, conn);
        if (body != null) {
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            try (OutputStream out = conn.getOutputStream()) {
                out.write(body.toJSONString().getBytes(StandardCharsets.UTF_8));
            }
        }
        int code = conn.getResponseCode();
        InputStream stream = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
        String text = stream != null ? new String(readAll(stream), StandardCharsets.UTF_8) : "";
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

    private static String sha256(File file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest(Files.readAllBytes(file.toPath()));
        StringBuilder sb = new StringBuilder();
        for (byte b : hash) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    // ------------------------------------------------------------------
    // 报告
    // ------------------------------------------------------------------

    public static final class Report {
        public String track;
        public String language;
        public String engine;
        public int caseCount;
        public String manifestSha256;
        public final BenchmarkTaintEngineRunner.Cell overall = new BenchmarkTaintEngineRunner.Cell();
        public final Map<String, BenchmarkTaintEngineRunner.Cell> perCategory =
                new TreeMap<String, BenchmarkTaintEngineRunner.Cell>();
        public final Map<String, BenchmarkTaintEngineRunner.Cell> perFramework =
                new TreeMap<String, BenchmarkTaintEngineRunner.Cell>();

        public String toBaselineJson() {
            Map<String, Object> root = new LinkedHashMap<String, Object>();
            root.put("schema", "multilang-framework-baseline/1");
            root.put("track", track);
            root.put("language", language);
            root.put("engine", engine);
            root.put("manifestSha256", manifestSha256);
            root.put("caseCount", caseCount);
            root.put("overall", overall.toJson());
            Map<String, Object> cats = new LinkedHashMap<String, Object>();
            for (Map.Entry<String, BenchmarkTaintEngineRunner.Cell> e : perCategory.entrySet()) {
                cats.put(e.getKey(), e.getValue().toJson());
            }
            root.put("perCategory", cats);
            Map<String, Object> fws = new LinkedHashMap<String, Object>();
            for (Map.Entry<String, BenchmarkTaintEngineRunner.Cell> e : perFramework.entrySet()) {
                fws.put(e.getKey(), e.getValue().toJson());
            }
            root.put("perFramework", fws);
            return com.alibaba.fastjson2.JSON.toJSONString(root,
                    com.alibaba.fastjson2.JSONWriter.Feature.PrettyFormat);
        }
    }
}
