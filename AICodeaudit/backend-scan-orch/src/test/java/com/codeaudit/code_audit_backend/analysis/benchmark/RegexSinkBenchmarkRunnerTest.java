package com.codeaudit.code_audit_backend.analysis.benchmark;

import org.junit.jupiter.api.Test;

import java.io.File;
import java.io.FilenameFilter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-076 基线 PR-B(regex 口径切片):分层抽样 198 例上的 regex-Sink 检测
 * precision/recall 计算。口径声明(见《benchmark-precision-recall-基线实施方案.md》):
 * 这是「regex Sink 能力」的量化基线——类目→典型 sink 正则的直接匹配,
 * 不代表图引擎口径;数值仅断言非平凡(检测器确实工作),golden 阈值待图引擎
 * Runner 落地后经人工评审入库。
 */
class RegexSinkBenchmarkRunnerTest {

    /** 类目 → (sink 正则, 污点入口形态)。污点判定:request.getParameter 等 Web 入参被 sink 消费。 */
    private static final Map<String, Pattern> SINK_PATTERNS = new HashMap<String, Pattern>();

    static {
        SINK_PATTERNS.put("sqli", Pattern.compile(
                "prepareStatement\\s*\\(|createStatement\\s*\\(|executeQuery\\s*\\(|executeUpdate\\s*\\(|execute\\s*\\("));
        SINK_PATTERNS.put("cmdi", Pattern.compile(
                "Runtime\\.getRuntime\\(\\)\\.exec\\s*\\(|new\\s+ProcessBuilder\\s*\\("));
        SINK_PATTERNS.put("pathtraver", Pattern.compile(
                "new\\s+File\\s*\\(|new\\s+FileInputStream\\s*\\(|new\\s+FileReader\\s*\\(|Files\\.(?:readAllBytes|newInputStream|copy)\\s*\\("));
        SINK_PATTERNS.put("xss", Pattern.compile(
                "response\\.getWriter\\(\\)|println\\s*\\(|print\\s*\\("));
        SINK_PATTERNS.put("ldapi", Pattern.compile(
                "DirContext|SearchControls|\\.search\\s*\\("));
        SINK_PATTERNS.put("xpathi", Pattern.compile(
                "XPath\\s*\\(|XPathFactory|evaluate\\s*\\("));
        // crypto/hash/weakrand/securecookie/trustbound 的「sink」是 API 误用形态,
        // regex 口径不含其检测器(返回空命中,recall 记 0——真实反映 regex 能力上限)
    }

    private static final Pattern WEB_SOURCE = Pattern.compile(
            "request\\.getParameter\\s*\\(|request\\.getHeader\\s*\\(|request\\.getCookies\\s*\\(|request\\.getQueryString\\s*\\(");

    /** 检测口径:类目 sink 正则命中 且 存在 Web 污点入口(与标注类目对应的单类目检测)。 */
    static boolean detected(String category, String source) {
        Pattern sink = SINK_PATTERNS.get(category);
        if (sink == null) {
            return false;
        }
        Matcher s = sink.matcher(source);
        Matcher t = WEB_SOURCE.matcher(source);
        return s.find() && t.find();
    }

    private static File casesDir() {
        return new File("src/test/resources/benchmark/cases");
    }

    private static List<BenchmarkExpectedResults.Entry> manifestEntries() throws Exception {
        String json = new String(Files.readAllBytes(
                new File("src/test/resources/benchmark/sample-manifest.json").toPath()),
                StandardCharsets.UTF_8);
        List<BenchmarkExpectedResults.Entry> entries = new ArrayList<>();
        Matcher m = Pattern.compile(
                "\"name\"\\s*:\\s*\"(BenchmarkTest\\d+)\".*?\"category\"\\s*:\\s*\"(\\w+)\".*?\"realVulnerability\"\\s*:\\s*(true|false)",
                Pattern.DOTALL).matcher(json);
        while (m.find()) {
            entries.add(new BenchmarkExpectedResults.Entry(
                    m.group(1), m.group(2), Boolean.parseBoolean(m.group(3)), 0));
        }
        return entries;
    }

    @Test
    void sampleManifestIsStratified198() throws Exception {
        List<BenchmarkExpectedResults.Entry> entries = manifestEntries();
        assertEquals(198, entries.size(), "分层抽样 198 例(seed=42 固定可复现)");
        File[] files = casesDir().listFiles(new FilenameFilter() {
            @Override
            public boolean accept(File dir, String name) {
                return name.endsWith(".java");
            }
        });
        assertEquals(entries.size(), files.length, "manifest 与用例文件一一对应");
        long trues = entries.stream().filter(e -> e.realVulnerability).count();
        assertTrue(trues > 80 && trues < 130, "真假比例大致均衡(实际 " + trues + ")");
    }

    @Test
    void regexSinkBaselineProducesNonTrivialMetrics() throws Exception {
        List<BenchmarkExpectedResults.Entry> entries = manifestEntries();
        int tp = 0, fp = 0, fn = 0;
        Map<String, int[]> perCategory = new HashMap<String, int[]>();
        for (BenchmarkExpectedResults.Entry e : entries) {
            File f = new File(casesDir(), e.testName + ".java");
            String source = new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
            boolean detected = detected(e.category, source);
            int[] cell = perCategory.computeIfAbsent(e.category, k -> new int[3]);
            if (detected && e.realVulnerability) { tp++; cell[0]++; }
            else if (detected) { fp++; cell[1]++; }
            else if (e.realVulnerability) { fn++; cell[2]++; }
        }
        double precision = tp + fp == 0 ? 0 : (double) tp / (tp + fp);
        double recall = tp + fn == 0 ? 0 : (double) tp / (tp + fn);
        // 断言检测器非平凡工作:regex 口径对可检测类目(sqli/cmdi/pathtraver/xss)应命中相当比例
        int[] sqli = perCategory.get("sqli");
        assertTrue(sqli != null && sqli[0] + sqli[1] > 0, "sqli 类目应有 regex 命中");
        System.out.println("[regex-baseline] precision=" + String.format("%.3f", precision)
                + " recall=" + String.format("%.3f", recall) + " tp=" + tp + " fp=" + fp + " fn=" + fn);
        for (Map.Entry<String, int[]> c : perCategory.entrySet()) {
            System.out.println("[regex-baseline] " + c.getKey() + " tp/fp/fn=" + Arrays.toString(c.getValue()));
        }
        // 基线快照(2026-10-19,198 例/seed=42):regex 口径 precision≈0.42,recall≈0.13
        // ——这就是审计报告'regex Sink 能力上限'的量化锚点;图引擎 Runner 落地后
        // 与此对照即得能力增量。断言取基线值下浮容差(防检测器整体失效,不锁上限)。
        assertTrue(precision > 0.3, "precision 不得显著低于基线 0.42: " + precision);
        assertTrue(recall > 0.1, "recall 不得显著低于基线 0.13: " + recall);
    }
}
