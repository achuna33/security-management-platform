package com.codeaudit.code_audit_backend.analysis.benchmark;

import org.junit.jupiter.api.Test;

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-185 Java 多框架统计基准门禁（OWASP golden 门禁的框架维度扩展）。
 * <ul>
 *   <li>基线生成口：跑 55 例产出双口径 baseline JSON（落 target/ 供评审入库；
 *       golden 已入库 java-frameworks-stat/baseline.json，确定性执行字节级一致）；</li>
 *   <li>回归门：双口径 overall precision/recall 低于基线 − MAX_DROP(0.05) 即红；
 *       perFramework 维度基线有检出的框架当前检出不得归零（框架识别活性——
 *       本基准独特防退化面：某框架入口识别整体失效必须红）；manifest 哈希防语料漂移。</li>
 * </ul>
 * 口径声明见 {@link FrameworkTaintBenchmarkRunner}（Struts 跨方法/JSP 解析为已知
 * 边界，行级口径补位；deser 无参接收者污点单方法核结构性不覆盖）。
 */
class FrameworkStatBaselineGateTest {

    @Test
    void baselineGeneratorProducesDeterministicJson() throws Exception {
        FrameworkTaintBenchmarkRunner.Report report = FrameworkTaintBenchmarkRunner.run();
        String json = report.toBaselineJson();
        assertTrue(json.contains("framework-stat-baseline/1"), "schema 版本标记缺失");
        assertTrue(json.contains(report.manifestSha256), "manifest 哈希入 golden（语料漂移可检测）");
        File out = new File("target/framework-stat-baseline.json");
        try (PrintWriter writer = new PrintWriter(out, StandardCharsets.UTF_8.name())) {
            writer.write(json);
        }
        // 双口径非平凡：各有真阳性；框架维度 ≥10（11 维度声明）
        assertTrue(report.taint.overall.tp > 0, "污点核口径应检出真阳性");
        assertTrue(report.line.overall.tp > 0, "行级口径应检出真阳性");
        assertTrue(report.taint.perFramework.size() >= 10,
                "框架维度不足: " + report.taint.perFramework.size());
        int frameworksDetected = 0;
        for (BenchmarkTaintEngineRunner.Cell cell : report.taint.perFramework.values()) {
            if (cell.tp + cell.fp > 0) {
                frameworksDetected++;
            }
        }
        assertTrue(frameworksDetected >= 5, "污点核口径应覆盖 ≥5 个框架维度（当前 " + frameworksDetected + "）");
    }

    @Test
    void goldenBaselineMatchesCurrentRun() throws Exception {
        File golden = FrameworkTaintBenchmarkRunner.GOLDEN_FILE;
        assertTrue(golden.exists(),
                "golden baseline.json 未入库——先跑 baselineGeneratorProducesDeterministicJson 并评审后拷贝");
        com.alibaba.fastjson2.JSONObject baseline = com.alibaba.fastjson2.JSONObject.parseObject(
                new String(java.nio.file.Files.readAllBytes(golden.toPath()), StandardCharsets.UTF_8));

        FrameworkTaintBenchmarkRunner.Report report = FrameworkTaintBenchmarkRunner.run();
        assertEquals(baseline.getString("manifestSha256"), report.manifestSha256,
                "框架语料 manifest 哈希与 golden 不一致——语料已变，须重生成 baseline.json 并评审");

        assertMetricNoDrop(baseline.getJSONObject("taint"), report.taint, "污点核口径");
        assertMetricNoDrop(baseline.getJSONObject("line"), report.line, "行级口径");

        // 框架识别活性：任一口径基线有检出的框架，当前检出不得归零
        assertFrameworkLiveness(baseline.getJSONObject("taint"), report.taint, "污点核口径");
        assertFrameworkLiveness(baseline.getJSONObject("line"), report.line, "行级口径");
    }

    private void assertMetricNoDrop(com.alibaba.fastjson2.JSONObject baselineTree,
                                    FrameworkTaintBenchmarkRunner.MetricTree current, String label) {
        com.alibaba.fastjson2.JSONObject base = baselineTree.getJSONObject("overall");
        assertNotNull(base, label + " baseline 缺 overall");
        double baseP = base.getDoubleValue("precision");
        double baseR = base.getDoubleValue("recall");
        assertTrue(current.overall.precision() + 1e-9 >= baseP - BenchmarkTaintEngineRunner.MAX_DROP,
                label + " precision 回退超阈值: " + current.overall.precision() + " < " + baseP + " -0.05");
        assertTrue(current.overall.recall() + 1e-9 >= baseR - BenchmarkTaintEngineRunner.MAX_DROP,
                label + " recall 回退超阈值: " + current.overall.recall() + " < " + baseR + " -0.05");
    }

    private void assertFrameworkLiveness(com.alibaba.fastjson2.JSONObject baselineTree,
                                         FrameworkTaintBenchmarkRunner.MetricTree current, String label) {
        com.alibaba.fastjson2.JSONObject baseFws = baselineTree.getJSONObject("perFramework");
        assertNotNull(baseFws, label + " baseline 缺 perFramework");
        for (java.util.Map.Entry<String, Object> e : baseFws.entrySet()) {
            com.alibaba.fastjson2.JSONObject baseFw = (com.alibaba.fastjson2.JSONObject) e.getValue();
            int baseDetections = baseFw.getIntValue("tp") + baseFw.getIntValue("fp");
            if (baseDetections == 0) {
                continue;
            }
            BenchmarkTaintEngineRunner.Cell currentCell = current.perFramework.get(e.getKey());
            assertNotNull(currentCell, label + " 框架维度缺失: " + e.getKey());
            int currentDetections = currentCell.tp + currentCell.fp;
            assertTrue(currentDetections > 0,
                    label + " 框架 " + e.getKey() + " 识别失效（基线检出 " + baseDetections + "、当前归零）");
        }
    }
}
