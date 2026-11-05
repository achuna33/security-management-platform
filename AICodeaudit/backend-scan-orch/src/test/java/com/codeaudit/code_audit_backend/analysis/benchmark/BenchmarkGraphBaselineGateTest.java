package com.codeaudit.code_audit_backend.analysis.benchmark;

import org.junit.jupiter.api.Test;

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-162/A4 · PR-B'：图引擎（单方法污点核）口径基线门禁。
 * <ul>
 *   <li>基线生成口：跑 198 例产出 baseline JSON（落 target/ 供人工评审入库；golden 已入库
 *       src/test/resources/benchmark/baseline.json，确定性执行同输入字节级一致）；</li>
 *   <li>回归门：当前指标对比 golden——overall precision/recall 低于基线 − MAX_DROP(0.05) 即红；
 *       建模类目（有 sink 模型的六类）检出数不得归零（检测器活性）；按 category 输出回退明细。</li>
 * </ul>
 * 口径声明见 {@link BenchmarkTaintEngineRunner}（浅链基准：precision 可信度高于 recall 覆盖度；
 * 六个 API 误用类目无 sink 模型按 recall=0 如实计）。
 */
class BenchmarkGraphBaselineGateTest {

    private static File goldenFile() {
        return new File("src/test/resources/benchmark/baseline.json");
    }

    @Test
    void baselineGeneratorProducesDeterministicJson() throws Exception {
        BenchmarkTaintEngineRunner.Report report = BenchmarkTaintEngineRunner.run();
        String json = report.toBaselineJson();
        assertTrue(json.contains("benchmark-baseline/1"), "schema 版本标记缺失");
        assertTrue(json.contains(report.manifestSha256), "manifest 哈希入 golden（语料漂移可检测）");
        // 落 target/ 供人工评审/再生成（golden 更新流程：跑本测试 → 拷贝 target 文件入 resources）
        File out = new File("target/benchmark-baseline.json");
        try (PrintWriter writer = new PrintWriter(out, StandardCharsets.UTF_8.name())) {
            writer.write(json);
        }
        // 第四轮归因基建：逐例判定明细（不入 golden，仅供 fp/fn 人工归因）
        File verdictsOut = new File("target/benchmark-case-verdicts.json");
        try (PrintWriter writer = new PrintWriter(verdictsOut, StandardCharsets.UTF_8.name())) {
            writer.write(report.toCaseVerdictsJson());
        }
        // 检测器非平凡：总体应有真阳性且建模类目有命中
        assertTrue(report.overall.tp > 0, "污点核应检出真阳性（tp=0 说明检测器失效）");
        int modeledDetections = 0;
        for (String cat : new String[]{"sqli", "cmdi", "pathtraver", "xss", "ldapi", "xpathi"}) {
            BenchmarkTaintEngineRunner.Cell cell = report.perCategory.get(cat);
            if (cell != null) {
                modeledDetections += cell.tp + cell.fp;
            }
        }
        assertTrue(modeledDetections > 0, "建模类目应有检出");
    }

    @Test
    void goldenBaselineMatchesCurrentRun() throws Exception {
        File golden = goldenFile();
        assertTrue(golden.exists(), "golden baseline.json 未入库——先跑 baselineGeneratorProducesDeterministicJson 并人工评审后拷贝");
        com.alibaba.fastjson2.JSONObject baseline =
                com.alibaba.fastjson2.JSONObject.parseObject(
                        new String(java.nio.file.Files.readAllBytes(golden.toPath()), StandardCharsets.UTF_8));

        BenchmarkTaintEngineRunner.Report report = BenchmarkTaintEngineRunner.run();
        // 语料漂移检测：manifest 哈希不一致即语料变了，golden 必须再生成
        assertEquals(baseline.getString("manifestSha256"), report.manifestSha256,
                "样本清单哈希与 golden 不一致——语料已变，须重生成 baseline.json 并评审");

        com.alibaba.fastjson2.JSONObject baselineOverall = baseline.getJSONObject("overall");
        double baseP = baselineOverall.getDoubleValue("precision");
        double baseR = baselineOverall.getDoubleValue("recall");
        String detail = report.regressionDetail(baseline.getJSONObject("perCategory"));
        assertTrue(report.overall.precision() + 1e-9 >= baseP - BenchmarkTaintEngineRunner.MAX_DROP,
                "图引擎口径 precision 回退超阈值: " + report.overall.precision() + " < " + baseP + " -0.05\n" + detail);
        assertTrue(report.overall.recall() + 1e-9 >= baseR - BenchmarkTaintEngineRunner.MAX_DROP,
                "图引擎口径 recall 回退超阈值: " + report.overall.recall() + " < " + baseR + " -0.05\n" + detail);

        // 建模类目活性：六类里任一有基线检出的类目，当前检出数不得归零
        com.alibaba.fastjson2.JSONObject baselineCats = baseline.getJSONObject("perCategory");
        for (String cat : new String[]{"sqli", "cmdi", "pathtraver", "xss", "ldapi", "xpathi"}) {
            com.alibaba.fastjson2.JSONObject baseCat = baselineCats.getJSONObject(cat);
            BenchmarkTaintEngineRunner.Cell current = report.perCategory.get(cat);
            assertNotNull(current, "类目缺失: " + cat);
            int baseDetections = baseCat.getIntValue("tp") + baseCat.getIntValue("fp");
            int currentDetections = current.tp + current.fp;
            assertTrue(baseDetections == 0 || currentDetections > 0,
                    "类目 " + cat + " 检测器失效（基线有检出、当前归零）\n" + detail);
        }
    }
}
