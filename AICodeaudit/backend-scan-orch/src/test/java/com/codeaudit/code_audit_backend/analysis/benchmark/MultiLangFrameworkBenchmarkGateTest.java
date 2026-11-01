package com.codeaudit.code_audit_backend.analysis.benchmark;

import org.junit.jupiter.api.Test;

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-187 多语言框架统计基准门禁（Node/Go/C# 三轨道，与既有引擎基准 Gate 同纪律）。
 * <ul>
 *   <li>生成口：逐语言跑语料产出 baseline JSON（落 target/ 供评审入库；golden 已入库
 *       multilang-frameworks/&lt;lang&gt;/baseline.json，确定性执行字节级一致）；</li>
 *   <li>回归门：manifest 哈希防漂移 + overall P/R 阈值 −0.05 + perFramework 活性
 *       （框架识别整体归零必红）；worker 不在线 Assumptions 显式 SKIPPED（不静默绿）。</li>
 * </ul>
 */
class MultiLangFrameworkBenchmarkGateTest {

    private static File goldenFile(String track) {
        return new File(new File(MultiLangFrameworkBenchmarkRunner.CORPUS_ROOT, track), "baseline.json");
    }

    private void runTrack(String track) throws Exception {
        MultiLangFrameworkBenchmarkRunner.Report report = MultiLangFrameworkBenchmarkRunner.run(track);
        String json = report.toBaselineJson();
        assertTrue(json.contains("multilang-framework-baseline/1"), "schema 版本标记缺失");
        File out = new File("target/multilang-framework-" + track + "-baseline.json");
        out.getParentFile().mkdirs();
        try (PrintWriter writer = new PrintWriter(out, StandardCharsets.UTF_8.name())) {
            writer.write(json);
        }
        System.out.println("[mlfw-bench] " + track + " cases=" + report.caseCount
                + " P=" + report.overall.precision() + " R=" + report.overall.recall()
                + " perFramework=" + report.perFramework.keySet());
        assertTrue(report.caseCount >= 8, track + " 用例数异常: " + report.caseCount);
        assertTrue(!report.perFramework.isEmpty(), track + " 框架维度缺失");

        File golden = goldenFile(track);
        org.junit.jupiter.api.Assumptions.assumeTrue(golden.exists(),
                track + " golden 未入库（先跑本测试评审 target 产物后拷贝）——首录会话");
        com.alibaba.fastjson2.JSONObject baseline = com.alibaba.fastjson2.JSONObject.parseObject(
                new String(java.nio.file.Files.readAllBytes(golden.toPath()), StandardCharsets.UTF_8));
        assertEquals(baseline.getString("manifestSha256"), report.manifestSha256,
                track + " 语料 manifest 哈希与 golden 不一致——须重生成 baseline.json 并评审");
        com.alibaba.fastjson2.JSONObject baseOverall = baseline.getJSONObject("overall");
        assertNotNull(baseOverall, track + " baseline 缺 overall");
        assertTrue(report.overall.precision() + 1e-9
                        >= baseOverall.getDoubleValue("precision") - MultiLangFrameworkBenchmarkRunner.MAX_DROP,
                track + " precision 回退超阈值");
        assertTrue(report.overall.recall() + 1e-9
                        >= baseOverall.getDoubleValue("recall") - MultiLangFrameworkBenchmarkRunner.MAX_DROP,
                track + " recall 回退超阈值");
        com.alibaba.fastjson2.JSONObject baseFws = baseline.getJSONObject("perFramework");
        if (baseFws != null) {
            for (java.util.Map.Entry<String, Object> e : baseFws.entrySet()) {
                com.alibaba.fastjson2.JSONObject baseFw = (com.alibaba.fastjson2.JSONObject) e.getValue();
                int baseDetections = baseFw.getIntValue("tp") + baseFw.getIntValue("fp");
                if (baseDetections == 0) {
                    continue;
                }
                BenchmarkTaintEngineRunner.Cell current = report.perFramework.get(e.getKey());
                assertNotNull(current, track + " 框架维度缺失: " + e.getKey());
                assertTrue(current.tp + current.fp > 0,
                        track + " 框架 " + e.getKey() + " 识别失效（基线有检出、当前归零）");
            }
        }
    }

    @Test
    void nodeTrack() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(
                MultiLangFrameworkBenchmarkRunner.workerReachable("node"),
                "node worker 不在线——SKIPPED");
        runTrack("node");
    }

    @Test
    void goTrack() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(
                MultiLangFrameworkBenchmarkRunner.workerReachable("go"),
                "go worker 不在线——SKIPPED");
        runTrack("go");
    }

    @Test
    void csharpTrack() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(
                MultiLangFrameworkBenchmarkRunner.workerReachable("csharp"),
                "csharp worker 不在线——SKIPPED");
        runTrack("csharp");
    }

    @Test
    void pythonTrack() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(
                MultiLangFrameworkBenchmarkRunner.workerReachable("python"),
                "python worker 不在线——SKIPPED");
        runTrack("python");
    }
}
