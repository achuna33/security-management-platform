package com.codeaudit.code_audit_backend.analysis.benchmark;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-162 多语言专属基准 · P3：Node 引擎（NODE_SAST worker）golden 门禁。
 *
 * <p>worker 不在线时 {@link Assumptions#assumeTrue} 显式 SKIPPED（本地默认跳过、
 * CI multi-lang 轨道起容器后真跑——不静默绿）。预测表见
 * docs/多语言引擎基准设计.md §8（冻结于实施前）。
 */
class NodeEngineBenchmarkGateTest {

    private static File goldenFile() {
        return new File("src/test/resources/benchmark/node/engine-baseline.json");
    }

    @Test
    void baselineGeneratorProducesReport() throws Exception {
        Assumptions.assumeTrue(NodeEngineBenchmarkRunner.workerReachable(),
                "NODE_SAST worker 不在线（" + NodeEngineBenchmarkRunner.workerUrl() + "）——CI 多语言轨道起容器后真跑");
        NodeEngineBenchmarkRunner.Report report = NodeEngineBenchmarkRunner.run();
        System.out.println("[node-engine-baseline] samples=" + report.sampleCount
                + " tp/fp/fn/tn=" + report.overall.tp + "/" + report.overall.fp
                + "/" + report.overall.fn + "/" + report.overall.tn
                + " verdicts=" + report.verdictCounts);
        System.out.println("[node-engine-baseline] fp=" + report.fpSamples + " fn=" + report.fnSamples);
        System.out.println("[node-engine-baseline] pending(targets)=" + report.pendingSampleCount
                + " fp=" + report.pendingFpSamples);
        File out = new File("target/node-engine-baseline.json");
        try (PrintWriter writer = new PrintWriter(out, StandardCharsets.UTF_8.name())) {
            writer.write(report.toBaselineJson());
        }
        // 非平凡：漏洞类目必须有检出（worker 活着且在干活）
        assertTrue(report.overall.tp > 0, "Node 引擎基准 tp=0——worker 空转或契约不匹配");
        // TODO-202 靶点在场性：暂缓形态语料不得被误删/误入主指标（解冻批依赖其在场）
        assertTrue(report.pendingSampleCount > 0 && !report.pendingCategories.isEmpty(),
                "pending 靶点缺失——TODO-202 语料包被移除或 countsTowardMetrics 标记漂移");
        assertTrue(report.sampleCount == 58,
                "主指标样本数漂移: " + report.sampleCount + " ≠ 58（pending 应走 pendingSampleCount）");
    }

    @Test
    void goldenBaselineMatchesCurrentRun() throws Exception {
        Assumptions.assumeTrue(NodeEngineBenchmarkRunner.workerReachable(),
                "NODE_SAST worker 不在线——golden 比对跳过（CI 轨道执行）");
        File golden = goldenFile();
        Assumptions.assumeTrue(golden.exists(),
                "golden 未入库——先跑 baselineGeneratorProducesReport 并人工评审后拷贝（流程同 Java baseline）");
        com.alibaba.fastjson2.JSONObject baseline = com.alibaba.fastjson2.JSONObject.parseObject(
                new String(Files.readAllBytes(golden.toPath()), StandardCharsets.UTF_8));
        NodeEngineBenchmarkRunner.Report report = NodeEngineBenchmarkRunner.run();
        com.alibaba.fastjson2.JSONObject baseOverall = baseline.getJSONObject("overall");
        double baseP = baseOverall.getDoubleValue("precision");
        double baseR = baseOverall.getDoubleValue("recall");
        String detail = report.fpSamples + " | fn=" + report.fnSamples;
        assertTrue(report.overall.precision() + 1e-9 >= baseP - NodeEngineBenchmarkRunner.MAX_DROP,
                "Node 引擎 precision 回退超阈值: " + report.overall.precision() + " < " + baseP + " -0.05\n" + detail);
        assertTrue(report.overall.recall() + 1e-9 >= baseR - NodeEngineBenchmarkRunner.MAX_DROP,
                "Node 引擎 recall 回退超阈值: " + report.overall.recall() + " < " + baseR + " -0.05\n" + detail);
    }
}
