package com.codeaudit.code_audit_backend.analysis.benchmark;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-201 Python 专属引擎基准 · golden 门禁。
 *
 * <p>worker 不在线时 {@link Assumptions#assumeTrue} 显式 SKIPPED（本地默认跳过、
 * CI multi-lang 轨道起容器后真跑——不静默绿）。语料 109 例（9 类目 × 7 源形态矩阵——2026-11-07 P2 批新增 fra 异步源形态
 [await request.body()] 守护 TODO-207/Y1 expr_Await 修复；12 pending 靶点另计）；
 * 首跑对账：主批 tp79/0/0/18 → P2 批后 tp91/0/0/18（fra 12 例全检出）零偏差——见方案 §3.1/§4.5。
 */
class PythonEngineBenchmarkGateTest {

    private static File goldenFile() {
        return new File("src/test/resources/benchmark/python/engine-baseline.json");
    }

    @Test
    void baselineGeneratorProducesReport() throws Exception {
        Assumptions.assumeTrue(PythonEngineBenchmarkRunner.workerReachable(),
                "PYTHON_SAST worker 不在线（" + PythonEngineBenchmarkRunner.workerUrl() + "）——CI 多语言轨道起容器后真跑");
        PythonEngineBenchmarkRunner.Report report = PythonEngineBenchmarkRunner.run();
        System.out.println("[python-engine-baseline] samples=" + report.sampleCount
                + " tp/fp/fn/tn=" + report.overall.tp + "/" + report.overall.fp
                + "/" + report.overall.fn + "/" + report.overall.tn
                + " verdicts=" + report.verdictCounts);
        System.out.println("[python-engine-baseline] fp=" + report.fpSamples + " fn=" + report.fnSamples);
        System.out.println("[python-engine-baseline] pending(targets)=" + report.pendingSampleCount
                + " cats=" + report.pendingCategories
                + " fp=" + report.pendingFpSamples);
        File out = new File("target/python-engine-baseline.json");
        try (PrintWriter writer = new PrintWriter(out, StandardCharsets.UTF_8.name())) {
            writer.write(report.toBaselineJson());
        }
        // 非平凡：漏洞类目必须有检出（worker 活着且在干活）
        assertTrue(report.overall.tp > 0, "Python 引擎基准 tp=0——worker 空转或契约不匹配");
        // TODO-202 靶点在场性：暂缓形态语料不得被误删/误入主指标（解冻批依赖其在场）
        assertTrue(report.pendingSampleCount > 0 && !report.pendingCategories.isEmpty(),
                "pending 靶点缺失——TODO-202 语料包被移除或 countsTowardMetrics 标记漂移");
        assertTrue(report.sampleCount == 109,
                "主指标样本数漂移: " + report.sampleCount + " ≠ 109（pending 应走 pendingSampleCount）");
    }

    @Test
    void goldenBaselineMatchesCurrentRun() throws Exception {
        Assumptions.assumeTrue(PythonEngineBenchmarkRunner.workerReachable(),
                "PYTHON_SAST worker 不在线——golden 比对跳过（CI 轨道执行）");
        File golden = goldenFile();
        Assumptions.assumeTrue(golden.exists(),
                "golden 未入库——先跑 baselineGeneratorProducesReport 并人工评审后拷贝（流程同 Java baseline）");
        com.alibaba.fastjson2.JSONObject baseline = com.alibaba.fastjson2.JSONObject.parseObject(
                new String(Files.readAllBytes(golden.toPath()), StandardCharsets.UTF_8));
        PythonEngineBenchmarkRunner.Report report = PythonEngineBenchmarkRunner.run();
        com.alibaba.fastjson2.JSONObject baseOverall = baseline.getJSONObject("overall");
        double baseP = baseOverall.getDoubleValue("precision");
        double baseR = baseOverall.getDoubleValue("recall");
        String detail = report.fpSamples + " | fn=" + report.fnSamples;
        assertTrue(report.overall.precision() + 1e-9 >= baseP - PythonEngineBenchmarkRunner.MAX_DROP,
                "Python 引擎 precision 回退超阈值: " + report.overall.precision() + " < " + baseP + " -0.05\n" + detail);
        assertTrue(report.overall.recall() + 1e-9 >= baseR - PythonEngineBenchmarkRunner.MAX_DROP,
                "Python 引擎 recall 回退超阈值: " + report.overall.recall() + " < " + baseR + " -0.05\n" + detail);
    }
}
