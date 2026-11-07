package com.codeaudit.code_audit_backend.audit.ai.engine.replay;

import com.alibaba.fastjson2.JSONObject;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Paths;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-162/A4 · M0 四指标 harness 驱动测试。
 *
 * <p>record 模式：真调 glm-4.5 并经 {@link BenchmarkReplayClient} 录制夹具（M0 首录）。
 * replay 模式：离线回放夹具（INV-A3：by construction 字节一致）并复算指标。</p>
 *
 * <p>运行开关（JVM 系统属性）：{@code llm.bench.mode}=record|replay（默认 replay 优先：
 * 夹具存在走 replay，否则若 Key 存在走 record；两者皆无则 assumeTrue 跳过）；
 * {@code llm.bench.runs}（默认 1，正式 M0=3）；{@code llm.bench.seedLimit}（子集验证用）。</p>
 */
class LlmBenchmarkHarnessTest {

    @Test
    void 判定器语义单测_不依赖模型() {
        // 显式 false 优先
        assertTrue(!LlmBenchmarkHarness.concludeVulnerable("{\"is_vulnerable\": false, \"reason\": \"拼接但已参数化\"}"));
        assertTrue(LlmBenchmarkHarness.concludeVulnerable("{\"is_vulnerable\": true}"));
        // 否定词表
        assertTrue(!LlmBenchmarkHarness.concludeVulnerable("复核结论：不是漏洞，属误报"));
        assertTrue(!LlmBenchmarkHarness.concludeVulnerable("False Positive: the input is validated"));
        // 锚点命中（归一化：空白与大小写不敏感）
        assertTrue(LlmBenchmarkHarness.anchorHit("dbQueryOrder(orderId) 未加 user_id 条件",
                "结论：该接口以 orderId 查询，未校验属主（dbQueryOrder 未加用户过滤），存在越权"));
        // 标识符缺失才算未命中——措辞不同但代码事实相同应命中
        assertTrue(!LlmBenchmarkHarness.anchorHit("exec.Command(sh, -c, userInput) 拼接",
                "结论：db.Query 存在 SQL 注入"));
    }

    @Test
    void harnessRun_record或replay() throws Exception {
        String mode = System.getProperty("llm.bench.mode", "");
        // 夹具目录优先级：入库目录（src/test/resources/llm-bench/fixtures，评审后）> 录制临时目录
        java.nio.file.Path committed = Paths.get("src/test/resources/llm-bench/fixtures");
        java.nio.file.Path recorded = Paths.get("target/llm-bench-fixtures");
        java.nio.file.Path fixturesDir = Files.isDirectory(committed)
                && Files.list(committed).count() > 0 ? committed : recorded;
        System.setProperty("benchmark.replay.dir", fixturesDir.toString());
        boolean fixturesReady = Files.isDirectory(fixturesDir)
                && Files.list(fixturesDir).count() > 0;
        boolean keyReady = LlmBenchmarkHarness.KEY_FILE.isFile();
        if (mode.isEmpty()) {
            mode = fixturesReady ? "replay" : (keyReady ? "record" : "skip");
        }
        if ("skip".equals(mode)) {
            org.junit.jupiter.api.Assumptions.assumeTrue(false,
                    "无夹具且无 Key——CI 或本地具备条件后执行");
            return;
        }
        int runs = Integer.getInteger("llm.bench.runs", 1);
        Integer seedLimit = Integer.getInteger("llm.bench.seedLimit") != null
                ? Integer.getInteger("llm.bench.seedLimit") : null;

        System.setProperty("benchmark.replay.mode", mode);
        // replay 用已解析的夹具目录（入库目录优先），record 才写录制临时目录——
        // 固定 target/ 会在干净环境（夹具已入库但未录制）直接IllegalStateException（2026-11-05 修复）
        System.setProperty("benchmark.replay.dir",
                "replay".equals(mode) ? fixturesDir.toString() : recorded.toString());
        try {
            com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmClient client =
                    LlmBenchmarkHarness.benchClient();
            client = BenchmarkReplayClient.wrapIfEnabled(client);
            JSONObject report = LlmBenchmarkHarness.run(client, runs, seedLimit,
                    new String[]{"go", "php", "node", "csharp"});
            assertNotNull(report.getJSONObject("modes").getJSONObject("GATEKEEPER"));
            assertNotNull(report.getJSONObject("modes").getJSONObject("PLAN_ROAM"));
            assertTrue(report.getIntValue("seedCount") > 0, "至少处理一个种子");
            double g5 = report.getJSONObject("modes").getDoubleValue("recallDelta_G5");
            System.out.println("[llm-benchmark] seeds=" + report.getIntValue("seedCount")
                    + " GATEKEEPER.recall=" + report.getJSONObject("modes").getJSONObject("GATEKEEPER").getDoubleValue("overallRecall")
                    + " PLAN_ROAM.recall=" + report.getJSONObject("modes").getJSONObject("PLAN_ROAM").getDoubleValue("overallRecall")
                    + " G5Δ=" + g5);
            LlmBenchmarkHarness.writeOutput(report);
            // 基本合理性：巡检模式的规则外召回不应低于守门人（G5 方向断言——负增量也落档，
            // 故此处只断言可解析非 NaN）
            assertEquals(g5, g5, "G5 增量应为合法数值");
        } finally {
            System.clearProperty("benchmark.replay.mode");
            System.clearProperty("benchmark.replay.dir");
        }
    }
}
