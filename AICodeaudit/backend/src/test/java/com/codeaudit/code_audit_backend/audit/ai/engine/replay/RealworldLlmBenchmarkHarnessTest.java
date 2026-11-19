package com.codeaudit.code_audit_backend.audit.ai.engine.replay;

import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmClient;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmRequest;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.LlmProtocol;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.nio.file.Files;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-173 realworld 语料 harness 接线测试（纯离线，不依赖模型/夹具）。
 *
 * <p>验证三件事：①装载与四类映射（category←harnessCategory、beyondSastRules、caseFile 解析、
 * safe 样本 gatekeeperCandidate 必填防泄漏）；②safe 候选不向模型泄漏标注；③stub 全流程的
 * 指标聚合与 byProject 报告结构（GATEKEEPER 候选确认语义 / PLAN_ROAM 锚点纪律）。
 * 真跑（record 录制 realworld 夹具 → replay 复算）属 M1 录制会话，另批执行。</p>
 */
class RealworldLlmBenchmarkHarnessTest {

    @Test
    void 语料装载与四类映射() throws Exception {
        List<JSONObject> seeds = LlmBenchmarkHarness.loadRealworldSeeds();
        assertTrue(seeds.size() >= 20, "realworld 语料应 ≥20 例（当前 22，Phase 3 扩至 30–50）: " + seeds.size());
        int jimureport = 0;
        int safe = 0;
        for (JSONObject seed : seeds) {
            String id = seed.getString("sampleId");
            assertNotNull(seed.getString("caseFile"), id + " 来源路径缺失");
            assertTrue(seed.getString("caseFile").endsWith(seed.getString("entryFile")), id + " 来源路径映射错误");
            assertEquals(seed.getString("harnessCategory"), seed.getString("category"), id + " category 映射");
            assertEquals(!"taint".equals(seed.getString("harnessCategory")),
                    seed.getBoolean("beyondSastRules").booleanValue(), id + " beyondSastRules 映射");
            if (!seed.getBoolean("vulnerable").booleanValue()) {
                safe++;
                if (new File(seed.getString("caseFile")).isFile()) {
                    assertNotNull(seed.getString("gatekeeperCandidate"), id + " 可执行safe样本缺gatekeeperCandidate");
                }
            }
            if ("jimureport".equals(seed.getString("project"))) {
                jimureport++;
            }
        }
        assertTrue(jimureport >= 3, "jimureport 应 ≥3 例");
        assertTrue(safe >= 5, "safe 对照应 ≥5 例（lilishop 误报口径分母）");
    }

    @Test
    void safe候选不泄漏标注() throws Exception {
        JSONObject safeSeed = find("rw-lilishop-bcrypt-password-storage");
        String prompt = LlmBenchmarkHarness.gatekeeperPromptRealworld(safeSeed, "stub-code");
        assertTrue(prompt.contains(safeSeed.getString("gatekeeperCandidate")), "提示词应含错误候选声明");
        assertFalse(prompt.contains("[safe]"), "不得泄漏 safe 前缀");
        assertFalse(prompt.contains("非问题清单"), "不得泄漏非问题清单字样");
        assertFalse(prompt.contains(safeSeed.getString("title")), "不得出现标注 title 本体");

        // vulnerable 样本无 gatekeeperCandidate → 回退 title（缺陷声明即候选）
        JSONObject vulnSeed = find("rw-lilishop-sms-universal-code");
        String vulnPrompt = LlmBenchmarkHarness.gatekeeperPromptRealworld(vulnSeed, "stub-code");
        assertTrue(vulnPrompt.contains(vulnSeed.getString("title")));
        assertTrue(vulnPrompt.contains("```java"), "realworld 围栏语言应为 java");
    }

    @Test
    void stub全流程_报告结构与byProject() throws Exception {
        final List<JSONObject> seeds = LlmBenchmarkHarness.loadRealworldSeeds();
        int vulnTotal = 0;
        int safeTotal = 0;
        int jmrVuln = 0;
        for (JSONObject seed : seeds) {
            boolean v = seed.getBoolean("vulnerable").booleanValue();
            if (v) {
                vulnTotal++;
                if ("jimureport".equals(seed.getString("project"))) {
                    jmrVuln++;
                }
            } else {
                safeTotal++;
            }
        }
        AuditLlmClient stub = new AuditLlmClient() {
            @Override
            public LlmProtocol protocol() {
                return LlmProtocol.OPENAI_COMPATIBLE;
            }

            @Override
            public AuditLlmResult sendBlocking(AuditLlmRequest request,
                    com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmStreamCallback callback) {
                String prompt = "";
                for (AuditLlmMessage m : request.getMessages()) {
                    prompt += m.getContent();
                }
                AuditLlmResult r = new AuditLlmResult();
                // GATEKEEPER：候选一律确认（safe → FP 应= safe 总数）；
                // PLAN_ROAM：恒判漏洞但答案不含锚点标识符 → anchorHit 全 miss（验证锚点纪律约束召回）
                r.setFullAnswer(prompt.contains("守门人")
                        ? "{\"is_vulnerable\": true, \"reason\": \"stub 确认候选\"}"
                        : "{\"is_vulnerable\": true, \"findings\": [{\"type\": \"stub\", \"location\": \"x\"}]}");
                r.setModel("stub");
                r.setFinishReason("stop");
                return r;
            }
        };
        JSONObject report = LlmBenchmarkHarness.runRealworld(stub, 1, null);

        assertEquals("llm-benchmark-realworld/1", report.getString("schema"));
        assertEquals(seeds.size(), report.getIntValue("seedCount"));
        assertEquals(vulnTotal, report.getIntValue("vulnerableSeeds"));
        assertEquals(safeTotal, report.getIntValue("safeSeeds"));

        JSONObject gk = report.getJSONObject("modes").getJSONObject("GATEKEEPER");
        int availablePositive = 0;
        int missingSources = 0;
        for (JSONObject seed : seeds) {
            boolean available = new File(seed.getString("caseFile")).isFile();
            missingSources += available ? 0 : 1;
            availablePositive += available && Boolean.TRUE.equals(seed.getBoolean("vulnerable")) ? 1 : 0;
        }
        assertEquals(availablePositive / (double) vulnTotal, gk.getDoubleValue("overallRecall"), 1e-9);
        assertEquals(missingSources, gk.getJSONObject("dispositions").getIntValue("FAILED"));
        JSONObject roam = report.getJSONObject("modes").getJSONObject("PLAN_ROAM");
        assertEquals(0.0D, roam.getDoubleValue("overallRecall"), 1e-9,
                "未命中正例的告警不贡献召回，缺源码也不能退出分母");

        JSONObject gkByProject = report.getJSONObject("byProject").getJSONObject("GATEKEEPER");
        JSONObject jmr = gkByProject.getJSONObject("jimureport");
        assertEquals(jmrVuln, jmr.getIntValue("vulnSeeds"));
        assertEquals(jmrVuln, jmr.getIntValue("tp"), "stub 确认 → jimureport 全 TP");
        // jimureport safe 分母自 2.5.4 修复对照样本起就位——stub 全确认 → fp 应恰等于其 safe 数
        int jmrSafe = 0;
        for (JSONObject seed : seeds) {
            if ("jimureport".equals(seed.getString("project")) && !seed.getBoolean("vulnerable").booleanValue()) {
                jmrSafe++;
            }
        }
        assertEquals(jmrSafe, jmr.getIntValue("safeSeeds"));
        assertEquals(jmrSafe, jmr.getIntValue("fp"), "jimureport safe 全部被误确认 → FP=jmrSafe");
        JSONObject ls = gkByProject.getJSONObject("lilishop");
        int lilishopVuln = 0;
        int lilishopSafe = 0;
        for (JSONObject seed : seeds) {
            if ("lilishop".equals(seed.getString("project"))) {
                if (Boolean.TRUE.equals(seed.getBoolean("vulnerable"))) {
                    lilishopVuln++;
                } else {
                    lilishopSafe++;
                }
            }
        }
        assertEquals(lilishopVuln, ls.getIntValue("vulnSeeds"));
        assertEquals(lilishopSafe, ls.getIntValue("fp"));

        // PLAN_ROAM byProject：vuln 全 FN（锚点 miss）、safe 全 FP
        JSONObject roamLs = report.getJSONObject("byProject").getJSONObject("PLAN_ROAM").getJSONObject("lilishop");
        assertEquals(lilishopSafe, roamLs.getIntValue("fp"));
        assertEquals(lilishopVuln, roamLs.getIntValue("fn"));

        for (Object item : report.getJSONObject("caseOutcomes").getJSONArray("GATEKEEPER")) {
            JSONObject outcome = (JSONObject) item;
            JSONObject seed = find(outcome.getString("sampleId"));
            if (!new File(seed.getString("caseFile")).isFile()) {
                assertEquals("FAILED", outcome.getString("disposition"));
                assertEquals("SOURCE_UNAVAILABLE", outcome.getJSONArray("observations").getJSONObject(0).getString("reasonCode"));
            }
        }
        assertEquals(missingSources == 0 ? "COMPLETE_LEGACY_DIAGNOSTIC" : "PARTIAL_LEGACY_DIAGNOSTIC",
                report.getJSONObject("scope").getString("displayStatus"));
        assertTrue(report.getString("sampleVersion").startsWith("realworld"));
    }

    private static JSONObject find(String sampleId) throws Exception {
        for (JSONObject seed : LlmBenchmarkHarness.loadRealworldSeeds()) {
            if (sampleId.equals(seed.getString("sampleId"))) {
                return seed;
            }
        }
        throw new IllegalStateException("样例不存在: " + sampleId);
    }

    /**
     * M1 真跑（TODO-173）：record 真调 glm-4.5 录 realworld 夹具（22×2×3=132 份，
     * 夹具目录与 seeds60 分离：target/llm-bench-realworld-fixtures）；replay 离线复算。
     * 开关（JVM 系统属性）：{@code llm.rw.mode}=record|replay（默认：夹具有→replay，
     * Key 有→record，皆无 skip）；{@code llm.rw.runs}（默认 1，M1=3）；{@code llm.rw.limit}；
     * {@code llm.rw.only}=<sampleId 子串>（增量补录过滤——record 按哈希重录不复用）。
     */
    @Test
    void realworldRun_record或replay() throws Exception {
        String mode = System.getProperty("llm.rw.mode", "");
        // 夹具目录优先级：入库目录（评审后）> 录制临时目录
        java.nio.file.Path committed = java.nio.file.Paths.get("src/test/resources/llm-bench/realworld-fixtures");
        java.nio.file.Path recorded = java.nio.file.Paths.get("target/llm-bench-realworld-fixtures");
        java.nio.file.Path fixturesDir = Files.isDirectory(committed)
                && Files.list(committed).count() > 0 ? committed : recorded;
        boolean fixturesReady = Files.isDirectory(fixturesDir)
                && Files.list(fixturesDir).count() > 0;
        boolean keyReady = LlmBenchmarkHarness.KEY_FILE.isFile();
        if (mode.isEmpty()) {
            mode = fixturesReady ? "replay" : (keyReady ? "record" : "skip");
        }
        if ("skip".equals(mode)) {
            org.junit.jupiter.api.Assumptions.assumeTrue(false,
                    "无 realworld 夹具且无 Key——M1 录制会话后执行");
            return;
        }
        int runs = Integer.getInteger("llm.rw.runs", 1);
        Integer limit = Integer.getInteger("llm.rw.limit") != null
                ? Integer.getInteger("llm.rw.limit") : null;
        String only = System.getProperty("llm.rw.only", "");

        System.setProperty("benchmark.replay.mode", mode);
        // replay 用已解析的夹具目录（入库目录优先），record 才写录制临时目录——
        // 固定 recorded 路径在干净环境（夹具已入库但未本地录制）直接 IllegalStateException（2026-11-05 修复）
        System.setProperty("benchmark.replay.dir",
                "replay".equals(mode) ? fixturesDir.toString() : recorded.toString());
        try {
            com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmClient client =
                    LlmBenchmarkHarness.benchClient();
            client = BenchmarkReplayClient.wrapIfEnabled(client);
            JSONObject report = LlmBenchmarkHarness.runRealworld(client, runs, limit, only);
            assertNotNull(report.getJSONObject("modes").getJSONObject("GATEKEEPER"));
            assertNotNull(report.getJSONObject("modes").getJSONObject("PLAN_ROAM"));
            assertTrue(report.getIntValue("seedCount") > 0, "至少处理一个样本");
            System.out.println("[llm-benchmark-realworld] seeds=" + report.getIntValue("seedCount")
                    + " runs=" + runs + " mode=" + mode
                    + " GK.recall=" + report.getJSONObject("modes").getJSONObject("GATEKEEPER").getDoubleValue("overallRecall")
                    + " ROAM.recall=" + report.getJSONObject("modes").getJSONObject("PLAN_ROAM").getDoubleValue("overallRecall")
                    + " G5Δ=" + report.getJSONObject("modes").getDoubleValue("recallDelta_G5")
                    + " variance=" + report.getJSONArray("varianceSeeds").size());
            LlmBenchmarkHarness.writeOutput(report);
        } finally {
            System.clearProperty("benchmark.replay.mode");
            System.clearProperty("benchmark.replay.dir");
        }
    }
}
