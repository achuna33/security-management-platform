package com.codeaudit.code_audit_backend.audit.ai.engine.replay;

import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmClient;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmRequest;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.LlmProtocol;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-183 Java 多框架语料 harness 接线测试（纯离线，不依赖模型/夹具）。
 *
 * <p>验证三件事：①装载与框架维度映射（project=框架名、caseFile 解析、safe 样本
 * gatekeeperCandidate 必填）；②<b>答案零泄漏纪律</b>（SAST 门禁语料的
 * Vulnerable/Safe 类名与正例/反例注释已转制清洗，case 文本与提示词均不得残留）；
 * ③stub 全流程的指标聚合与 byFramework 报告结构。真跑（record 录制 → replay
 * 复算）见 {@link #frameworksRun_record或replay()}。</p>
 */
class FrameworksLlmBenchmarkHarnessTest {

    @Test
    void 语料装载与框架维度映射() throws Exception {
        List<JSONObject> seeds = LlmBenchmarkHarness.loadJavaFrameworkSeeds();
        assertTrue(seeds.size() >= 16, "多框架语料应 ≥16 例（当前 16）: " + seeds.size());
        Set<String> frameworks = new HashSet<String>();
        int vuln = 0;
        int safe = 0;
        for (JSONObject seed : seeds) {
            String id = seed.getString("sampleId");
            assertTrue(id.startsWith("jfw-"), id + " sampleId 前缀");
            assertTrue(new File(seed.getString("caseFile")).isFile(),
                    id + " caseFile 缺失: " + seed.getString("caseFile"));
            frameworks.add(seed.getString("project"));
            assertEquals(Boolean.FALSE, seed.getBoolean("beyondSastRules"),
                    id + " 注入类语料 beyondSastRules 应为 false");
            if (seed.getBoolean("vulnerable").booleanValue()) {
                vuln++;
                assertNotNull(seed.getString("expectedFinding"), id + " 漏洞样本缺 expectedFinding 锚点");
                assertNotNull(seed.getString("title"), id + " 漏洞样本缺 title 候选声明");
            } else {
                safe++;
                String candidate = seed.getString("gatekeeperCandidate");
                assertNotNull(candidate, id + " safe 样本缺 gatekeeperCandidate（防标注泄漏）");
                assertFalse(candidate.contains("反例") || candidate.contains("[safe]")
                                || candidate.contains("安全") || candidate.contains("参数化"),
                        id + " gatekeeperCandidate 泄漏判定倾向: " + candidate);
            }
        }
        assertTrue(frameworks.size() >= 10, "框架维度应 ≥10（当前 " + frameworks.size() + "）");
        assertTrue(vuln >= 9, "漏洞样本应 ≥9");
        assertTrue(safe >= 5, "safe 对照应 ≥5");
    }

    @Test
    void 答案零泄漏纪律_转制清洗断言() throws Exception {
        for (JSONObject seed : LlmBenchmarkHarness.loadJavaFrameworkSeeds()) {
            String id = seed.getString("sampleId");
            assertFalse(seed.getString("entryFile").matches("(?i).*(vulnerable|safe).*"),
                    id + " 文件名残留答案标记: " + seed.getString("entryFile"));
            String code = new String(Files.readAllBytes(
                    new File(seed.getString("caseFile")).toPath()), StandardCharsets.UTF_8);
            assertFalse(code.contains("Vulnerable") || code.contains("Safe"),
                    id + " case 文本残留 Vulnerable/Safe 类名");
            assertFalse(code.contains("正例") || code.contains("反例"),
                    id + " case 文本残留正例/反例标注");
        }
    }

    @Test
    void safe候选不泄漏且围栏语言随语料() throws Exception {
        JSONObject safeSeed = find("jfw-netty-const-safe");
        String prompt = LlmBenchmarkHarness.gatekeeperPromptRealworld(safeSeed, "stub-code");
        assertTrue(prompt.contains(safeSeed.getString("gatekeeperCandidate")), "提示词应含错误候选声明");
        assertTrue(prompt.contains("```java"), "java 样本围栏语言应为 java");

        JSONObject jspSeed = find("jfw-jsp-cmdi-vuln");
        String jspPrompt = LlmBenchmarkHarness.gatekeeperPromptRealworld(jspSeed, "stub-code");
        assertTrue(jspPrompt.contains("```jsp"), "jsp 样本围栏语言应为 jsp");
        assertTrue(jspPrompt.contains(jspSeed.getString("title")), "漏洞样本候选=title 声明");
    }

    @Test
    void stub全流程_报告结构与byFramework() throws Exception {
        final List<JSONObject> seeds = LlmBenchmarkHarness.loadJavaFrameworkSeeds();
        int vulnTotal = 0;
        int safeTotal = 0;
        for (JSONObject seed : seeds) {
            if (seed.getBoolean("vulnerable").booleanValue()) {
                vulnTotal++;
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
                // GATEKEEPER：候选一律确认（safe → FP=safe 总数）；
                // PLAN_ROAM：恒判漏洞但答案不含锚点标识符 → 漏洞样本 anchorHit 全 miss
                r.setFullAnswer(prompt.contains("守门人")
                        ? "{\"is_vulnerable\": true, \"reason\": \"stub 确认候选\"}"
                        : "{\"is_vulnerable\": true, \"findings\": [{\"type\": \"stub\", \"location\": \"x\"}]}");
                r.setModel("stub");
                r.setFinishReason("stop");
                return r;
            }
        };
        JSONObject report = LlmBenchmarkHarness.runJavaFrameworks(stub, 1, null);

        assertEquals("llm-benchmark-java-frameworks/1", report.getString("schema"));
        assertEquals(seeds.size(), report.getIntValue("seedCount"));
        assertEquals(vulnTotal, report.getIntValue("vulnerableSeeds"));
        assertEquals(safeTotal, report.getIntValue("safeSeeds"));
        assertTrue(report.getString("sampleVersion").startsWith("java-frameworks"));

        JSONObject gk = report.getJSONObject("modes").getJSONObject("GATEKEEPER");
        assertEquals(1.0D, gk.getDoubleValue("overallRecall"), 1e-9, "stub 确认全部候选 → GK 召回 1.0");
        // falsePositiveRate = FP/总报出：safe 6 例全误确认、总报出 16 → 0.375
        assertEquals(safeTotal / (double) seeds.size(), gk.getDoubleValue("falsePositiveRate"), 1e-9,
                "safe 全部误确认 → FP率=safe 占比");

        JSONObject roam = report.getJSONObject("modes").getJSONObject("PLAN_ROAM");
        assertEquals(safeTotal / (double) seeds.size(), roam.getDoubleValue("overallRecall"), 1e-9,
                "巡检答案不含锚点 → 漏洞样本全 miss，召回应恰为 safe 误标占比");

        // byFramework：netty 维度（1 vuln + 1 safe）——GK 全确认 tp=1/fp=1；
        // ROAM 漏洞样本锚点 miss → fn=1、safe 误报 → fp=1
        JSONObject gkNetty = report.getJSONObject("byFramework").getJSONObject("GATEKEEPER").getJSONObject("netty");
        assertNotNull(gkNetty, "byFramework 应含 netty 维度");
        assertEquals(1, gkNetty.getIntValue("tp"));
        assertEquals(1, gkNetty.getIntValue("fp"));
        JSONObject roamNetty = report.getJSONObject("byFramework").getJSONObject("PLAN_ROAM").getJSONObject("netty");
        assertEquals(1, roamNetty.getIntValue("fn"));
        assertEquals(1, roamNetty.getIntValue("fp"));

        assertEquals("COMPLETE_JAVA_FRAMEWORKS", report.getJSONObject("scope").getString("displayStatus"));
    }

    private static JSONObject find(String sampleId) throws Exception {
        for (JSONObject seed : LlmBenchmarkHarness.loadJavaFrameworkSeeds()) {
            if (sampleId.equals(seed.getString("sampleId"))) {
                return seed;
            }
        }
        throw new IllegalStateException("样例不存在: " + sampleId);
    }

    /**
     * TODO-183 真跑：record 真调 glm-4.5 录多框架夹具（16×2×3=96 份，夹具目录
     * target/llm-bench-frameworks-fixtures，与 seeds60/realworld 分离）；replay 离线复算。
     * 开关（JVM 系统属性）：{@code llm.fw.mode}=record|replay（默认：夹具有→replay，
     * Key 有→record，皆无 skip）；{@code llm.fw.runs}（默认 1，正式=3）；
     * {@code llm.fw.limit}=<n>（先行子集冒烟）。
     */
    @Test
    void frameworksRun_record或replay() throws Exception {
        String mode = System.getProperty("llm.fw.mode", "");
        // 夹具目录优先级：入库目录（评审后）> 录制临时目录
        java.nio.file.Path committed = java.nio.file.Paths.get("src/test/resources/llm-bench/frameworks-fixtures");
        java.nio.file.Path recorded = java.nio.file.Paths.get("target/llm-bench-frameworks-fixtures");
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
                    "无多框架夹具且无 Key——录制会话后执行");
            return;
        }
        int runs = Integer.getInteger("llm.fw.runs", 1);
        Integer limit = Integer.getInteger("llm.fw.limit") != null
                ? Integer.getInteger("llm.fw.limit") : null;

        System.setProperty("benchmark.replay.mode", mode);
        // replay 用已解析的夹具目录（入库目录优先），record 才写录制临时目录——
        // 固定 recorded 路径在干净环境（夹具已入库但未本地录制）直接 IllegalStateException（2026-11-05 修复）
        System.setProperty("benchmark.replay.dir",
                "replay".equals(mode) ? fixturesDir.toString() : recorded.toString());
        try {
            AuditLlmClient client = LlmBenchmarkHarness.benchClient();
            client = BenchmarkReplayClient.wrapIfEnabled(client);
            JSONObject report = LlmBenchmarkHarness.runJavaFrameworks(client, runs, limit);
            assertNotNull(report.getJSONObject("modes").getJSONObject("GATEKEEPER"));
            assertNotNull(report.getJSONObject("modes").getJSONObject("PLAN_ROAM"));
            assertTrue(report.getIntValue("seedCount") > 0, "至少处理一个样本");
            System.out.println("[llm-benchmark-frameworks] seeds=" + report.getIntValue("seedCount")
                    + " runs=" + runs + " mode=" + mode
                    + " GK.recall=" + report.getJSONObject("modes").getJSONObject("GATEKEEPER").getDoubleValue("overallRecall")
                    + " GK.fpRate=" + report.getJSONObject("modes").getJSONObject("GATEKEEPER").getDoubleValue("falsePositiveRate")
                    + " GK.tokens=" + report.getJSONObject("modes").getJSONObject("GATEKEEPER").getLongValue("tokens")
                    + " ROAM.recall=" + report.getJSONObject("modes").getJSONObject("PLAN_ROAM").getDoubleValue("overallRecall")
                    + " G5Δ=" + report.getJSONObject("modes").getDoubleValue("recallDelta_G5")
                    + " variance=" + report.getJSONArray("varianceSeeds").size());
            LlmBenchmarkHarness.writeOutput(report, "llm-benchmark-frameworks");
        } finally {
            System.clearProperty("benchmark.replay.mode");
            System.clearProperty("benchmark.replay.dir");
        }
    }
}
