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
 * TODO-191 PR-E authz-logic 语料 harness 接线测试（纯离线，不依赖模型/夹具）。
 *
 * <p>镜像 {@link FrameworksLlmBenchmarkHarnessTest} 三件事：①装载与组维度映射
 * （project=组名 authz-bypass/idor/logic、caseFile 解析、safe 样本 gatekeeperCandidate
 * 必填、双语言 java+go）；②<b>答案零泄漏纪律</b>（转制自 SAST 门禁语料——中性文件名/
 * 类名/函数名，case 文本与提示词不得残留 Vuln/Safe/基准标记）；③stub 全流程的指标
 * 聚合与 byGroup 报告结构。真跑（record 录制 → replay 复算）见
 * {@link #authzRun_record或replay()}。</p>
 */
class AuthzLlmBenchmarkHarnessTest {

    @Test
    void 语料装载与组维度映射() throws Exception {
        List<JSONObject> seeds = LlmBenchmarkHarness.loadAuthzSeeds();
        assertTrue(seeds.size() >= 33, "authz-logic 语料应 ≥33 例（当前 33）: " + seeds.size());
        Set<String> groups = new HashSet<String>();
        Set<String> languages = new HashSet<String>();
        int vuln = 0;
        int safe = 0;
        for (JSONObject seed : seeds) {
            String id = seed.getString("sampleId");
            assertTrue(id.startsWith("authz-"), id + " sampleId 前缀");
            assertTrue(new File(seed.getString("caseFile")).isFile(),
                    id + " caseFile 缺失: " + seed.getString("caseFile"));
            groups.add(seed.getString("project"));
            languages.add(seed.getString("language"));
            assertEquals(Boolean.TRUE, seed.getBoolean("beyondSastRules"),
                    id + " 缺失型控制语料 beyondSastRules 应为 true（规则外口径）");
            if (seed.getBoolean("vulnerable").booleanValue()) {
                vuln++;
                assertNotNull(seed.getString("expectedFinding"), id + " 漏洞样本缺 expectedFinding 锚点");
                assertNotNull(seed.getString("title"), id + " 漏洞样本缺 title 候选声明");
            } else {
                safe++;
                String candidate = seed.getString("gatekeeperCandidate");
                assertNotNull(candidate, id + " safe 样本缺 gatekeeperCandidate（防标注泄漏）");
                assertFalse(candidate.contains("反例") || candidate.contains("[safe]")
                                || candidate.contains("安全") || candidate.contains("守卫有效"),
                        id + " gatekeeperCandidate 泄漏判定倾向: " + candidate);
            }
        }
        assertEquals(new HashSet<String>(java.util.Arrays.asList("authz-bypass", "idor", "logic")), groups,
                "组维度应为权限绕过/越权/逻辑三组");
        assertTrue(languages.contains("java") && languages.contains("go"), "双语言轨道");
        assertTrue(vuln >= 23, "漏洞样本应 ≥23");
        assertTrue(safe >= 10, "safe 对照应 ≥10");
    }

    @Test
    void 答案零泄漏纪律_转制清洗断言() throws Exception {
        for (JSONObject seed : LlmBenchmarkHarness.loadAuthzSeeds()) {
            String id = seed.getString("sampleId");
            assertFalse(seed.getString("entryFile").matches("(?i).*(vuln|safe).*"),
                    id + " 文件名残留答案标记: " + seed.getString("entryFile"));
            String code = new String(Files.readAllBytes(
                    new File(seed.getString("caseFile")).toPath()), StandardCharsets.UTF_8);
            assertFalse(code.contains("Vuln") || code.contains("Safe"),
                    id + " case 文本残留 Vuln/Save 类名");
            assertFalse(code.contains("正例") || code.contains("反例") || code.contains("基准")
                            || code.contains("检测器") || code.contains("已知边界"),
                    id + " case 文本残留标注/基准说明");
        }
    }

    @Test
    void safe候选不泄漏且围栏语言随语料() throws Exception {
        JSONObject safeSeed = find("authz-usersummarycontroller");
        String prompt = LlmBenchmarkHarness.gatekeeperPromptRealworld(safeSeed, "stub-code");
        assertTrue(prompt.contains(safeSeed.getString("gatekeeperCandidate")), "提示词应含错误候选声明");
        assertTrue(prompt.contains("```java"), "java 样本围栏语言应为 java");

        JSONObject goSeed = find("authz-ginauth");
        String goPrompt = LlmBenchmarkHarness.gatekeeperPromptRealworld(goSeed, "stub-code");
        assertTrue(goPrompt.contains("```go"), "go 样本围栏语言应为 go");
        assertTrue(goPrompt.contains(goSeed.getString("title")), "漏洞样本候选=title 声明");
    }

    @Test
    void stub全流程_报告结构与byGroup() throws Exception {
        final List<JSONObject> seeds = LlmBenchmarkHarness.loadAuthzSeeds();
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
                r.setFullAnswer(prompt.contains("守门人")
                        ? "{\"is_vulnerable\": true, \"reason\": \"stub 确认候选\"}"
                        : "{\"is_vulnerable\": true, \"findings\": [{\"type\": \"stub\", \"location\": \"x\"}]}");
                r.setModel("stub");
                r.setFinishReason("stop");
                return r;
            }
        };
        JSONObject report = LlmBenchmarkHarness.runAuthz(stub, 1, null);

        assertEquals("llm-benchmark-authz/1", report.getString("schema"));
        assertEquals(seeds.size(), report.getIntValue("seedCount"));
        assertEquals(vulnTotal, report.getIntValue("vulnerableSeeds"));
        assertEquals(safeTotal, report.getIntValue("safeSeeds"));
        assertTrue(report.getString("sampleVersion").startsWith("authz-logic"));

        JSONObject gk = report.getJSONObject("modes").getJSONObject("GATEKEEPER");
        assertEquals(1.0D, gk.getDoubleValue("overallRecall"), 1e-9, "stub 确认全部候选 → GK 召回 1.0");
        assertEquals(1.0D, gk.getDoubleValue("falsePositiveRate"), 1e-9,
                "FPR使用FP/(FP+TN)，不是FP/全部样本");

        JSONObject roam = report.getJSONObject("modes").getJSONObject("PLAN_ROAM");
        assertEquals(0.0D, roam.getDoubleValue("overallRecall"), 1e-9,
                "正例锚点未命中，安全样本告警不能贡献召回");
        assertEquals(seeds.size(), roam.getIntValue("caseAlerts"));
        assertEquals(vulnTotal, roam.getIntValue("falseNegativeCases"));
        assertEquals(LlmBenchmarkDiagnosticScoring.VERSION, report.getJSONObject("scoring").getString("version"));
        assertFalse(report.getJSONObject("scoring").getBooleanValue("independentSemanticAcceptance"));

        // byGroup：idor 维度 vuln 5 + safe 2——GK 全确认 tp=5/fp=2；ROAM 锚点 miss fn=5、safe 误报 fp=2
        JSONObject gkIdor = report.getJSONObject("byGroup").getJSONObject("GATEKEEPER").getJSONObject("idor");
        assertNotNull(gkIdor, "byGroup 应含 idor 维度");
        assertEquals(5, gkIdor.getIntValue("tp"));
        assertEquals(2, gkIdor.getIntValue("fp"));
        JSONObject roamIdor = report.getJSONObject("byGroup").getJSONObject("PLAN_ROAM").getJSONObject("idor");
        assertEquals(5, roamIdor.getIntValue("fn"));
        assertEquals(2, roamIdor.getIntValue("fp"));

        assertEquals("COMPLETE_LEGACY_DIAGNOSTIC", report.getJSONObject("scope").getString("displayStatus"));
    }

    private static JSONObject find(String sampleId) throws Exception {
        for (JSONObject seed : LlmBenchmarkHarness.loadAuthzSeeds()) {
            if (sampleId.equals(seed.getString("sampleId"))) {
                return seed;
            }
        }
        throw new IllegalStateException("样例不存在: " + sampleId);
    }

    /**
     * TODO-191 真跑：record 真调 glm-4.5 录 authz 夹具（33×2×3=198 份，夹具目录
     * target/llm-bench-authz-fixtures）；replay 离线复算。
     * 开关：{@code llm.authz.mode}=record|replay（默认：夹具有→replay，Key 有→record，
     * 皆无 skip）；{@code llm.authz.runs}（默认 1，正式=3）；{@code llm.authz.limit}。
     */
    @Test
    void authzRun_record或replay() throws Exception {
        String mode = System.getProperty("llm.authz.mode", "");
        java.nio.file.Path committed = java.nio.file.Paths.get("src/test/resources/llm-bench/authz-fixtures");
        java.nio.file.Path recorded = java.nio.file.Paths.get("target/llm-bench-authz-fixtures");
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
                    "无 authz 夹具且无 Key——录制会话后执行");
            return;
        }
        int runs = Integer.getInteger("llm.authz.runs", 1);
        Integer limit = Integer.getInteger("llm.authz.limit") != null
                ? Integer.getInteger("llm.authz.limit") : null;
        System.setProperty("benchmark.replay.mode", mode);
        // replay 用已解析的夹具目录（入库目录优先），record 才写录制临时目录——
        // 固定 recorded 路径在干净环境（夹具已入库但未本地录制）直接 IllegalStateException（2026-11-05 修复）
        System.setProperty("benchmark.replay.dir",
                "replay".equals(mode) ? fixturesDir.toString() : recorded.toString());
        try {
            AuditLlmClient client = LlmBenchmarkHarness.benchClient();
            client = BenchmarkReplayClient.wrapIfEnabled(client);
            JSONObject report = LlmBenchmarkHarness.runAuthz(client, runs, limit);
            assertNotNull(report.getJSONObject("modes").getJSONObject("GATEKEEPER"));
            assertNotNull(report.getJSONObject("modes").getJSONObject("PLAN_ROAM"));
            assertTrue(report.getIntValue("seedCount") > 0, "至少处理一个样本");
            System.out.println("[llm-benchmark-authz] seeds=" + report.getIntValue("seedCount")
                    + " runs=" + runs + " mode=" + mode
                    + " GK.recall=" + report.getJSONObject("modes").getJSONObject("GATEKEEPER").getDoubleValue("overallRecall")
                    + " GK.fpRate=" + report.getJSONObject("modes").getJSONObject("GATEKEEPER").getDoubleValue("falsePositiveRate")
                    + " ROAM.recall=" + report.getJSONObject("modes").getJSONObject("PLAN_ROAM").getDoubleValue("overallRecall")
                    + " G5Δ=" + report.getJSONObject("modes").getDoubleValue("recallDelta_G5")
                    + " variance=" + report.getJSONArray("varianceSeeds").size());
            LlmBenchmarkHarness.writeOutput(report, "llm-benchmark-authz");
        } finally {
            System.clearProperty("benchmark.replay.mode");
            System.clearProperty("benchmark.replay.dir");
        }
    }
}
