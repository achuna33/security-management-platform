package com.codeaudit.code_audit_backend.audit.ai.engine.replay;

import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.analysis.benchmark.BenchmarkMetrics;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmClient;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmRequest;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmStreamCallback;
import com.codeaudit.code_audit_backend.audit.ai.engine.LlmProtocol;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.*;

class LlmBenchmarkDiagnosticScoringTest {
    @TempDir Path temporary;

    @Test
    void explicitBooleansDoNotUseReasonKeywordHeuristics() {
        JSONObject yes = observe("{\"is_vulnerable\":true,\"reason\":\"not vulnerable is a quoted phrase\"}");
        assertTrue(yes.getBooleanValue("alerted"));
        assertEquals("COMPLETED", yes.getString("disposition"));
        JSONObject no = observe("{\"is_vulnerable\":false,\"reason\":\"vulnerability is the task name\"}");
        assertFalse(no.getBooleanValue("alerted"));
        assertEquals("COMPLETED", no.getString("disposition"));
    }

    @Test
    void malformedAmbiguousAndContradictoryAnswersStayUnresolved() {
        for (String answer : Arrays.asList("", "not vulnerable", "vulnerability", "{}", "null", "[]",
                "{\"is_vulnerable\":\"false\"}", "{\"is_vulnerable\":0}",
                "{\"is_vulnerable\":false,\"is_vulnerable\":true}",
                "{\"is_vulnerable\":false,\"is_vulnerable\":false}",
                "{\"is_vulnerable\":false,\"isVulnerable\":true}",
                "{\"is_vulnerable\":false} trailing", "{\"is_vulnerable\":false}{\"is_vulnerable\":true}",
                "{\"is_vulnerable\":false,\"findings\":[{}]}", "{\"is_vulnerable\":false,\"findings\":\"text\"}")) {
            assertEquals("REVIEW", observe(answer).getString("disposition"), answer);
        }
    }

    @Test
    void incompleteAndMissingFinishMetadataCannotBecomeSafe() {
        for (String finish : Arrays.asList("length", "content_filter", "max_tokens", null)) {
            AuditLlmResult result = answer("{\"is_vulnerable\":false}");
            result.setFinishReason(finish);
            assertEquals("REVIEW", LlmBenchmarkDiagnosticScoring.observe(result, null, true).getString("disposition"));
        }
        assertEquals("FAILED", LlmBenchmarkDiagnosticScoring.observe(null, null, true).getString("disposition"));
    }

    @Test
    void fencedAndConsistentAliasBooleansAreSupported() {
        assertEquals("COMPLETED", observe("```json\n{\"is_vulnerable\":false}\n```").getString("disposition"));
        assertTrue(observe("{\"isVulnerable\":true}").getBooleanValue("alerted"));
        assertEquals("COMPLETED", observe("{\"is_vulnerable\":false,\"isVulnerable\":false}").getString("disposition"));
    }

    @Test
    void unstableMajorityDoesNotBecomeCompletedOrTruePositive() {
        List<JSONObject> observations = Arrays.asList(observe("{\"is_vulnerable\":true}"),
                observe("{\"is_vulnerable\":true}"), observe("{\"is_vulnerable\":false}"));
        JSONObject outcome = LlmBenchmarkDiagnosticScoring.aggregate("operation", observations);
        assertEquals("REVIEW", outcome.getString("disposition"));
        assertTrue(outcome.getBooleanValue("alerted"));
        assertFalse(outcome.getBooleanValue("matched"));
        BenchmarkMetrics.ModeRun run = new BenchmarkMetrics.ModeRun();
        run.getSeedResults().add(LlmBenchmarkDiagnosticScoring.seed(label("operation", true, temporary.resolve("unused")), outcome));
        assertEquals(1, BenchmarkMetrics.summarize(run).getFalseNegativeCases());
    }

    @Test
    void incompleteSafeSamplesDoNotBecomeTrueNegatives() {
        JSONObject outcome = LlmBenchmarkDiagnosticScoring.aggregate("operation", Arrays.asList(
                observe("{\"is_vulnerable\":false}"), observe("{}")));
        BenchmarkMetrics.ModeRun run = new BenchmarkMetrics.ModeRun();
        run.getSeedResults().add(LlmBenchmarkDiagnosticScoring.seed(label("operation", false, temporary.resolve("unused")), outcome));
        BenchmarkMetrics.Summary summary = BenchmarkMetrics.summarize(run);
        assertEquals(1, summary.getUnresolvedSafeCases());
        assertEquals(0, summary.getTrueNegativeCases());
        assertNull(summary.getFalsePositiveRate());
    }

    @Test
    void mixedTruthKeepsAlertsMatchesUnknownsAndRatesSeparate() throws Exception {
        List<JSONObject> labels = Arrays.asList(source("first", true), source("second", true), source("third", false),
                source("fourth", false), source("fifth", false));
        final String[] answers = {"{\"is_vulnerable\":true,\"reason\":\"recordKey lookupValue\"}",
                "{\"is_vulnerable\":true}", "{\"is_vulnerable\":true}", "{\"is_vulnerable\":false}", "{}"};
        AtomicInteger calls = new AtomicInteger();
        JSONObject report = score(labels, client(request -> answer(answers[calls.getAndIncrement() / 2])), 1, null);
        JSONObject roam = report.getJSONObject("modes").getJSONObject("PLAN_ROAM");
        assertEquals(1, roam.getIntValue("truePositiveCases"));
        assertEquals(1, roam.getIntValue("falseNegativeCases"));
        assertEquals(1, roam.getIntValue("falsePositiveCases"));
        assertEquals(1, roam.getIntValue("trueNegativeCases"));
        assertEquals(1, roam.getIntValue("unresolvedSafeCases"));
        assertEquals(0.5D, roam.getDoubleValue("overallRecall"), 1e-9);
        assertEquals(0.5D, roam.getDoubleValue("falsePositiveRate"), 1e-9);
        assertEquals(1.0D / 3, roam.getDoubleValue("safeSampleAlertRate"), 1e-9);
        assertEquals(2.0D / 3, roam.getDoubleValue("safeSampleAdjudicationRate"), 1e-9);
        assertEquals(3, roam.getIntValue("caseAlerts"));
        assertEquals(2.0D / 3, roam.getDoubleValue("caseAlertAdjudicationRate"), 1e-9);
        assertNull(roam.get("precision"));
        assertNull(roam.get("findingAdjudicationRate"));
        assertEquals("PARTIAL_LEGACY_DIAGNOSTIC", report.getJSONObject("scope").getString("displayStatus"));
        assertFalse(report.getJSONObject("scoring").getBooleanValue("independentSemanticAcceptance"));
        save("mixed-truth.json", report);
    }

    @Test
    void zeroExecutionLimitRetainsTheFullCorpusDenominator() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        JSONObject report = LlmBenchmarkHarness.runAuthz(client(request -> { calls.incrementAndGet(); return answer("{}"); }), 1, 0);
        assertEquals(0, calls.get());
        assertEquals(LlmBenchmarkHarness.loadAuthzSeeds().size(), report.getIntValue("seedCount"));
        assertEquals(report.getIntValue("seedCount"), report.getIntValue("notExecutedSeedCount"));
        JSONObject summary = report.getJSONObject("modes").getJSONObject("GATEKEEPER");
        assertEquals(report.getIntValue("vulnerableSeeds"), summary.getIntValue("falseNegativeCases"));
        assertEquals(report.getIntValue("safeSeeds"), summary.getIntValue("unresolvedSafeCases"));
        assertNull(summary.get("falsePositiveRate"));
        assertNull(summary.get("tokens"));
        save("zero-limit.json", report);
    }

    @Test
    void partialLimitDoesNotShrinkRecallOrGroupDenominators() throws Exception {
        JSONObject report = LlmBenchmarkHarness.runAuthz(client(request -> answer("{\"is_vulnerable\":false}")), 1, 1);
        assertEquals(33, report.getIntValue("seedCount"));
        assertEquals(1, report.getIntValue("selectedSeedCount"));
        assertEquals(32, report.getIntValue("notExecutedSeedCount"));
        int groupTotal = 0;
        for (Object value : report.getJSONObject("byGroup").getJSONObject("GATEKEEPER").values()) {
            JSONObject group = (JSONObject) value;
            groupTotal += group.getIntValue("vulnSeeds") + group.getIntValue("safeSeeds");
        }
        assertEquals(report.getIntValue("seedCount"), groupTotal);
        save("partial-limit.json", report);
    }

    @Test
    void callExceptionsArePerSampleFailuresWithoutLeakingErrorText() throws Exception {
        JSONObject report = LlmBenchmarkHarness.runAuthz(client(request -> { throw new IllegalStateException("PRIVATE_TEST_MARKER"); }), 1, null);
        for (String mode : Arrays.asList("GATEKEEPER", "PLAN_ROAM")) {
            JSONObject summary = report.getJSONObject("modes").getJSONObject(mode);
            assertEquals(report.getIntValue("seedCount"), summary.getJSONObject("dispositions").getIntValue("FAILED"));
            assertEquals(report.getIntValue("safeSeeds"), summary.getIntValue("unresolvedSafeCases"));
            assertEquals(0, summary.getIntValue("trueNegativeCases"));
        }
        assertFalse(report.toJSONString().contains("PRIVATE_TEST_MARKER"));
        save("failed-calls.json", report);
    }

    @Test
    void missingSourceDoesNotCallTheClientOrEscapeTheDenominator() throws Exception {
        JSONObject report = score(Arrays.asList(label("first", true, temporary.resolve("missing-a")),
                label("second", false, temporary.resolve("missing-b"))), client(request -> { fail("missing source reached client"); return null; }), 1, null);
        JSONObject summary = report.getJSONObject("modes").getJSONObject("GATEKEEPER");
        assertEquals(1, summary.getIntValue("falseNegativeCases"));
        assertEquals(1, summary.getIntValue("unresolvedSafeCases"));
        assertEquals(0, summary.getIntValue("attemptedCalls"));
        assertNull(summary.get("tokens"));
        save("missing-source.json", report);
    }

    @Test
    void missingTokenUsageIsNotPresentedAsZeroCost() throws Exception {
        JSONObject report = score(Collections.singletonList(source("first", false)), client(request -> {
            AuditLlmResult result = answer("{\"is_vulnerable\":false}"); result.setPromptTokens(null); return result;
        }), 1, null);
        JSONObject summary = report.getJSONObject("modes").getJSONObject("GATEKEEPER");
        assertEquals(1, summary.getIntValue("missingUsageCalls"));
        assertEquals(1, summary.getIntValue("reportedTokens"));
        assertNull(summary.get("tokens"));
        assertNull(summary.get("tokensPerRecall"));
    }

    @Test
    void failedResponsesRetainTheirReportedUsageWithoutBecomingCompleted() throws Exception {
        JSONObject report = score(Collections.singletonList(source("first", false)), client(request -> {
            AuditLlmResult result = answer("{}"); result.setError("PRIVATE_TEST_ERROR");
            result.setPromptTokens(3L); result.setCompletionTokens(4L); return result;
        }), 1, null);
        for (String mode : Arrays.asList("GATEKEEPER", "PLAN_ROAM")) {
            JSONObject summary = report.getJSONObject("modes").getJSONObject(mode);
            assertEquals(7, summary.getIntValue("reportedTokens"));
            assertEquals(1, summary.getIntValue("unresolvedSafeCases"));
            JSONObject observation = report.getJSONObject("caseOutcomes").getJSONArray(mode).getJSONObject(0)
                    .getJSONArray("observations").getJSONObject(0);
            assertEquals("FAILED", observation.getString("disposition"));
            assertEquals(3, observation.getIntValue("tokensIn"));
            assertEquals(4, observation.getIntValue("tokensOut"));
        }
        assertFalse(report.toJSONString().contains("PRIVATE_TEST_ERROR"));
    }

    @Test
    void invalidSamplingOrLimitsAreRejectedBeforeAnyModelCall() throws Exception {
        AuditLlmClient never = client(request -> { fail("invalid settings reached client"); return null; });
        assertThrows(IllegalArgumentException.class, () -> LlmBenchmarkHarness.runAuthz(never, 0, null));
        assertThrows(IllegalArgumentException.class, () -> LlmBenchmarkHarness.runAuthz(never, 1, -1));
    }

    @Test
    void missingSafeCandidateFailsOnlyGatekeeperWithoutFallingBackToTitle() throws Exception {
        JSONObject label = source("first", false);
        label.remove("gatekeeperCandidate");
        AtomicInteger calls = new AtomicInteger();
        JSONObject report = score(Collections.singletonList(label), client(request -> {
            calls.incrementAndGet(); return answer("{\"is_vulnerable\":false}");
        }), 1, null);
        assertEquals(1, calls.get());
        JSONObject gatekeeper = report.getJSONObject("modes").getJSONObject("GATEKEEPER");
        assertEquals(1, gatekeeper.getIntValue("unresolvedSafeCases"));
        assertEquals(0, gatekeeper.getIntValue("trueNegativeCases"));
        assertEquals("CANDIDATE_UNAVAILABLE", report.getJSONObject("caseOutcomes").getJSONArray("GATEKEEPER")
                .getJSONObject(0).getJSONArray("observations").getJSONObject(0).getString("reasonCode"));
        assertEquals(1, report.getJSONObject("modes").getJSONObject("PLAN_ROAM").getIntValue("trueNegativeCases"));
    }

    @Test
    void filteredRealworldReportsDeclareTheirRestrictedPopulation() throws Exception {
        JSONObject report = LlmBenchmarkHarness.runRealworld(client(request -> { fail("zero limit reached client"); return null; }), 1, 0, "jimureport");
        assertEquals("jimureport", report.getString("selectionFilter"));
        assertEquals(LlmBenchmarkHarness.loadRealworldSeeds().size(), report.getIntValue("unfilteredSeedCount"));
        assertTrue(report.getIntValue("unfilteredSeedCount") > report.getIntValue("seedCount"));
        assertEquals(report.getIntValue("seedCount"), report.getIntValue("notExecutedSeedCount"));
    }

    @Test
    void missingTruthLabelsRemainUnlabeledRatherThanSafe() throws Exception {
        JSONObject report = score(Collections.singletonList(source("first", null)), client(request -> answer("{\"is_vulnerable\":false}")), 1, null);
        for (String mode : Arrays.asList("GATEKEEPER", "PLAN_ROAM")) {
            JSONObject summary = report.getJSONObject("modes").getJSONObject(mode);
            assertEquals(1, summary.getIntValue("unlabeledCases"));
            assertEquals(0, summary.getIntValue("trueNegativeCases"));
            assertEquals(0, summary.getIntValue("safeCases"));
            assertNull(summary.get("falsePositiveRate"));
        }
    }

    @Test
    void fourActualTracksExportOnlyOfflineDiagnosticReports() throws Exception {
        AuditLlmClient stub = client(request -> answer("{\"is_vulnerable\":false}"));
        JSONObject authz = LlmBenchmarkHarness.runAuthz(stub, 1, null);
        JSONObject frameworks = LlmBenchmarkHarness.runJavaFrameworks(stub, 1, null);
        JSONObject realworld = LlmBenchmarkHarness.runRealworld(stub, 1, null);
        JSONObject seeds = LlmBenchmarkHarness.run(stub, 1, null, new String[]{"go", "php", "node", "csharp"});
        for (JSONObject report : Arrays.asList(authz, frameworks, realworld, seeds)) {
            assertFalse(report.getJSONObject("scoring").getBooleanValue("independentSemanticAcceptance"));
            assertEquals(report.getIntValue("seedCount"), report.getIntValue("selectedSeedCount"));
            for (String mode : Arrays.asList("GATEKEEPER", "PLAN_ROAM")) {
                JSONObject summary = report.getJSONObject("modes").getJSONObject(mode);
                assertEquals(0, summary.getIntValue("truePositiveCases"));
                assertEquals(0, summary.getIntValue("falsePositiveCases"));
                assertNull(summary.get("precision"));
                assertEquals(report.getIntValue("seedCount"), report.getJSONObject("caseOutcomes").getJSONArray(mode).size());
            }
        }
        save("authz-offline.json", authz); save("frameworks-offline.json", frameworks);
        save("realworld-offline.json", realworld); save("seeds-offline.json", seeds);
    }

    @Test
    void historicalAuthzAndFrameworkRequestHashesRemainByteIdentical() throws Exception {
        List<String> hashes = new ArrayList<String>();
        AuditLlmClient capture = client(request -> {
            hashes.add(BenchmarkReplayClient.requestHash(request));
            assertEquals(180, request.getTimeoutSeconds());
            assertNull(request.getApiKey());
            return answer("{\"is_vulnerable\":false}");
        });
        LlmBenchmarkHarness.runAuthz(capture, 3, null);
        assertEquals(198, hashes.size());
        assertEquals("f0b7dfd1ec61315e02ef9ae19e5fc716a8e8e8de6918ed137328e50c16581d19", LlmBenchmarkDiagnosticScoring.digest(String.join("\n", hashes)));
        hashes.clear();
        LlmBenchmarkHarness.runJavaFrameworks(capture, 3, null);
        assertEquals(96, hashes.size());
        assertEquals("bb1cb707c5ab9a5ae81478d076b50f2b824322db9fba89e92dd3c3fecc291f95", LlmBenchmarkDiagnosticScoring.digest(String.join("\n", hashes)));
    }

    private JSONObject source(String id, Boolean vulnerable) throws Exception {
        Path file = temporary.resolve(id + ".java");
        Files.write(file, "class Example { void run() {} }".getBytes(StandardCharsets.UTF_8));
        return label(id, vulnerable, file);
    }

    private JSONObject label(String id, Boolean vulnerable, Path file) {
        JSONObject label = new JSONObject();
        label.put("sampleId", id); label.put("vulnerable", vulnerable); label.put("category", "business-logic");
        label.put("language", "java"); label.put("caseFile", file.toString());
        label.put("title", "Inspect operation behavior"); label.put("gatekeeperCandidate", "Inspect operation behavior");
        label.put("expectedFinding", "recordKey lookupValue");
        return label;
    }

    private JSONObject score(List<JSONObject> labels, AuditLlmClient client, int runs, Integer limit) {
        BenchmarkMetrics.ModeRun gatekeeper = new BenchmarkMetrics.ModeRun(); gatekeeper.setMode("GATEKEEPER");
        BenchmarkMetrics.ModeRun roam = new BenchmarkMetrics.ModeRun(); roam.setMode("PLAN_ROAM");
        JSONObject outcomes = LlmBenchmarkHarness.auditSeeds(client, labels, gatekeeper, roam, runs, limit, new ArrayList<String>());
        JSONObject modes = new JSONObject();
        modes.put("GATEKEEPER", JSONObject.parseObject(com.alibaba.fastjson2.JSON.toJSONString(BenchmarkMetrics.summarize(gatekeeper))));
        modes.put("PLAN_ROAM", JSONObject.parseObject(com.alibaba.fastjson2.JSON.toJSONString(BenchmarkMetrics.summarize(roam))));
        JSONObject root = new JSONObject(); root.put("seedCount", labels.size()); root.put("modes", modes); root.put("scope", new JSONObject());
        return LlmBenchmarkDiagnosticScoring.finish(root, limit == null ? labels.size() : Math.min(limit, labels.size()), gatekeeper, roam, outcomes);
    }

    private JSONObject observe(String text) {
        return LlmBenchmarkDiagnosticScoring.observe(answer(text), "recordKey lookupValue", true);
    }

    private static AuditLlmResult answer(String text) {
        AuditLlmResult result = new AuditLlmResult(); result.setFullAnswer(text); result.setFinishReason("stop");
        result.setPromptTokens(1L); result.setCompletionTokens(1L); return result;
    }

    private static AuditLlmClient client(final Function<AuditLlmRequest, AuditLlmResult> response) {
        return new AuditLlmClient() {
            public LlmProtocol protocol() { return LlmProtocol.OPENAI_COMPATIBLE; }
            public AuditLlmResult sendBlocking(AuditLlmRequest request, AuditLlmStreamCallback callback) { return response.apply(request); }
        };
    }

    private void save(String name, JSONObject report) throws Exception {
        String directory = System.getProperty("authz.metrics.evidenceDir");
        if (directory != null) {
            Path target = java.nio.file.Paths.get(directory); Files.createDirectories(target);
            Files.write(target.resolve(name), report.toJSONString().getBytes(StandardCharsets.UTF_8));
        }
    }
}
