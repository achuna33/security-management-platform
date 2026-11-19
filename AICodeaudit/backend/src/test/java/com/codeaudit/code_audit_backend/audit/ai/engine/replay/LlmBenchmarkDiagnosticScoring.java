package com.codeaudit.code_audit_backend.audit.ai.engine.replay;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.alibaba.fastjson2.JSONReader;
import com.codeaudit.code_audit_backend.analysis.benchmark.BenchmarkMetrics;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.Map;

final class LlmBenchmarkDiagnosticScoring {
    static final String VERSION = "legacy-llm-diagnostic-score/2";

    private LlmBenchmarkDiagnosticScoring() {
    }

    static JSONObject unavailable(String disposition, String reason) {
        JSONObject observation = new JSONObject();
        observation.put("disposition", disposition);
        observation.put("reasonCode", reason);
        observation.put("matched", false);
        return observation;
    }

    static JSONObject observe(AuditLlmResult result, String expected, boolean gatekeeper) {
        JSONObject observation = unavailable("REVIEW", "ANSWER_UNRESOLVED");
        observation.put("callAttempted", true);
        observation.put("missingUsage", result == null || result.getPromptTokens() == null || result.getCompletionTokens() == null);
        if (result != null) {
            observation.put("tokensIn", result.getPromptTokens());
            observation.put("tokensOut", result.getCompletionTokens());
        }
        if (result == null || result.getError() != null) {
            observation.put("disposition", "FAILED");
            observation.put("reasonCode", "CALL_FAILED");
            return observation;
        }
        String answer = result.getFullAnswer();
        if (answer == null || answer.trim().isEmpty()) {
            return observation;
        }
        observation.put("answerSha256", digest(answer));
        if (!"stop".equals(result.getFinishReason())) {
            observation.put("reasonCode", "RESPONSE_NOT_COMPLETE");
            return observation;
        }
        try {
            String text = answer.trim();
            if (text.startsWith("```json\n") && text.endsWith("```")) {
                text = text.substring(8, text.length() - 3).trim();
            }
            JSONObject parsed = JSON.parseObject(text, JSONReader.Feature.DuplicateKeyValueAsArray);
            if (parsed == null) {
                return observation;
            }
            Object value = parsed.get("is_vulnerable");
            Object alias = parsed.get("isVulnerable");
            if (parsed.containsKey("is_vulnerable") && parsed.containsKey("isVulnerable") && !java.util.Objects.equals(value, alias)) {
                return observation;
            }
            if (!parsed.containsKey("is_vulnerable")) {
                value = alias;
            }
            if (!(value instanceof Boolean)) {
                return observation;
            }
            if (parsed.containsKey("findings") && !(parsed.get("findings") instanceof List)) {
                return observation;
            }
            if (Boolean.FALSE.equals(value) && parsed.get("findings") instanceof List && !((List<?>) parsed.get("findings")).isEmpty()) {
                observation.put("reasonCode", "CONTRADICTORY_FINDINGS");
                return observation;
            }
            observation.put("alerted", value);
            observation.put("matched", Boolean.TRUE.equals(value) && (gatekeeper || LlmBenchmarkHarness.anchorHit(expected, answer)));
            observation.put("disposition", "COMPLETED");
            observation.put("reasonCode", "STRUCTURED_DIAGNOSTIC_ANSWER");
            return observation;
        } catch (RuntimeException malformed) {
            return observation;
        }
    }

    static JSONObject aggregate(String sampleId, List<JSONObject> observations) {
        JSONObject outcome = new JSONObject();
        boolean completed = !observations.isEmpty();
        boolean failed = !observations.isEmpty();
        boolean alerted = false;
        boolean matched = !observations.isEmpty();
        Boolean first = observations.isEmpty() ? null : observations.get(0).getBoolean("alerted");
        for (JSONObject observation : observations) {
            completed &= "COMPLETED".equals(observation.getString("disposition"))
                    && java.util.Objects.equals(first, observation.getBoolean("alerted"));
            failed &= "FAILED".equals(observation.getString("disposition"));
            alerted |= Boolean.TRUE.equals(observation.getBoolean("alerted"));
            matched &= Boolean.TRUE.equals(observation.getBoolean("matched"));
        }
        outcome.put("sampleId", sampleId);
        outcome.put("disposition", completed ? "COMPLETED" : failed ? "FAILED" : "REVIEW");
        outcome.put("alerted", alerted);
        outcome.put("matched", completed && matched);
        outcome.put("observations", observations);
        return outcome;
    }

    static BenchmarkMetrics.SeedResult seed(JSONObject label, JSONObject outcome) {
        BenchmarkMetrics.SeedResult result = new BenchmarkMetrics.SeedResult();
        result.setSeedId(label.getString("sampleId"));
        result.setCategory(label.getString("category"));
        result.setBeyondSastRules(Boolean.TRUE.equals(label.getBoolean("beyondSastRules")));
        result.setVulnerable(label.getBoolean("vulnerable"));
        result.setFound(Boolean.TRUE.equals(outcome.getBoolean("alerted")));
        result.setTruePositive(Boolean.TRUE.equals(outcome.getBoolean("matched")) && Boolean.TRUE.equals(result.getVulnerable()));
        result.setDisposition(outcome.getString("disposition"));
        return result;
    }

    static JSONObject finish(Map<String, Object> root, int selected, BenchmarkMetrics.ModeRun gatekeeper,
                             BenchmarkMetrics.ModeRun planRoam, JSONObject outcomes) {
        JSONObject contract = new JSONObject();
        contract.put("version", VERSION);
        contract.put("truthBasis", "LEGACY_LABELS_NOT_INDEPENDENT");
        contract.put("matchingBasis", "HISTORICAL_CANDIDATE_CONFIRMATION_OR_WEAK_IDENTIFIER_ANCHOR");
        contract.put("promptBasis", "HISTORICAL_REQUEST_BYTES_UNCHANGED_NOT_NEUTRAL_DISCOVERY");
        contract.put("independentSemanticAcceptance", false);
        contract.put("findingAdjudicationAvailable", false);
        contract.put("tokensBasis", "REPORTED_USAGE_ONLY_MISSING_IS_NOT_ZERO");
        root.put("scoring", contract);
        root.put("caseOutcomes", outcomes);
        root.put("selectedSeedCount", selected);
        root.put("notExecutedSeedCount", ((Number) root.get("seedCount")).intValue() - selected);
        JSONObject modes = (JSONObject) root.get("modes");
        boolean complete = true;
        for (BenchmarkMetrics.ModeRun run : new BenchmarkMetrics.ModeRun[]{gatekeeper, planRoam}) {
            JSONObject summary = modes.getJSONObject(run.getMode());
            int alerts = 0;
            int missingUsage = 0;
            int attemptedCalls = 0;
            for (BenchmarkMetrics.SeedResult seed : run.getSeedResults()) {
                alerts += seed.isFound() ? 1 : 0;
                complete &= "COMPLETED".equals(seed.getDisposition());
            }
            int adjudicated = summary.getIntValue("truePositiveCases") + summary.getIntValue("falsePositiveCases");
            for (Object item : outcomes.getJSONArray(run.getMode())) {
                JSONObject outcome = (JSONObject) item;
                for (Object entry : outcome.getJSONArray("observations")) {
                    JSONObject observation = (JSONObject) entry;
                    attemptedCalls += Boolean.TRUE.equals(observation.getBoolean("callAttempted")) ? 1 : 0;
                    missingUsage += Boolean.TRUE.equals(observation.getBoolean("missingUsage")) ? 1 : 0;
                }
            }
            summary.put("reportedTokens", summary.get("tokens"));
            summary.put("attemptedCalls", attemptedCalls);
            summary.put("missingUsageCalls", missingUsage);
            summary.put("evaluationMode", System.getProperty("benchmark.replay.mode", "UNSPECIFIED"));
            if (missingUsage > 0 || attemptedCalls == 0) {
                summary.put("tokens", null);
                summary.put("tokensPerRecall", null);
            }
            summary.put("diagnosticCaseAlertPrecision", adjudicated == 0 ? null : summary.getIntValue("truePositiveCases") / (double) adjudicated);
            summary.put("caseAlertAdjudicationRate", alerts == 0 ? null : adjudicated / (double) alerts);
            summary.put("caseAlerts", alerts);
            summary.put("precision", null);
            summary.put("findingAdjudicationRate", null);
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> scope = (Map<String, Object>) root.get("scope");
        scope.put("legacyDisplayStatus", scope.get("displayStatus"));
        scope.put("historicalNote", scope.get("note"));
        scope.put("displayStatus", complete && selected > 0 ? "COMPLETE_LEGACY_DIAGNOSTIC" : "PARTIAL_LEGACY_DIAGNOSTIC");
        scope.put("semanticStatus", "NOT_INDEPENDENTLY_EVALUATED");
        scope.put("note", "历史标签与候选/弱锚点诊断；完整执行不等于独立语义验收。缺源码、调用失败、未决与未执行保留全集分母。");
        return new JSONObject(root);
    }

    static String digest(String text) {
        try {
            byte[] bytes = MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
            StringBuilder result = new StringBuilder();
            for (byte value : bytes) {
                result.append(String.format("%02x", value & 255));
            }
            return result.toString();
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
