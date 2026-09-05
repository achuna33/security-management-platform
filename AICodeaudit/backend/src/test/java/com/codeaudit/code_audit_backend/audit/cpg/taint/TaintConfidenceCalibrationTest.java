package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * 标注样本集回归（校准体系 P3）：重放 {@code taint-calibration/confidence-samples.json}
 * 中标注的链轨迹，断言聚合可信度与期望分数一致。
 *
 * <p>调整评分公式、入口基础分或进度口径后，分数分布变化会在本测试显式暴露——
 * 更新样本集期望前必须确认变化是校准意图而非回归。</p>
 */
class TaintConfidenceCalibrationTest {

    private static final String SAMPLES = "/taint-calibration/confidence-samples.json";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Test
    void labeledSamplesReproduceExpectedScores() throws Exception {
        JsonNode root;
        try (InputStream in = TaintConfidenceCalibrationTest.class.getResourceAsStream(SAMPLES)) {
            assertNotNull(in, "标注样本集缺失: " + SAMPLES);
            root = MAPPER.readTree(in);
        }
        JsonNode cases = root.get("cases");
        assertTrue(cases != null && cases.isArray() && cases.size() > 0, "样本集为空");

        List<String> mismatches = new ArrayList<String>();
        for (JsonNode sampleCase : cases) {
            String name = sampleCase.get("name").asText();
            double expected = sampleCase.get("expectedScore").asDouble();
            Double actual = replay(sampleCase);
            if (actual == null || Math.abs(actual.doubleValue() - expected) > 1e-9) {
                mismatches.add(name + " 期望=" + expected + " 实际=" + actual
                        + "（" + sampleCase.path("note").asText("") + "）");
            }
        }
        if (!mismatches.isEmpty()) {
            fail("评分公式与标注样本集不一致（调整公式后需重新校准样本）:\n - "
                    + String.join("\n - ", mismatches));
        }
    }

    /** 按样本描述重放链轨迹并返回聚合可信度。 */
    private static Double replay(JsonNode sampleCase) {
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        String findingKey = "calibration:" + sampleCase.get("name").asText() + ":1";
        for (JsonNode chainSpec : sampleCase.get("chains")) {
            ChainTrace trace = new ChainTrace(1L, findingKey, chainSpec.path("totalHops").asInt(0));
            if (chainSpec.hasNonNull("sourceKind")) {
                trace.setSourceKind(chainSpec.get("sourceKind").asText());
            }
            if (chainSpec.path("entryAssumed").asBoolean(false)) {
                trace.setEntryAssumed(true);
            }
            int propagated = chainSpec.path("propagatedHops").asInt(0);
            for (int i = 0; i < propagated; i++) {
                trace.markHopPropagated();
            }
            if (chainSpec.path("fullyPropagated").asBoolean(false)) {
                trace.setFullyPropagated(true);
            } else {
                trace.markBroken(propagated);
            }
            if (chainSpec.path("sinkConfirmed").asBoolean(false)) {
                trace.setSinkConfirmed(true);
            }
            if (chainSpec.hasNonNull("verdict")) {
                trace.setVerdict(com.codeaudit.code_audit_backend.analysis.FindingVerdict
                        .valueOf(chainSpec.get("verdict").asText()));
            }
            for (JsonNode cause : chainSpec.path("bindingCauses")) {
                trace.recordBindingCause(cause.asText());
            }
            TaintTrackingReport.recordTrace(summaries, trace);
        }
        TaintConfidencePolicy.ChainTraceSummary summary =
                summaries.get(TaintFindingKeys.qualified(1L, findingKey));
        return TaintConfidencePolicy.resolveConfidence(summary);
    }
}
