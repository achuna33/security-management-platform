package com.codeaudit.javaanalysisworker.analysis;

import com.codeaudit.javaanalysisworker.dto.AnalysisRequest;
import com.codeaudit.javaanalysisworker.dto.AnalysisResult;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

class JavaDeepProofQualityBaselineTest {

    @Test
    void curatedCommandInjectionBaselineHasNoProofRegression() throws Exception {
        List<BaselineCase> cases = Arrays.asList(
                vulnerable("direct", "String cmd = request.getParameter(\"cmd\");",
                        "Runtime.getRuntime().exec(cmd);"),
                vulnerable("alias", "String cmd = request.getParameter(\"cmd\");\n    String next = cmd;",
                        "Runtime.getRuntime().exec(next);"),
                vulnerable("collection", "String cmd = request.getParameter(\"cmd\");\n    "
                                + "java.util.List<String> values = new java.util.ArrayList<String>();\n    values.add(cmd);",
                        "Runtime.getRuntime().exec(values.get(0));"),
                safe("constant", "String cmd = \"safe\";", "Runtime.getRuntime().exec(cmd);"),
                safe("sanitized", "String cmd = request.getParameter(\"cmd\");\n    String safe = escapeHtml(cmd);",
                        "Runtime.getRuntime().exec(safe);"),
                safe("future-taint", "String cmd = \"safe\";", "Runtime.getRuntime().exec(cmd);\n    "
                        + "cmd = request.getParameter(\"cmd\");"),
                safe("no-sink", "String cmd = request.getParameter(\"cmd\");", "audit(cmd);"));

        int truePositive = 0;
        int falsePositive = 0;
        int falseNegative = 0;
        int trueNegative = 0;
        for (BaselineCase baselineCase : cases) {
            boolean proven = hasProvenFinding(analyze(baselineCase));
            if (baselineCase.vulnerable && proven) {
                truePositive++;
            } else if (!baselineCase.vulnerable && proven) {
                falsePositive++;
            } else if (baselineCase.vulnerable) {
                falseNegative++;
            } else {
                trueNegative++;
            }
        }

        assertEquals(3, truePositive);
        assertEquals(0, falsePositive);
        assertEquals(0, falseNegative);
        assertEquals(4, trueNegative);
        assertEquals(1.0d, ratio(truePositive, truePositive + falsePositive), 0.0001d, "precision");
        assertEquals(1.0d, ratio(truePositive, truePositive + falseNegative), 0.0001d, "recall");
    }

    private AnalysisResult analyze(BaselineCase baselineCase) throws Exception {
        String code = "class BaselineDemo {\n"
                + "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")\n"
                + "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {\n"
                + "    " + baselineCase.setup + "\n"
                + "    " + baselineCase.action + "\n"
                + "  }\n"
                + "  String escapeHtml(String value) { return value; }\n"
                + "  void audit(String value) {}\n"
                + "}";

        Map<String, Object> rule = new HashMap<String, Object>();
        rule.put("ruleCode", "sast:1001");
        rule.put("name", "command injection baseline");
        rule.put("severity", "HIGH");
        rule.put("type", "command_injection");
        rule.put("kind", "SINK_TAINT");
        rule.put("sinkPatterns", Collections.singletonList("Runtime\\.getRuntime\\(\\)\\.exec"));
        rule.put("sanitizerPatterns", Collections.singletonList("escapeHtml"));

        Map<String, Object> rulePack = new HashMap<String, Object>();
        rulePack.put("schemaVersion", "java-deep-rule-pack/v1");
        rulePack.put("version", "proof-quality-baseline-v1");
        rulePack.put("rules", Collections.singletonList(rule));

        Map<String, Object> inline = new HashMap<String, Object>();
        inline.put("path", baselineCase.name + ".java");
        inline.put("content", code);

        Map<String, Object> analyzerOptions = new HashMap<String, Object>();
        analyzerOptions.put("rulePack", rulePack);
        analyzerOptions.put("inlineTextArtifacts", Collections.singletonList(inline));

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("baseline:JAVA_DEEP:" + baselineCase.name);
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setAnalyzerOptions(analyzerOptions);
        return new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()).analyze(request);
    }

    private boolean hasProvenFinding(AnalysisResult result) {
        if (result == null || result.getLegacyRuleResults() == null) {
            return false;
        }
        List<Map<String, Object>> findings = new ArrayList<Map<String, Object>>();
        for (List<Map<String, Object>> group : result.getLegacyRuleResults().values()) {
            if (group != null) {
                findings.addAll(group);
            }
        }
        for (Map<String, Object> finding : findings) {
            if ("PROVEN".equals(finding.get("proofStatus"))) {
                return true;
            }
        }
        return false;
    }

    private double ratio(int numerator, int denominator) {
        return denominator == 0 ? 0.0d : (double) numerator / (double) denominator;
    }

    private static BaselineCase vulnerable(String name, String setup, String action) {
        return new BaselineCase(name, true, setup, action);
    }

    private static BaselineCase safe(String name, String setup, String action) {
        return new BaselineCase(name, false, setup, action);
    }

    private static final class BaselineCase {
        private final String name;
        private final boolean vulnerable;
        private final String setup;
        private final String action;

        private BaselineCase(String name, boolean vulnerable, String setup, String action) {
            this.name = name;
            this.vulnerable = vulnerable;
            this.setup = setup;
            this.action = action;
        }
    }
}
