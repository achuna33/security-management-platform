package com.codeaudit.code_audit_backend.analysis.quality;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.audit.SimpleAuditEngine;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultEngineJavaQualityBaselineTest {

    private static final String MANIFEST = "default-engine-quality/v1/manifest.json";

    @Test
    void versionedJavaCorpusProducesMeasuredReportWithoutInventingCoverage() throws Exception {
        DefaultEngineQualityBaselineManifest manifest = loadManifest();
        SimpleAuditEngine engine = new SimpleAuditEngine();
        Map<String, FindingVerdict> observations = new HashMap<String, FindingVerdict>();
        Map<String, Long> timings = new HashMap<String, Long>();

        long started = System.nanoTime();
        for (DefaultEngineQualityBaselineCase baselineCase : manifest.getCases()) {
            assertFixtureExists(baselineCase);
            long caseStarted = System.nanoTime();
            String source = readClasspath(baselineCase.getFixturePath());
            List<VulnerabilityDTO> findings = engine.auditArtifactSecurityRules(
                    source, "java", baselineCase.getFixturePath());
            observations.put(baselineCase.getCaseId(), hasType(findings, baselineCase.getRuleCode())
                    ? FindingVerdict.PROVEN : FindingVerdict.NOT_REACHABLE);
            timings.put(baselineCase.getCaseId(), nanosToMillis(System.nanoTime() - caseStarted));
        }

        DefaultEngineQualityBaselineReport report = DefaultEngineQualityBaselineRunner.evaluate(
                manifest.getBaselineVersion(),
                manifest.getEngineVersion(),
                manifest.getCases(),
                observations,
                timings,
                nanosToMillis(System.nanoTime() - started),
                manifest.getMinimumPrecision(),
                manifest.getMinimumRecall());

        DefaultEngineQualityBaselineReport.RuleMetrics sql = report.getRules().get("SQL_INJECTION");
        assertNotNull(sql);
        assertEquals(7, sql.getAnalyzedCaseCount());
        assertEquals(5, sql.getTruePositive());
        assertEquals(2, sql.getTrueNegative());
        assertEquals(0, sql.getFalsePositive());
        assertEquals(0, sql.getFalseNegative());
        assertEquals(1.0d, sql.getPrecision(), 0.0001d);
        assertEquals(1.0d, sql.getRecall(), 0.0001d);
        assertEquals(24, report.getTotalCaseCount());
        assertEquals(24, report.getAnalyzedCaseCount());
        assertEquals(0, report.getUncoveredCaseCount());
        assertEquals("lightweight-detector", report.getRunnerKind());
        assertFalse(report.isProductionEquivalent());
        assertEquals(Arrays.asList("fixture-text-read", "SimpleAuditEngine.auditArtifactSecurityRules"),
                report.getStagesExecuted());
        assertTrue(report.getUncoveredCaseIds().isEmpty());
        assertTrue(report.getRegressions().isEmpty());

        assertHealthyRule(report, "COMMAND_INJECTION", 8, 6, 2);
        assertHealthyRule(report, "PATH_TRAVERSAL", 3, 2, 1);
        assertHealthyRule(report, "ARBITRARY_FILE_WRITE", 3, 2, 1);
        assertHealthyRule(report, "UNSAFE_DESERIALIZATION", 3, 2, 1);
        assertTrue(report.isPassed(), "all lightweight detector cases are measured and meet quality thresholds");
    }

    @Test
    void manifestCoversRequiredRulesArtifactsAndSemanticShapes() throws Exception {
        DefaultEngineQualityBaselineManifest manifest = loadManifest();
        Set<String> ruleCodes = new HashSet<String>();
        Set<String> artifactKinds = new HashSet<String>();
        Set<String> categories = new HashSet<String>();
        Map<String, List<Boolean>> labelsByRule = new HashMap<String, List<Boolean>>();

        for (DefaultEngineQualityBaselineCase baselineCase : manifest.getCases()) {
            ruleCodes.add(baselineCase.getRuleCode());
            artifactKinds.add(baselineCase.getArtifactKind());
            categories.add(baselineCase.getCategory());
            labelsByRule.computeIfAbsent(baselineCase.getRuleCode(), key -> new ArrayList<Boolean>())
                    .add(Boolean.valueOf(baselineCase.isExpectedVulnerable()));
        }

        assertTrue(ruleCodes.contains("SQL_INJECTION"));
        assertTrue(ruleCodes.contains("COMMAND_INJECTION"));
        assertTrue(ruleCodes.contains("PATH_TRAVERSAL"));
        assertTrue(ruleCodes.contains("ARBITRARY_FILE_WRITE"));
        assertTrue(ruleCodes.contains("UNSAFE_DESERIALIZATION"));
        assertTrue(artifactKinds.contains("SOURCE"));
        assertTrue(artifactKinds.contains("CLASS"));
        assertTrue(artifactKinds.contains("JAR"));
        assertTrue(artifactKinds.contains("WAR"));
        assertTrue(artifactKinds.contains("SPRING_BOOT_NESTED_JAR"));
        assertTrue(artifactKinds.contains("MIXED"));
        assertTrue(categories.contains("single-method"));
        assertTrue(categories.contains("multi-hop"));
        assertTrue(categories.contains("overload"));
        assertTrue(categories.contains("polymorphism"));
        assertTrue(categories.contains("field-propagation"));
        assertTrue(categories.contains("collection-propagation"));
        assertTrue(categories.contains("sanitizer"));
        assertTrue(categories.contains("validator-negative"));
        assertTrue(categories.contains("exception-flow"));
        assertTrue(categories.contains("framework-entry"));
        for (Map.Entry<String, List<Boolean>> entry : labelsByRule.entrySet()) {
            assertTrue(entry.getValue().contains(Boolean.TRUE), entry.getKey() + " needs a positive fixture");
            assertTrue(entry.getValue().contains(Boolean.FALSE), entry.getKey() + " needs a negative fixture");
        }
    }

    private static DefaultEngineQualityBaselineManifest loadManifest() throws Exception {
        try (InputStream input = resource(MANIFEST)) {
            return new ObjectMapper().readValue(input, DefaultEngineQualityBaselineManifest.class);
        }
    }

    private static void assertFixtureExists(DefaultEngineQualityBaselineCase baselineCase) throws Exception {
        try (InputStream ignored = resource(baselineCase.getFixturePath())) {
            assertNotNull(ignored, baselineCase.getCaseId());
        }
    }

    private static String readClasspath(String path) throws Exception {
        try (InputStream input = resource(path)) {
            byte[] buffer = new byte[8192];
            java.io.ByteArrayOutputStream output = new java.io.ByteArrayOutputStream();
            int read;
            while ((read = input.read(buffer)) >= 0) {
                output.write(buffer, 0, read);
            }
            return new String(output.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    private static InputStream resource(String path) {
        InputStream input = Thread.currentThread().getContextClassLoader().getResourceAsStream(path);
        if (input == null) {
            throw new IllegalArgumentException("missing classpath fixture: " + path);
        }
        return input;
    }

    private static boolean hasType(List<VulnerabilityDTO> findings, String expectedType) {
        if (findings == null) {
            return false;
        }
        for (VulnerabilityDTO finding : findings) {
            if (finding != null && expectedType.equals(finding.getType())) {
                return true;
            }
        }
        return false;
    }

    private static void assertHealthyRule(DefaultEngineQualityBaselineReport report,
                                          String ruleCode,
                                          int analyzedCases,
                                          int truePositives,
                                          int trueNegatives) {
        DefaultEngineQualityBaselineReport.RuleMetrics metrics = report.getRules().get(ruleCode);
        assertNotNull(metrics, ruleCode);
        assertEquals(analyzedCases, metrics.getAnalyzedCaseCount(), ruleCode);
        assertEquals(truePositives, metrics.getTruePositive(), ruleCode);
        assertEquals(0, metrics.getFalsePositive(), ruleCode);
        assertEquals(0, metrics.getFalseNegative(), ruleCode);
        assertEquals(trueNegatives, metrics.getTrueNegative(), ruleCode);
        assertEquals(1.0d, metrics.getPrecision(), 0.0001d, ruleCode);
        assertEquals(1.0d, metrics.getRecall(), 0.0001d, ruleCode);
    }

    private static long nanosToMillis(long nanos) {
        return Math.max(0L, nanos / 1_000_000L);
    }
}
