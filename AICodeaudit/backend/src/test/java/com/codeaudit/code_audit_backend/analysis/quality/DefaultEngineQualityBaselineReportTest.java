package com.codeaudit.code_audit_backend.analysis.quality;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.audit.SimpleAuditEngine;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Surefire entrypoint used by scripts/run-default-engine-quality-baseline.sh. */
class DefaultEngineQualityBaselineReportTest {

    private static final String MANIFEST = "default-engine-quality/v1/manifest.json";
    private static final String REFERENCE = "default-engine-quality/v1/reference.json";

    @Test
    void writesMachineReadableQualityReport() throws Exception {
        Path output = Paths.get("target/default-engine-quality-report.json");
        ObjectMapper mapper = new ObjectMapper();
        DefaultEngineQualityBaselineManifest manifest;
        try (InputStream input = resource(MANIFEST)) {
            manifest = mapper.readValue(input, DefaultEngineQualityBaselineManifest.class);
        }

        Map<String, FindingVerdict> observations = new HashMap<String, FindingVerdict>();
        Map<String, Long> timings = new HashMap<String, Long>();
        SimpleAuditEngine engine = new SimpleAuditEngine();
        long started = System.nanoTime();
        for (DefaultEngineQualityBaselineCase baselineCase : manifest.getCases()) {
            long caseStarted = System.nanoTime();
            String source = readClasspath(baselineCase.getFixturePath());
            List<VulnerabilityDTO> findings = engine.auditArtifactSecurityRules(
                    source, "java", baselineCase.getFixturePath());
            observations.put(baselineCase.getCaseId(), containsRule(findings, baselineCase.getRuleCode())
                    ? FindingVerdict.PROVEN : FindingVerdict.NOT_REACHABLE);
            timings.put(baselineCase.getCaseId(), nanosToMillis(System.nanoTime() - caseStarted));
        }

        DefaultEngineQualityBaselineReport report = DefaultEngineQualityBaselineRunner.evaluate(
                manifest.getBaselineVersion(), manifest.getEngineVersion(), manifest.getCases(), observations,
                timings, nanosToMillis(System.nanoTime() - started),
                manifest.getMinimumPrecision(), manifest.getMinimumRecall());
        DefaultEngineQualityBaselineReference reference;
        try (InputStream input = resource(REFERENCE)) {
            reference = mapper.readValue(input, DefaultEngineQualityBaselineReference.class);
        }
        report = report.withComparison(reference.getBaselineVersion(),
                DefaultEngineQualityBaselineRunner.compare(report, reference));
        Path parent = output.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        mapper.writerWithDefaultPrettyPrinter().writeValue(output.toFile(), report);
        assertTrue(Files.size(output) > 0L);
        assertEquals(22, report.getTotalCaseCount());
        assertEquals(22, report.getAnalyzedCaseCount());
        assertEquals(0, report.getUncoveredCaseCount());
        assertEquals("lightweight-detector", report.getRunnerKind());
        assertFalse(report.isProductionEquivalent());
        assertEquals(Arrays.asList("fixture-text-read", "SimpleAuditEngine.auditArtifactSecurityRules"),
                report.getStagesExecuted());
        assertEquals(reference.getBaselineVersion(), report.getRelativeToVersion());
        assertEquals(5, report.getRelativeRuleDeltas().size());
        assertTrue(report.isPassed());
    }

    private static boolean containsRule(List<VulnerabilityDTO> findings, String ruleCode) {
        if (findings == null) {
            return false;
        }
        for (VulnerabilityDTO finding : findings) {
            if (finding != null && ruleCode.equals(finding.getType())) {
                return true;
            }
        }
        return false;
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

    private static long nanosToMillis(long nanos) {
        return Math.max(0L, nanos / 1_000_000L);
    }
}
