package com.codeaudit.code_audit_backend.agent;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ConfigurationStaticVerifierTest {

    @TempDir
    Path tempDir;

    @Test
    void verifiesConfigurationCandidateWithEffectiveValueAndProvenance() throws Exception {
        Path artifact = artifact("config.zip",
                "src/main/resources/application.yml", ""
                        + "app:\n"
                        + "  password: 123456\n"
                        + "cors:\n"
                        + "  allowed-origins: \"*\"\n"
                        + "  allow-credentials: true\n");

        SecurityAgentCandidate candidate = candidate(artifact, "CONFIG_CORS_WILDCARD_WITH_CREDENTIALS");
        SecurityAgentVerifyResult result = new ConfigurationStaticVerifier()
                .verify(context(artifact), candidate);

        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), result.getStatus());
        assertEquals("CONFIG_CORS_WILDCARD_WITH_CREDENTIALS_CONFIRMED", result.getReasonCode());
    }

    @Test
    void verifiesSwaggerDocumentationEnabledInProduction() throws Exception {
        Path artifact = artifact("swagger-config.zip",
                "src/main/resources/application.yml", ""
                        + "spring:\n"
                        + "  profiles:\n"
                        + "    active: prod\n"
                        + "springdoc:\n"
                        + "  swagger-ui:\n"
                        + "    enabled: true\n");

        SecurityAgentCandidate candidate = candidate(artifact, "CONFIG_SWAGGER_DOCUMENTATION_EXPOSED");
        SecurityAgentVerifyResult result = new ConfigurationStaticVerifier()
                .verify(context(artifact), candidate);

        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), result.getStatus());
        assertEquals("CONFIG_SWAGGER_DOCUMENTATION_EXPOSED_CONFIRMED", result.getReasonCode());
    }

    @Test
    void returnsInconclusiveWhenConfigEvidenceLacksFinalValueProof() {
        JSONObject facts = new JSONObject();
        facts.put("configKey", "cors.allowed-origins");
        facts.put("profile", "prod");
        facts.put("profileMatched", false);
        facts.put("signal", "wildcard-origin");
        JSONObject bundle = new JSONObject();
        bundle.put("facts", facts);

        SecurityAgentCandidate candidate = SecurityAgentCandidate.builder()
                .module(SecurityAgentModules.CONFIG)
                .ruleKey("CONFIG_CORS_WILDCARD_ORIGIN")
                .ruleVersion("2026.07.1")
                .fingerprint("agent|test")
                .title("title")
                .severity("HIGH")
                .filePath("src/main/resources/application-prod.yml")
                .lineNumber(4)
                .confidence(0.9D)
                .evidenceLevel(SecurityAgentEvidenceLevel.E1.value())
                .verificationStatus(SecurityAgentVerificationStatus.STATIC_DETECTED.value())
                .description("desc")
                .recommendation("rec")
                .evidenceJson(bundle.toJSONString())
                .build();

        SecurityAgentVerifyResult result = new ConfigurationStaticVerifier()
                .verify(null, candidate);

        assertEquals(SecurityAgentVerificationStatus.INCONCLUSIVE.value(), result.getStatus());
        assertEquals("CONFIG_PROFILE_NOT_ACTIVE", result.getReasonCode());
    }

    @Test
    void returnsInconclusiveWhenRuleSemanticSignalDoesNotMatch() throws Exception {
        Path artifact = artifact("config-mismatch.zip",
                "src/main/resources/application.yml", "cors.allowed-origins: \"*\"\n");
        SecurityAgentCandidate candidate = candidate(artifact, "CONFIG_CORS_WILDCARD_ORIGIN");
        JSONObject bundle = JSON.parseObject(candidate.getEvidenceJson());
        bundle.getJSONObject("facts").put("signal", "literal-secret");
        bundle.getJSONObject("facts").put("effectiveValueSignal", "WEAK_LITERAL_SECRET");
        SecurityAgentCandidate mismatched = SecurityAgentCandidate.builder()
                .module(candidate.getModule())
                .ruleKey(candidate.getRuleKey())
                .ruleVersion(candidate.getRuleVersion())
                .fingerprint(candidate.getFingerprint())
                .title(candidate.getTitle())
                .severity(candidate.getSeverity())
                .filePath(candidate.getFilePath())
                .lineNumber(candidate.getLineNumber())
                .confidence(candidate.getConfidence())
                .evidenceLevel(candidate.getEvidenceLevel())
                .verificationStatus(candidate.getVerificationStatus())
                .description(candidate.getDescription())
                .recommendation(candidate.getRecommendation())
                .evidenceJson(bundle.toJSONString())
                .build();

        SecurityAgentVerifyResult result = new ConfigurationStaticVerifier()
                .verify(context(artifact), mismatched);

        assertEquals(SecurityAgentVerificationStatus.INCONCLUSIVE.value(), result.getStatus());
        assertEquals("CONFIG_RULE_SEMANTICS_UNCONFIRMED", result.getReasonCode());
    }

    private SecurityAgentAnalysisContext context(Path artifact) {
        return SecurityAgentAnalysisContext.builder()
                .projectId(7L)
                .auditTaskId(9L)
                .artifactPath(artifact)
                .artifactSha256("abc")
                .build();
    }

    private SecurityAgentCandidate candidate(Path artifact, String ruleKey) throws Exception {
        ConfigurationRiskAnalyzer analyzer = new ConfigurationRiskAnalyzer();
        List<SecurityAgentCandidate> findings = analyzer.analyze(context(artifact));
        return findings.stream()
                .filter(finding -> ruleKey.equals(finding.getRuleKey()))
                .findFirst()
                .orElseThrow(() -> new IllegalStateException("missing candidate: " + ruleKey));
    }

    private Path artifact(String name, String... entries) throws Exception {
        Path path = tempDir.resolve(name);
        try (OutputStream output = Files.newOutputStream(path);
             ZipOutputStream zip = new ZipOutputStream(output)) {
            for (int i = 0; i + 1 < entries.length; i += 2) {
                zip.putNextEntry(new ZipEntry(entries[i]));
                zip.write(entries[i + 1].getBytes(StandardCharsets.UTF_8));
                zip.closeEntry();
            }
        }
        return path;
    }
}
