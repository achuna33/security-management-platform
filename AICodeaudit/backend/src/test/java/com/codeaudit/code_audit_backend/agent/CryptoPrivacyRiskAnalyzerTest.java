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
import java.util.Set;
import java.util.stream.Collectors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CryptoPrivacyRiskAnalyzerTest {

    @TempDir
    Path tempDir;

    @Test
    void detectsCryptoTokenAndMaskingBypassRisksWithRedactedEvidence() throws Exception {
        Path artifact = tempDir.resolve("crypto-sample.zip");
        String source = "package demo;\n"
                + "class TokenCryptoService {\n"
                + "  void encrypt(String token) throws Exception {\n"
                + "    Cipher.getInstance(\"AES/ECB/PKCS5Padding\");\n"
                + "    new SecretKeySpec(\"hard-coded-key\".getBytes(), \"AES\");\n"
                + "    JWT.decode(token);\n"
                + "    logger.info(\"token={}\", token);\n"
                + "  }\n"
                + "  String maskPhone(String phone) {\n"
                + "    return phone;\n"
                + "  }\n"
                + "}\n";
        writeZip(artifact, "src/TokenCryptoService.java", source);

        CryptoPrivacyRiskAnalyzer analyzer = new CryptoPrivacyRiskAnalyzer();
        List<SecurityAgentCandidate> findings = analyzer.analyze(
                SecurityAgentAnalysisContext.builder()
                        .projectId(7L)
                        .auditTaskId(9L)
                        .artifactPath(artifact)
                        .build());

        Set<String> rules = findings.stream()
                .map(SecurityAgentCandidate::getRuleKey)
                .collect(Collectors.toSet());
        assertEquals(5, findings.size());
        assertTrue(rules.contains("CRYPTO_INSECURE_CIPHER"));
        assertTrue(rules.contains("CRYPTO_HARDCODED_KEY"));
        assertTrue(rules.contains("TOKEN_SIGNATURE_VERIFICATION_BYPASS"));
        assertTrue(rules.contains("PRIVACY_SENSITIVE_VALUE_LOGGED"));
        assertTrue(rules.contains("PRIVACY_MASKING_NOOP"));
        for (SecurityAgentCandidate finding : findings) {
            assertFalse(finding.getEvidenceJson().contains("hard-coded-key"));
            assertFalse(finding.getEvidenceJson().contains("token={}"));
            JSONObject evidence = JSON.parseObject(finding.getEvidenceJson());
            assertEquals("1.0", evidence.getString("schemaVersion"));
            assertEquals("E1", evidence.getString("evidenceLevel"));
            assertEquals("CRYPTO_PRIVACY", evidence.getString("module"));
            assertEquals(SecurityAgentVerificationStatus.STATIC_DETECTED.value(),
                    finding.getVerificationStatus());
        }
    }

    @Test
    void detectsTokenClaimValidationMissingAfterSignatureVerification() throws Exception {
        Path artifact = tempDir.resolve("token-claim-missing.zip");
        String source = "package demo;\n"
                + "class TokenService {\n"
                + "  Object authentication(String token) {\n"
                + "    String subject = JWT.require(algorithm).build().verify(token).getSubject();\n"
                + "    SecurityContextHolder.getContext().setAuthentication(subject);\n"
                + "    return subject;\n"
                + "  }\n"
                + "}\n";
        writeZip(artifact, "src/TokenService.java", source);

        CryptoPrivacyRiskAnalyzer analyzer = new CryptoPrivacyRiskAnalyzer();
        List<SecurityAgentCandidate> findings = analyzer.analyze(
                SecurityAgentAnalysisContext.builder()
                        .projectId(7L)
                        .auditTaskId(9L)
                        .artifactPath(artifact)
                        .build());

        Set<String> rules = findings.stream()
                .map(SecurityAgentCandidate::getRuleKey)
                .collect(Collectors.toSet());
        assertTrue(rules.contains("TOKEN_CLAIM_VALIDATION_MISSING"));
    }

    @Test
    void detectsSignatureVerifierThatAcceptsInvalidInput() throws Exception {
        Path artifact = tempDir.resolve("signature-bypass.zip");
        String source = "package demo;\n"
                + "class CallbackSignatureService {\n"
                + "  boolean verifySignature(String body, String signature) {\n"
                + "    return true;\n"
                + "  }\n"
                + "}\n";
        writeZip(artifact, "src/CallbackSignatureService.java", source);

        CryptoPrivacyRiskAnalyzer analyzer = new CryptoPrivacyRiskAnalyzer();
        List<SecurityAgentCandidate> findings = analyzer.analyze(
                SecurityAgentAnalysisContext.builder()
                        .projectId(7L)
                        .auditTaskId(9L)
                        .artifactPath(artifact)
                        .build());

        Set<String> rules = findings.stream()
                .map(SecurityAgentCandidate::getRuleKey)
                .collect(Collectors.toSet());
        assertTrue(rules.contains("SIGNATURE_INVALID_INPUT_ACCEPTED"));
    }

    @Test
    void detectsNimbusSignedJwtParseWithoutVerification() throws Exception {
        Path artifact = tempDir.resolve("nimbus-parse.zip");
        String source = "package demo;\n"
                + "import com.nimbusds.jwt.SignedJWT;\n"
                + "\n"
                + "class NimbusTokenService {\n"
                + "  String load(String token) throws Exception {\n"
                + "    return SignedJWT.parse(token).getJWTClaimsSet().getSubject();\n"
                + "  }\n"
                + "}\n";
        writeZip(artifact, "src/NimbusTokenService.java", source);

        CryptoPrivacyRiskAnalyzer analyzer = new CryptoPrivacyRiskAnalyzer();
        List<SecurityAgentCandidate> findings = analyzer.analyze(
                SecurityAgentAnalysisContext.builder()
                        .projectId(7L)
                        .auditTaskId(9L)
                        .artifactPath(artifact)
                        .build());

        Set<String> rules = findings.stream()
                .map(SecurityAgentCandidate::getRuleKey)
                .collect(Collectors.toSet());
        assertTrue(rules.contains("TOKEN_SIGNATURE_VERIFICATION_BYPASS"));
    }

    @Test
    void skipsNimbusDecodeCandidateWhenExplicitVerifierPresent() throws Exception {
        Path artifact = tempDir.resolve("nimbus-verified.zip");
        String source = "package demo;\n"
                + "import com.nimbusds.jose.JWSVerifier;\n"
                + "import com.nimbusds.jwt.SignedJWT;\n"
                + "\n"
                + "class NimbusTokenService {\n"
                + "  String load(String token, JWSVerifier verifier) throws Exception {\n"
                + "    SignedJWT jwt = SignedJWT.parse(token);\n"
                + "    if (!jwt.verify(verifier)) {\n"
                + "      return null;\n"
                + "    }\n"
                + "    return jwt.getJWTClaimsSet().getSubject();\n"
                + "  }\n"
                + "}\n";
        writeZip(artifact, "src/NimbusTokenService.java", source);

        CryptoPrivacyRiskAnalyzer analyzer = new CryptoPrivacyRiskAnalyzer();
        List<SecurityAgentCandidate> findings = analyzer.analyze(
                SecurityAgentAnalysisContext.builder()
                        .projectId(7L)
                        .auditTaskId(9L)
                        .artifactPath(artifact)
                        .build());

        Set<String> rules = findings.stream()
                .map(SecurityAgentCandidate::getRuleKey)
                .collect(Collectors.toSet());
        assertFalse(rules.contains("TOKEN_SIGNATURE_VERIFICATION_BYPASS"));
    }

    private void writeZip(Path path, String entryName, String content) throws Exception {
        try (OutputStream output = Files.newOutputStream(path);
             ZipOutputStream zip = new ZipOutputStream(output)) {
            zip.putNextEntry(new ZipEntry(entryName));
            zip.write(content.getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
    }
}
