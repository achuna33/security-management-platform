package com.codeaudit.code_audit_backend.agent;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;

class CryptoPrivacyStaticVerifierTest {

    @TempDir
    Path tempDir;

    @Test
    void verifiesMaskingMethodThatReturnsOriginalInput() throws Exception {
        Path artifact = artifact("mask-noop.zip",
                "src/demo/MaskService.java", ""
                        + "package demo;\n"
                        + "class MaskService {\n"
                        + "  String maskPhone(String phone) {\n"
                        + "    return phone;\n"
                        + "  }\n"
                        + "}\n");

        SecurityAgentVerifyResult result = new CryptoPrivacyStaticVerifier()
                .verify(context(artifact), candidate(artifact, "PRIVACY_MASKING_NOOP"));

        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), result.getStatus());
        assertEquals("PRIVACY_MASKING_NOOP_CONFIRMED", result.getReasonCode());
    }

    @Test
    void verifiesLiteralCryptoSecretCandidate() throws Exception {
        Path artifact = artifact("hardcoded-key.zip",
                "src/demo/CryptoService.java", ""
                        + "package demo;\n"
                        + "class CryptoService {\n"
                        + "  void encrypt(String token) throws Exception {\n"
                        + "    new SecretKeySpec(\"hard-coded-key\".getBytes(), \"AES\");\n"
                        + "  }\n"
                        + "}\n");

        SecurityAgentVerifyResult result = new CryptoPrivacyStaticVerifier()
                .verify(context(artifact), candidate(artifact, "CRYPTO_HARDCODED_KEY"));

        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), result.getStatus());
        assertEquals("CRYPTO_LITERAL_SECRET_CONFIRMED", result.getReasonCode());
    }

    @Test
    void disprovesSensitiveLogCandidateWhenLogUsesMaskingFunction() throws Exception {
        Path artifact = artifact("masked-log.zip",
                "src/demo/LogService.java", ""
                        + "package demo;\n"
                        + "class LogService {\n"
                        + "  void write(String password) {\n"
                        + "    logger.info(\"password={}\", mask(password));\n"
                        + "  }\n"
                        + "  String mask(String password) { return \"***\"; }\n"
                        + "}\n");

        SecurityAgentVerifyResult result = new CryptoPrivacyStaticVerifier()
                .verify(context(artifact), candidate(artifact, "PRIVACY_SENSITIVE_VALUE_LOGGED"));

        assertEquals(SecurityAgentVerificationStatus.DISPROVED.value(), result.getStatus());
        assertEquals("PRIVACY_LOG_REDACTED", result.getReasonCode());
    }

    @Test
    void verifiesSignatureMethodThatAcceptsInvalidInput() throws Exception {
        Path artifact = artifact("signature-bypass.zip",
                "src/demo/CallbackSignatureService.java", ""
                        + "package demo;\n"
                        + "class CallbackSignatureService {\n"
                        + "  boolean verifySignature(String body, String signature) {\n"
                        + "    return true;\n"
                        + "  }\n"
                        + "}\n");

        SecurityAgentVerifyResult result = new CryptoPrivacyStaticVerifier()
                .verify(context(artifact), candidate(artifact, "SIGNATURE_INVALID_INPUT_ACCEPTED"));

        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), result.getStatus());
        assertEquals("SIGNATURE_INVALID_INPUT_ACCEPTED_CONFIRMED", result.getReasonCode());
    }

    @Test
    void disprovesSignatureCandidateWhenComparisonExists() throws Exception {
        Path artifact = artifact("signature-present.zip",
                "src/demo/CallbackSignatureService.java", ""
                        + "package demo;\n"
                        + "class CallbackSignatureService {\n"
                        + "  boolean verifySignature(String body, String signature) {\n"
                        + "    String expected = sign(body);\n"
                        + "    return expected.equals(signature);\n"
                        + "  }\n"
                        + "  String sign(String body) { return body; }\n"
                        + "}\n");
        SecurityAgentCandidate candidate = SecurityAgentCandidate.builder()
                .module(SecurityAgentModules.CRYPTO_PRIVACY)
                .ruleKey("SIGNATURE_INVALID_INPUT_ACCEPTED")
                .fingerprint("test|signature-present")
                .filePath("src/demo/CallbackSignatureService.java")
                .lineNumber(3)
                .build();

        SecurityAgentVerifyResult result = new CryptoPrivacyStaticVerifier()
                .verify(context(artifact), candidate);

        assertEquals(SecurityAgentVerificationStatus.DISPROVED.value(), result.getStatus());
        assertEquals("SIGNATURE_VERIFICATION_PRESENT", result.getReasonCode());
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
        CryptoPrivacyRiskAnalyzer analyzer = new CryptoPrivacyRiskAnalyzer();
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
