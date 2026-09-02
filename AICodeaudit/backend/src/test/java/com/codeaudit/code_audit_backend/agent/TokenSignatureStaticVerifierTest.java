package com.codeaudit.code_audit_backend.agent;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Collectors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TokenSignatureStaticVerifierTest {

    @TempDir
    Path tempDir;

    @Test
    void verifiesTokenDecodePathWhenClaimsFlowDirectlyIntoTrust() throws Exception {
        Path artifact = artifact("token-bypass.zip",
                "src/demo/TokenService.java", ""
                        + "package demo;\n"
                        + "class TokenService {\n"
                        + "  private UserService userService;\n"
                        + "  String load(String token) {\n"
                        + "    String subject = JWT.decode(token).getSubject();\n"
                        + "    return userService.load(subject);\n"
                        + "  }\n"
                        + "}\n");

        SecurityAgentCandidate candidate = candidate(artifact, "TOKEN_SIGNATURE_VERIFICATION_BYPASS");
        SecurityAgentVerifyResult result = new TokenSignatureStaticVerifier()
                .verify(context(artifact), candidate);

        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), result.getStatus());
        assertEquals("TOKEN_SIGNATURE_BYPASS_CONFIRMED", result.getReasonCode());
        assertTrue(result.getFacts().toString().contains("trustObserved"));
    }

    @Test
    void returnsInconclusiveWhenExplicitVerificationAppearsInWindow() throws Exception {
        Path artifact = artifact("token-verification.zip",
                "src/demo/TokenService.java", ""
                        + "package demo;\n"
                        + "class TokenService {\n"
                        + "  String load(String token) {\n"
                        + "    String subject = JWT.decode(token).getSubject();\n"
                        + "    JWT.require(algorithm).build().verify(token);\n"
                        + "    return subject;\n"
                        + "  }\n"
                        + "}\n");

        SecurityAgentCandidate candidate = candidate(artifact, "TOKEN_SIGNATURE_VERIFICATION_BYPASS");
        SecurityAgentVerifyResult result = new TokenSignatureStaticVerifier()
                .verify(context(artifact), candidate);

        assertEquals(SecurityAgentVerificationStatus.INCONCLUSIVE.value(), result.getStatus());
        assertEquals("TOKEN_VERIFICATION_PRESENT", result.getReasonCode());
    }

    @Test
    void disprovesUnsignedAlgorithmWhenCodeRejectsNone() throws Exception {
        Path artifact = artifact("token-none.zip",
                "src/demo/TokenService.java", ""
                        + "package demo;\n"
                        + "class TokenService {\n"
                        + "  String load(String token, String alg) {\n"
                        + "    if (\"none\".equals(alg)) {\n"
                        + "      throw new IllegalArgumentException(\"none is not allowed\");\n"
                        + "    }\n"
                        + "    return JWT.decode(token).getSubject();\n"
                        + "  }\n"
                        + "}\n");

        SecurityAgentCandidate candidate = candidate(artifact, "TOKEN_UNSIGNED_ALGORITHM_ALLOWED");
        SecurityAgentVerifyResult result = new TokenSignatureStaticVerifier()
                .verify(context(artifact), candidate);

        assertEquals(SecurityAgentVerificationStatus.DISPROVED.value(), result.getStatus());
        assertEquals("TOKEN_UNSIGNED_ALGORITHM_REJECTED", result.getReasonCode());
    }

    @Test
    void verifiesMissingClaimValidationAfterSignatureVerification() throws Exception {
        Path artifact = artifact("token-claim-missing.zip",
                "src/demo/TokenService.java", ""
                        + "package demo;\n"
                        + "class TokenService {\n"
                        + "  Object authentication(String token) {\n"
                        + "    String subject = JWT.require(algorithm).build().verify(token).getSubject();\n"
                        + "    SecurityContextHolder.getContext().setAuthentication(subject);\n"
                        + "    return subject;\n"
                        + "  }\n"
                        + "}\n");

        SecurityAgentCandidate candidate = candidate(artifact, "TOKEN_CLAIM_VALIDATION_MISSING");
        SecurityAgentVerifyResult result = new TokenSignatureStaticVerifier()
                .verify(context(artifact), candidate);

        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), result.getStatus());
        assertEquals("TOKEN_CLAIM_VALIDATION_MISSING_CONFIRMED", result.getReasonCode());
        assertTrue(result.getFacts().toString().contains("claimValidationObserved=false"));
    }

    @Test
    void disprovesMissingClaimValidationWhenRequiredClaimsAreChecked() throws Exception {
        Path artifact = artifact("token-claim-present.zip",
                "src/demo/TokenService.java", ""
                        + "package demo;\n"
                        + "class TokenService {\n"
                        + "  Object authentication(String token) {\n"
                        + "    String subject = JWT.require(algorithm).withIssuer(\"issuer\").build().verify(token).getSubject();\n"
                        + "    SecurityContextHolder.getContext().setAuthentication(subject);\n"
                        + "    return subject;\n"
                        + "  }\n"
                        + "}\n");

        SecurityAgentCandidate candidate = SecurityAgentCandidate.builder()
                .module(SecurityAgentModules.CRYPTO_PRIVACY)
                .ruleKey("TOKEN_CLAIM_VALIDATION_MISSING")
                .fingerprint("test|token-claim-present")
                .filePath("src/demo/TokenService.java")
                .lineNumber(4)
                .build();
        SecurityAgentVerifyResult result = new TokenSignatureStaticVerifier()
                .verify(context(artifact), candidate);

        assertEquals(SecurityAgentVerificationStatus.DISPROVED.value(), result.getStatus());
        assertEquals("TOKEN_CLAIM_VALIDATION_PRESENT", result.getReasonCode());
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
