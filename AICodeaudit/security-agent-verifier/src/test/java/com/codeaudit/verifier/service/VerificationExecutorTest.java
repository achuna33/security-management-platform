package com.codeaudit.verifier.service;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.verifier.analysis.SourceReader;
import com.codeaudit.verifier.model.CandidateDto;
import com.codeaudit.verifier.model.VerifyRequest;
import com.codeaudit.verifier.model.VerifyResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

class VerificationExecutorTest {

    @TempDir
    Path tempDir;

    @Test
    void verifiesEffectiveConfigCandidate() throws Exception {
        VerificationExecutor executor = executor();
        VerifyRequest request = request("CONFIG", "CONFIG_CORS_WILDCARD_ORIGIN", "src/main/resources/application.yml", 1);
        request.setArtifactPath(artifact("config.zip",
                "src/main/resources/application.yml", "cors.allowed-origins=*\n").toString());
        request.getCandidate().setEvidenceJson(configEvidence());

        VerifyResult result = executor.verify(request);

        assertEquals("VERIFIED", result.getStatus());
        assertEquals("CONFIG_CORS_WILDCARD_ORIGIN_CONFIRMED", result.getReasonCode());
    }

    @Test
    void verifiesTokenDecodeTrustPathWithoutSignatureCheck() throws Exception {
        VerificationExecutor executor = executor();
        VerifyRequest request = request("CRYPTO_PRIVACY", "TOKEN_SIGNATURE_VERIFICATION_BYPASS",
                "src/demo/TokenService.java", 4);
        request.setArtifactPath(artifact("token.zip",
                "src/demo/TokenService.java", ""
                        + "import com.auth0.jwt.JWT;\n"
                        + "\n"
                        + "class TokenService {\n"
                        + "  String load(String token) {\n"
                        + "    String subject = JWT.decode(token).getSubject();\n"
                        + "    return subject;\n"
                        + "  }\n"
                        + "}\n").toString());

        VerifyResult result = executor.verify(request);

        assertEquals("VERIFIED", result.getStatus());
        assertEquals("TOKEN_SIGNATURE_BYPASS_REPRODUCED", result.getReasonCode());
        assertEquals("E4", result.getEvidenceLevel());
        assertEquals("JWT_SIGNATURE_BYPASS_DYNAMIC", result.getFacts().get("dynamicHarnessTemplate"));
        assertEquals("PROCESS_HARNESS", result.getFacts().get("dynamicHarnessMode"));
    }

    @Test
    void reproducesJjwtParseClaimsJwtTrustPathWithoutSignatureCheck() throws Exception {
        VerificationExecutor executor = executor();
        VerifyRequest request = request("CRYPTO_PRIVACY", "TOKEN_SIGNATURE_VERIFICATION_BYPASS",
                "src/demo/JjwtTokenService.java", 5);
        request.setArtifactPath(artifact("jjwt-token.zip",
                "src/demo/JjwtTokenService.java", ""
                        + "import io.jsonwebtoken.Jwts;\n"
                        + "\n"
                        + "class JjwtTokenService {\n"
                        + "  String load(String token) {\n"
                        + "    String subject = Jwts.parserBuilder().build().parseClaimsJwt(token).getBody().getSubject();\n"
                        + "    return subject;\n"
                        + "  }\n"
                        + "}\n").toString());

        VerifyResult result = executor.verify(request);

        assertEquals("VERIFIED", result.getStatus());
        assertEquals("E4", result.getEvidenceLevel());
        assertEquals("TOKEN_SIGNATURE_BYPASS_REPRODUCED", result.getReasonCode());
        assertEquals("JWT_SIGNATURE_BYPASS_DYNAMIC", result.getFacts().get("dynamicHarnessTemplate"));
    }

    @Test
    void verifiesMaskingNoop() throws Exception {
        VerificationExecutor executor = executor();
        VerifyRequest request = request("CRYPTO_PRIVACY", "PRIVACY_MASKING_NOOP",
                "src/demo/MaskService.java", 3);
        request.setArtifactPath(artifact("mask.zip",
                "src/demo/MaskService.java", ""
                        + "class MaskService {\n"
                        + "  String maskPhone(String phone) {\n"
                        + "    return phone;\n"
                        + "  }\n"
                        + "}\n").toString());

        VerifyResult result = executor.verify(request);

        assertEquals("VERIFIED", result.getStatus());
        assertEquals("PRIVACY_MASKING_NOOP_REPRODUCED", result.getReasonCode());
        assertEquals("E4", result.getEvidenceLevel());
        assertEquals("MASKING_PROPERTY_TEST", result.getFacts().get("harnessTemplate"));
        assertEquals("STATIC_PROPERTY_HARNESS", result.getFacts().get("harnessMode"));
        assertEquals("MASKING_PROPERTY_TEST_DYNAMIC", result.getFacts().get("dynamicHarnessTemplate"));
        assertEquals("PROCESS_HARNESS", result.getFacts().get("dynamicHarnessMode"));
        assertNotNull(result.getFacts().get("harnessOutput"));
    }

    @Test
    void recordsJwtNoneMutationHarnessFactsWithoutE4Upgrade() throws Exception {
        VerificationExecutor executor = executor();
        VerifyRequest request = request("CRYPTO_PRIVACY", "TOKEN_UNSIGNED_ALGORITHM_ALLOWED",
                "src/demo/TokenService.java", 3);
        request.setArtifactPath(artifact("token-none.zip",
                "src/demo/TokenService.java", ""
                        + "class TokenService {\n"
                        + "  void alg(String alg) {\n"
                        + "    if (\"none\".equals(alg)) {\n"
                        + "      loadToken(alg);\n"
                        + "    }\n"
                        + "  }\n"
                        + "}\n").toString());

        VerifyResult result = executor.verify(request);

        assertEquals("VERIFIED", result.getStatus());
        assertEquals("E3", result.getEvidenceLevel());
        assertEquals("TOKEN_UNSIGNED_ALGORITHM_ALLOWED", result.getReasonCode());
        assertEquals("JWT_ALGORITHM_MUTATION", result.getFacts().get("harnessTemplate"));
        assertEquals("STATIC_PROPERTY_HARNESS", result.getFacts().get("harnessMode"));
    }

    @Test
    void reproducesUnsignedAlgorithmAllowedByPolicyMethod() throws Exception {
        VerificationExecutor executor = executor();
        VerifyRequest request = request("CRYPTO_PRIVACY", "TOKEN_UNSIGNED_ALGORITHM_ALLOWED",
                "src/demo/TokenPolicy.java", 5);
        request.setArtifactPath(artifact("token-none-policy.zip",
                "src/demo/TokenPolicy.java", ""
                        + "import java.util.Arrays;\n"
                        + "\n"
                        + "class TokenPolicy {\n"
                        + "  boolean allow(String alg) {\n"
                        + "    return Arrays.asList(\"HS256\", \"none\").contains(alg);\n"
                        + "  }\n"
                        + "}\n").toString());

        VerifyResult result = executor.verify(request);

        assertEquals("VERIFIED", result.getStatus());
        assertEquals("E4", result.getEvidenceLevel());
        assertEquals("TOKEN_UNSIGNED_ALGORITHM_ALLOWED_REPRODUCED", result.getReasonCode());
        assertEquals("JWT_UNSIGNED_ALGORITHM_DYNAMIC", result.getFacts().get("dynamicHarnessTemplate"));
    }

    @Test
    void verifiesTokenClaimValidationMissing() throws Exception {
        VerificationExecutor executor = executor();
        VerifyRequest request = request("CRYPTO_PRIVACY", "TOKEN_CLAIM_VALIDATION_MISSING",
                "src/demo/TokenService.java", 8);
        request.setArtifactPath(artifact("token-claim-worker.zip",
                "src/demo/TokenService.java", ""
                        + "import com.auth0.jwt.JWT;\n"
                        + "import com.auth0.jwt.algorithms.Algorithm;\n"
                        + "\n"
                        + "class TokenService {\n"
                        + "  String authentication(String token) {\n"
                        + "    Algorithm algorithm = Algorithm.HMAC256(\"local-test-secret\");\n"
                        + "    String subject = JWT.require(algorithm).build().verify(token).getSubject();\n"
                        + "    return subject;\n"
                        + "  }\n"
                        + "}\n").toString());

        VerifyResult result = executor.verify(request);

        assertEquals("VERIFIED", result.getStatus());
        assertEquals("E4", result.getEvidenceLevel());
        assertEquals("TOKEN_CLAIM_VALIDATION_MISSING_REPRODUCED", result.getReasonCode());
        assertEquals("JWT_CLAIM_VALIDATION_DYNAMIC", result.getFacts().get("dynamicHarnessTemplate"));
    }

    @Test
    void reproducesStaticIvCiphertextReuse() throws Exception {
        VerificationExecutor executor = executor();
        VerifyRequest request = request("CRYPTO_PRIVACY", "CRYPTO_STATIC_IV",
                "src/demo/CryptoService.java", 10);
        request.setArtifactPath(artifact("static-iv.zip",
                "src/demo/CryptoService.java", ""
                        + "import java.nio.charset.StandardCharsets;\n"
                        + "import javax.crypto.Cipher;\n"
                        + "import javax.crypto.spec.IvParameterSpec;\n"
                        + "import javax.crypto.spec.SecretKeySpec;\n"
                        + "\n"
                        + "class CryptoService {\n"
                        + "  byte[] encrypt(byte[] input) throws Exception {\n"
                        + "    Cipher cipher = Cipher.getInstance(\"AES/CBC/PKCS5Padding\");\n"
                        + "    SecretKeySpec key = new SecretKeySpec(\"0123456789abcdef\".getBytes(StandardCharsets.UTF_8), \"AES\");\n"
                        + "    IvParameterSpec iv = new IvParameterSpec(\"1234567890abcdef\".getBytes(StandardCharsets.UTF_8));\n"
                        + "    cipher.init(Cipher.ENCRYPT_MODE, key, iv);\n"
                        + "    return cipher.doFinal(input);\n"
                        + "  }\n"
                        + "}\n").toString());

        VerifyResult result = executor.verify(request);

        assertEquals("VERIFIED", result.getStatus());
        assertEquals("E4", result.getEvidenceLevel());
        assertEquals("CRYPTO_STATIC_IV_REUSE_REPRODUCED", result.getReasonCode());
        assertEquals("CRYPTO_STATIC_IV_REPEAT_INPUT_DYNAMIC",
                result.getFacts().get("dynamicHarnessTemplate"));
    }

    @Test
    void reproducesSignatureInvalidInputAccepted() throws Exception {
        VerificationExecutor executor = executor();
        VerifyRequest request = request("CRYPTO_PRIVACY", "SIGNATURE_INVALID_INPUT_ACCEPTED",
                "src/demo/CallbackSignatureService.java", 3);
        request.setArtifactPath(artifact("signature-invalid.zip",
                "src/demo/CallbackSignatureService.java", ""
                        + "class CallbackSignatureService {\n"
                        + "  boolean verifySignature(String body, String signature) {\n"
                        + "    return true;\n"
                        + "  }\n"
                        + "}\n").toString());

        VerifyResult result = executor.verify(request);

        assertEquals("VERIFIED", result.getStatus());
        assertEquals("E4", result.getEvidenceLevel());
        assertEquals("SIGNATURE_INVALID_INPUT_ACCEPTED_REPRODUCED", result.getReasonCode());
        assertEquals("SIGNATURE_INVALID_INPUT_DYNAMIC",
                result.getFacts().get("dynamicHarnessTemplate"));
    }

    @Test
    void reproducesExpiredTokenAcceptedWhenOnlyClaimPresenceChecked() throws Exception {
        VerificationExecutor executor = executor();
        VerifyRequest request = request("CRYPTO_PRIVACY", "TOKEN_CLAIM_VALIDATION_MISSING",
                "src/demo/TokenService.java", 5);
        request.setArtifactPath(artifact("token-claim-expired.zip",
                "src/demo/TokenService.java", ""
                        + "import io.jsonwebtoken.Claims;\n"
                        + "import io.jsonwebtoken.Jwts;\n"
                        + "\n"
                        + "class TokenService {\n"
                        + "  String authentication(String token) {\n"
                        + "    Claims claims = Jwts.parserBuilder().requireIssuer(\"my-iss\").build()\n"
                        + "        .parseClaimsJwt(token).getBody();\n"
                        + "    return claims.getSubject();\n"
                        + "  }\n"
                        + "}\n").toString());

        VerifyResult result = executor.verify(request);

        assertEquals("VERIFIED", result.getStatus());
        assertEquals("E4", result.getEvidenceLevel());
        assertEquals("TOKEN_EXPIRED_ACCEPTED_REPRODUCED", result.getReasonCode());
        assertEquals("JWT_EXPIRED_CLAIM_DYNAMIC",
                result.getFacts().get("expiredTokenHarnessTemplate"));
        assertEquals(Boolean.TRUE, result.getFacts().get("expiredTokenAccepted"));
    }

    @Test
    void keepsClaimValidationDisprovedWhenExpirationEnforced() throws Exception {
        VerificationExecutor executor = executor();
        VerifyRequest request = request("CRYPTO_PRIVACY", "TOKEN_CLAIM_VALIDATION_MISSING",
                "src/demo/TokenService.java", 5);
        request.setArtifactPath(artifact("token-claim-expiry-checked.zip",
                "src/demo/TokenService.java", ""
                        + "import io.jsonwebtoken.Claims;\n"
                        + "import io.jsonwebtoken.Jwts;\n"
                        + "\n"
                        + "class TokenService {\n"
                        + "  String authentication(String token) {\n"
                        + "    Claims claims = Jwts.parserBuilder().setSigningKey(\"k\").build()\n"
                        + "        .parseClaimsJws(token).getBody();\n"
                        + "    if (claims.getExpiration() == null) {\n"
                        + "      return null;\n"
                        + "    }\n"
                        + "    return claims.getSubject();\n"
                        + "  }\n"
                        + "}\n").toString());

        VerifyResult result = executor.verify(request);

        assertEquals("DISPROVED", result.getStatus());
        assertEquals("TOKEN_CLAIM_VALIDATION_PRESENT", result.getReasonCode());
    }

    @Test
    void reproducesSignatureReplayWindowMissing() throws Exception {
        VerificationExecutor executor = executor();
        VerifyRequest request = request("CRYPTO_PRIVACY", "SIGNATURE_INVALID_INPUT_ACCEPTED",
                "src/demo/CallbackSignatureService.java", 3);
        request.setArtifactPath(artifact("signature-replay.zip",
                "src/demo/CallbackSignatureService.java", ""
                        + "class CallbackSignatureService {\n"
                        + "  boolean verifyCallback(String body, String timestamp, String sign) {\n"
                        + "    boolean signatureOk = sign.length() > 0;\n"
                        + "    return signatureOk;\n"
                        + "  }\n"
                        + "}\n").toString());

        VerifyResult result = executor.verify(request);

        assertEquals("VERIFIED", result.getStatus());
        assertEquals("E4", result.getEvidenceLevel());
        assertEquals("SIGNATURE_REPLAY_WINDOW_MISSING_REPRODUCED", result.getReasonCode());
        assertEquals("SIGNATURE_REPLAY_WINDOW_DYNAMIC",
                result.getFacts().get("dynamicHarnessTemplate"));
        assertEquals("timestamp", result.getFacts().get("timestampParameter"));
    }

    @Test
    void skipsSignatureTimestampHarnessWhenWindowCompared() throws Exception {
        VerificationExecutor executor = executor();
        VerifyRequest request = request("CRYPTO_PRIVACY", "SIGNATURE_INVALID_INPUT_ACCEPTED",
                "src/demo/CallbackSignatureService.java", 3);
        request.setArtifactPath(artifact("signature-window-checked.zip",
                "src/demo/CallbackSignatureService.java", ""
                        + "class CallbackSignatureService {\n"
                        + "  boolean verifyCallback(String body, String timestamp, String sign) {\n"
                        + "    long ts = Long.parseLong(timestamp);\n"
                        + "    if (Math.abs(System.currentTimeMillis() / 1000L - ts) > 300L) {\n"
                        + "      return false;\n"
                        + "    }\n"
                        + "    return sign.length() > 0;\n"
                        + "  }\n"
                        + "}\n").toString());

        VerifyResult result = executor.verify(request);

        assertEquals("DISPROVED", result.getStatus());
        assertEquals("SIGNATURE_VERIFICATION_PRESENT", result.getReasonCode());
    }

    @Test
    void reproducesNimbusSignedJwtParseTrustPathWithoutVerification() throws Exception {
        VerificationExecutor executor = executor();
        VerifyRequest request = request("CRYPTO_PRIVACY", "TOKEN_SIGNATURE_VERIFICATION_BYPASS",
                "src/demo/NimbusTokenService.java", 6);
        request.setArtifactPath(artifact("nimbus-token.zip",
                "src/demo/NimbusTokenService.java", ""
                        + "import com.nimbusds.jwt.SignedJWT;\n"
                        + "\n"
                        + "class NimbusTokenService {\n"
                        + "  String load(String token) throws Exception {\n"
                        + "    String subject = SignedJWT.parse(token).getJWTClaimsSet().getSubject();\n"
                        + "    return subject;\n"
                        + "  }\n"
                        + "}\n").toString());

        VerifyResult result = executor.verify(request);

        assertEquals("VERIFIED", result.getStatus());
        assertEquals("E4", result.getEvidenceLevel());
        assertEquals("TOKEN_SIGNATURE_BYPASS_REPRODUCED", result.getReasonCode());
        assertEquals("JWT_SIGNATURE_BYPASS_DYNAMIC", result.getFacts().get("dynamicHarnessTemplate"));
    }

    @Test
    void reproducesExpiredTokenWhenOnlyExpiryPresenceChecked() throws Exception {
        VerificationExecutor executor = executor();
        VerifyRequest request = request("CRYPTO_PRIVACY", "TOKEN_CLAIM_VALIDATION_MISSING",
                "src/demo/TokenService.java", 6);
        request.setArtifactPath(artifact("token-exp-presence.zip",
                "src/demo/TokenService.java", ""
                        + "import io.jsonwebtoken.Claims;\n"
                        + "import io.jsonwebtoken.Jwts;\n"
                        + "\n"
                        + "class TokenService {\n"
                        + "  String authentication(String token) {\n"
                        + "    Claims claims = Jwts.parserBuilder().setSigningKey(\"local-key\").build()\n"
                        + "        .parseClaimsJwt(token).getBody();\n"
                        + "    if (claims.get(\"exp\") == null) {\n"
                        + "      return null;\n"
                        + "    }\n"
                        + "    return claims.getSubject();\n"
                        + "  }\n"
                        + "}\n").toString());

        VerifyResult result = executor.verify(request);

        assertEquals("VERIFIED", result.getStatus());
        assertEquals("E4", result.getEvidenceLevel());
        assertEquals("TOKEN_EXPIRED_ACCEPTED_REPRODUCED", result.getReasonCode());
        assertEquals(Boolean.TRUE, result.getFacts().get("expiredTokenAccepted"));
    }

    @Test
    void reproducesNotBeforeAcceptedWhenExpiryCheckedButNotBeforeMissing() throws Exception {
        VerificationExecutor executor = executor();
        VerifyRequest request = request("CRYPTO_PRIVACY", "TOKEN_CLAIM_VALIDATION_MISSING",
                "src/demo/TokenService.java", 6);
        request.setArtifactPath(artifact("token-nbf-missing.zip",
                "src/demo/TokenService.java", ""
                        + "import io.jsonwebtoken.Claims;\n"
                        + "import io.jsonwebtoken.Jwts;\n"
                        + "\n"
                        + "class TokenService {\n"
                        + "  String authentication(String token) {\n"
                        + "    Claims claims = Jwts.parserBuilder().setSigningKey(\"local-key\").build()\n"
                        + "        .parseClaimsJwt(token).getBody();\n"
                        + "    Object exp = claims.get(\"exp\");\n"
                        + "    if (exp == null || Long.parseLong(String.valueOf(exp)) <= System.currentTimeMillis() / 1000L) {\n"
                        + "      return null;\n"
                        + "    }\n"
                        + "    return claims.getSubject();\n"
                        + "  }\n"
                        + "}\n").toString());

        VerifyResult result = executor.verify(request);

        assertEquals("VERIFIED", result.getStatus());
        assertEquals("E4", result.getEvidenceLevel());
        assertEquals("TOKEN_NOT_BEFORE_ACCEPTED_REPRODUCED", result.getReasonCode());
        assertEquals(Boolean.FALSE, result.getFacts().get("expiredTokenAccepted"));
        assertEquals(Boolean.TRUE, result.getFacts().get("notBeforeTokenAccepted"));
    }

    @Test
    void rejectsArtifactDigestMismatchBeforeVerification() throws Exception {
        VerificationExecutor executor = executor();
        VerifyRequest request = request("CONFIG", "CONFIG_CORS_WILDCARD_ORIGIN",
                "src/main/resources/application.yml", 1);
        request.setArtifactPath(artifact("digest-mismatch.zip",
                "src/main/resources/application.yml", "cors.allowed-origins=*\n").toString());
        request.setArtifactSha256("0000000000000000000000000000000000000000000000000000000000000000");
        request.getCandidate().setEvidenceJson(configEvidence());

        VerifyResult result = executor.verify(request);

        assertEquals("INCONCLUSIVE", result.getStatus());
        assertEquals("ARTIFACT_DIGEST_MISMATCH", result.getReasonCode());
    }

    @Test
    void verifiesAuthzMissingMutationGuardCandidateFromEvidence() throws Exception {
        VerificationExecutor executor = executor();
        VerifyRequest request = request("AUTHZ", "AUTHZ_MISSING_MUTATION_GUARD",
                "src/demo/DemoController.java", 7);
        request.setArtifactPath(artifact("authz.zip",
                "src/demo/DemoController.java", "class DemoController {}").toString());
        request.setArtifactSha256(null);
        JSONObject facts = new JSONObject();
        facts.put("signal", "mutation-endpoint-without-authorization");
        facts.put("method", "create");
        facts.put("mapping", "POST");
        facts.put("authorizationGuard", "not-observed");
        facts.put("detectedSink", "save");
        facts.put("entryLine", 7);
        facts.put("sinkLine", 8);
        JSONObject bundle = new JSONObject();
        bundle.put("facts", facts);
        request.getCandidate().setEvidenceJson(bundle.toJSONString());

        VerifyResult result = executor.verify(request);

        assertEquals("VERIFIED", result.getStatus());
        assertEquals("AUTHZ_MISSING_MUTATION_GUARD_CONFIRMED", result.getReasonCode());
    }

    private VerificationExecutor executor() {
        SourceReader reader = new SourceReader();
        ReflectionTestUtils.setField(reader, "maxSourceFiles", 1000);
        ReflectionTestUtils.setField(reader, "maxSourceFileBytes", 1024L * 1024L);
        ReflectionTestUtils.setField(reader, "maxTotalSourceBytes", 64L * 1024L * 1024L);
        ReflectionTestUtils.setField(reader, "maxArtifactBytes", 256L * 1024L * 1024L);
        return new VerificationExecutor(reader);
    }

    private VerifyRequest request(String module, String ruleKey, String filePath, int line) {
        CandidateDto candidate = new CandidateDto();
        candidate.setModule(module);
        candidate.setRuleKey(ruleKey);
        candidate.setRuleVersion("2026.07.1");
        candidate.setFingerprint("agent|test");
        candidate.setFilePath(filePath);
        candidate.setLineNumber(line);
        candidate.setEvidenceLevel("E1");
        VerifyRequest request = new VerifyRequest();
        request.setProjectId(7L);
        request.setRunId(9L);
        request.setAuditTaskId(11L);
        request.setArtifactSha256("abc");
        request.setCandidate(candidate);
        return request;
    }

    private String configEvidence() {
        JSONObject facts = new JSONObject();
        facts.put("configKey", "cors.allowed-origins");
        facts.put("signal", "wildcard-origin");
        facts.put("effectiveValueSignal", "WILDCARD_ORIGIN");
        facts.put("resolverVersion", "test");
        facts.put("effectiveValueDigest", "sha256:abc");
        facts.put("profileMatched", true);
        facts.put("unresolvedReferences", new JSONArray());
        JSONArray provenance = new JSONArray();
        JSONObject step = new JSONObject();
        step.put("sourcePath", "src/main/resources/application.yml");
        step.put("winning", true);
        provenance.add(step);
        facts.put("provenance", provenance);
        JSONObject bundle = new JSONObject();
        bundle.put("facts", facts);
        return bundle.toJSONString();
    }

    private Path artifact(String name, String entry, String content) throws Exception {
        Path path = tempDir.resolve(name);
        try (OutputStream output = Files.newOutputStream(path);
             ZipOutputStream zip = new ZipOutputStream(output)) {
            zip.putNextEntry(new ZipEntry(entry));
            zip.write(content.getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        return path;
    }
}
