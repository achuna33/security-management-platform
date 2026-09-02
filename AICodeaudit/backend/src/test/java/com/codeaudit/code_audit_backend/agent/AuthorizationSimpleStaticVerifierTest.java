package com.codeaudit.code_audit_backend.agent;

import com.alibaba.fastjson2.JSON;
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
import static org.junit.jupiter.api.Assertions.assertNotNull;

class AuthorizationSimpleStaticVerifierTest {

    @TempDir
    Path tempDir;

    @Test
    void verifiesBroadMatcherAndEndpointGuardCandidates() throws Exception {
        Path artifact = artifact();
        AuthorizationRiskAnalyzer analyzer = new AuthorizationRiskAnalyzer();
        List<SecurityAgentCandidate> findings = analyzer.analyze(SecurityAgentAnalysisContext.builder()
                .projectId(7L)
                .auditTaskId(9L)
                .artifactPath(artifact)
                .build());

        AuthorizationSimpleStaticVerifier verifier = new AuthorizationSimpleStaticVerifier();
        assertBroadMatcher(findings, verifier);
        assertSwaggerMatcher(findings, verifier);
        assertClientControlledIdentity(findings, verifier);
        assertMutationGuard(findings, verifier);
        assertSensitiveEndpoint(findings, verifier);
    }

    private void assertBroadMatcher(List<SecurityAgentCandidate> findings,
                                    AuthorizationSimpleStaticVerifier verifier) {
        SecurityAgentCandidate candidate = findings.stream()
                .filter(item -> "AUTHZ_BROAD_MATCHER_PERMIT_ALL".equals(item.getRuleKey()))
                .findFirst()
                .orElseThrow(() -> new IllegalStateException("missing broad matcher candidate"));
        SecurityAgentVerifyResult result = verifier.verify(null, candidate);
        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), result.getStatus());
        assertEquals("AUTHZ_BROAD_MATCHER_PERMIT_ALL_CONFIRMED", result.getReasonCode());
        assertNotNull(JSON.parseObject(candidate.getEvidenceJson()).getJSONObject("facts"));
    }

    private void assertSwaggerMatcher(List<SecurityAgentCandidate> findings,
                                      AuthorizationSimpleStaticVerifier verifier) {
        SecurityAgentCandidate candidate = findings.stream()
                .filter(item -> "AUTHZ_SWAGGER_ENDPOINT_PERMIT_ALL".equals(item.getRuleKey()))
                .findFirst()
                .orElseThrow(() -> new IllegalStateException("missing swagger matcher candidate"));
        SecurityAgentVerifyResult result = verifier.verify(null, candidate);
        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), result.getStatus());
        assertEquals("AUTHZ_SWAGGER_ENDPOINT_PERMIT_ALL_CONFIRMED", result.getReasonCode());
        assertNotNull(JSON.parseObject(candidate.getEvidenceJson()).getJSONObject("facts"));
    }

    private void assertMutationGuard(List<SecurityAgentCandidate> findings,
                                     AuthorizationSimpleStaticVerifier verifier) {
        SecurityAgentCandidate candidate = findings.stream()
                .filter(item -> "AUTHZ_MISSING_MUTATION_GUARD".equals(item.getRuleKey()))
                .findFirst()
                .orElseThrow(() -> new IllegalStateException("missing mutation candidate"));
        SecurityAgentVerifyResult result = verifier.verify(null, candidate);
        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), result.getStatus());
        assertEquals("AUTHZ_MISSING_MUTATION_GUARD_CONFIRMED", result.getReasonCode());
    }

    private void assertClientControlledIdentity(List<SecurityAgentCandidate> findings,
                                                AuthorizationSimpleStaticVerifier verifier) {
        SecurityAgentCandidate candidate = findings.stream()
                .filter(item -> "AUTHZ_CLIENT_CONTROLLED_IDENTITY".equals(item.getRuleKey()))
                .findFirst()
                .orElseThrow(() -> new IllegalStateException("missing client identity candidate"));
        SecurityAgentVerifyResult result = verifier.verify(null, candidate);
        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), result.getStatus());
        assertEquals("AUTHZ_CLIENT_CONTROLLED_IDENTITY_CONFIRMED", result.getReasonCode());
    }

    private void assertSensitiveEndpoint(List<SecurityAgentCandidate> findings,
                                         AuthorizationSimpleStaticVerifier verifier) {
        SecurityAgentCandidate candidate = findings.stream()
                .filter(item -> "AUTHZ_SENSITIVE_ENDPOINT_UNGUARDED".equals(item.getRuleKey()))
                .findFirst()
                .orElseThrow(() -> new IllegalStateException("missing sensitive endpoint candidate"));
        SecurityAgentVerifyResult result = verifier.verify(null, candidate);
        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), result.getStatus());
        assertEquals("AUTHZ_SENSITIVE_ENDPOINT_UNGUARDED_CONFIRMED", result.getReasonCode());
    }

    private Path artifact() throws Exception {
        Path path = tempDir.resolve("authz-simple.zip");
        String controller = "package demo;\n"
                + "import org.springframework.web.bind.annotation.*;\n"
                + "@RestController\n"
                + "class DemoController {\n"
                + "  private DemoService demoService;\n"
                + "  @DeleteMapping(\"/projects/{projectId}\")\n"
                + "  public void delete(@PathVariable Long projectId) {\n"
                + "    demoService.delete(projectId);\n"
                + "  }\n"
                + "  @PostMapping(\"/projects/{projectId}/owner\")\n"
                + "  public void changeOwner(@RequestParam Long ownerId) {\n"
                + "    ProjectDTO dto = new ProjectDTO();\n"
                + "    dto.setOwnerId(ownerId);\n"
                + "    demoService.save(dto);\n"
                + "  }\n"
                + "  @PostMapping(\"/projects\")\n"
                + "  public void create(@RequestBody ProjectDTO dto) {\n"
                + "    demoService.save(dto);\n"
                + "  }\n"
                + "  @GetMapping(\"/admin/audit\")\n"
                + "  public String audit() {\n"
                + "    return demoService.list();\n"
                + "  }\n"
                + "}\n";
        String security = "package demo;\n"
                + "class SecurityConfig {\n"
                + "  void configure(HttpSecurity http) throws Exception {\n"
                + "    http.authorizeRequests().antMatchers(\"/api/**\").permitAll();\n"
                + "    http.authorizeRequests().antMatchers(\"/swagger-ui/**\", \"/v3/api-docs/**\").permitAll();\n"
                + "  }\n"
                + "}\n";
        try (OutputStream output = Files.newOutputStream(path);
             ZipOutputStream zip = new ZipOutputStream(output)) {
            zip.putNextEntry(new ZipEntry("src/DemoController.java"));
            zip.write(controller.getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
            zip.putNextEntry(new ZipEntry("src/SecurityConfig.java"));
            zip.write(security.getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        return path;
    }
}
