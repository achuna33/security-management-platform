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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuthorizationRiskAnalyzerTest {

    @TempDir
    Path tempDir;

    @Test
    void retainsObjectScopeCandidatesDespiteActionAuthorization() throws Exception {
        Path artifact = tempDir.resolve("authz-sample.zip");
        String controller = "package demo;\n"
                + "import org.springframework.web.bind.annotation.*;\n"
                + "import org.springframework.security.access.prepost.PreAuthorize;\n"
                + "@RestController\n"
                + "@RequestMapping(\"/api/projects\")\n"
                + "class ProjectController {\n"
                + "  private ProjectRepository projectRepository;\n"
                + "  @DeleteMapping(\"/{projectId}\")\n"
                + "  public void delete(@PathVariable Long projectId) {\n"
                + "    projectRepository.deleteById(projectId);\n"
                + "  }\n"
                + "  @PreAuthorize(\"hasAuthority('project:update')\")\n"
                + "  @PatchMapping(\"/{projectId}\")\n"
                + "  public void update(@PathVariable Long projectId) {\n"
                + "    projectRepository.findById(projectId);\n"
                + "  }\n"
                + "}\n";
        String security = "package demo;\n"
                + "class SecurityConfig {\n"
                + "  void configure(HttpSecurity http) throws Exception {\n"
                + "    http.authorizeRequests().antMatchers(\"/api/**\").permitAll();\n"
                + "  }\n"
                + "}\n";
        writeZip(artifact,
                new String[]{"src/ProjectController.java", "src/SecurityConfig.java"},
                new String[]{controller, security});

        AuthorizationRiskAnalyzer analyzer = new AuthorizationRiskAnalyzer();
        List<SecurityAgentCandidate> findings = analyzer.analyze(
                SecurityAgentAnalysisContext.builder()
                        .projectId(7L)
                        .auditTaskId(9L)
                        .artifactPath(artifact)
                        .build());

        Set<String> rules = findings.stream()
                .map(SecurityAgentCandidate::getRuleKey)
                .collect(Collectors.toSet());
        assertEquals(3, findings.size());
        assertTrue(rules.contains("AUTHZ_OBJECT_SCOPE_NOT_ENFORCED"));
        assertTrue(rules.contains("AUTHZ_BROAD_MATCHER_PERMIT_ALL"));
        assertTrue(findings.stream().filter(candidate -> "AUTHZ_OBJECT_SCOPE_NOT_ENFORCED".equals(candidate.getRuleKey()))
                .map(candidate -> JSON.parseObject(candidate.getEvidenceJson()).getJSONObject("facts"))
                .anyMatch(facts -> facts.getBooleanValue("authorizationObserved")));
        SecurityAgentCandidate objectScope = findByRule(findings, "AUTHZ_OBJECT_SCOPE_NOT_ENFORCED");
        assertNotNull(objectScope);
        assertEquals(10, objectScope.getLineNumber());
        JSONObject objectEvidence = JSON.parseObject(objectScope.getEvidenceJson());
        assertEquals(10, objectEvidence.getIntValue("line"));
        JSONObject objectFacts = objectEvidence.getJSONObject("facts");
        assertEquals(8, objectFacts.getIntValue("entryLine"));
        assertEquals(10, objectFacts.getIntValue("sinkLine"));
        assertEquals("projectId", objectFacts.getString("resourceParameter"));
        assertTrue(objectFacts.getString("detectedSink").contains("deletebyid"));
        assertTrue(objectEvidence.getJSONArray("limitations").getString(0)
                .contains("Controller 局部启发式"));
        for (SecurityAgentCandidate finding : findings) {
            JSONObject evidence = JSON.parseObject(finding.getEvidenceJson());
            assertEquals("1.0", evidence.getString("schemaVersion"));
            assertEquals("E1", evidence.getString("evidenceLevel"));
            assertEquals("AUTHZ", evidence.getString("module"));
            assertEquals(SecurityAgentVerificationStatus.STATIC_DETECTED.value(),
                    finding.getVerificationStatus());
        }
    }

    @Test
    void locatesObjectScopeRiskAtServiceSinkLine() throws Exception {
        Path artifact = tempDir.resolve("authz-service-sample.zip");
        String controller = "package demo;\n"
                + "import org.springframework.web.bind.annotation.*;\n"
                + "@RestController\n"
                + "class ProjectController {\n"
                + "  private ProjectService projectService;\n"
                + "  @DeleteMapping(\"/projects/{projectId}\")\n"
                + "  public void delete(@PathVariable Long projectId) {\n"
                + "    projectService.delete(projectId);\n"
                + "  }\n"
                + "}\n";
        writeZip(artifact,
                new String[]{"src/ProjectController.java"},
                new String[]{controller});

        AuthorizationRiskAnalyzer analyzer = new AuthorizationRiskAnalyzer();
        List<SecurityAgentCandidate> findings = analyzer.analyze(
                SecurityAgentAnalysisContext.builder()
                        .projectId(7L)
                        .auditTaskId(9L)
                        .artifactPath(artifact)
                        .build());

        SecurityAgentCandidate objectScope = findByRule(findings, "AUTHZ_OBJECT_SCOPE_NOT_ENFORCED");
        assertNotNull(objectScope);
        assertEquals(8, objectScope.getLineNumber());
        JSONObject facts = JSON.parseObject(objectScope.getEvidenceJson()).getJSONObject("facts");
        assertEquals(6, facts.getIntValue("entryLine"));
        assertEquals(8, facts.getIntValue("sinkLine"));
        assertEquals("projectId", facts.getString("resourceParameter"));
        assertTrue(facts.getString("detectedSink").contains("service.delete"));
    }

    @Test
    void detectsSwaggerDocumentationPermitAllMatcher() throws Exception {
        Path artifact = tempDir.resolve("authz-swagger-sample.zip");
        String security = "package demo;\n"
                + "class SecurityConfig {\n"
                + "  void configure(HttpSecurity http) throws Exception {\n"
                + "    http.authorizeRequests()\n"
                + "      .antMatchers(\"/swagger-ui/**\", \"/v3/api-docs/**\", \"/doc.html\")\n"
                + "      .permitAll();\n"
                + "  }\n"
                + "}\n";
        writeZip(artifact,
                new String[]{"src/SecurityConfig.java"},
                new String[]{security});

        AuthorizationRiskAnalyzer analyzer = new AuthorizationRiskAnalyzer();
        List<SecurityAgentCandidate> findings = analyzer.analyze(
                SecurityAgentAnalysisContext.builder()
                        .projectId(7L)
                        .auditTaskId(9L)
                        .artifactPath(artifact)
                        .build());

        SecurityAgentCandidate swagger = findByRule(findings, "AUTHZ_SWAGGER_ENDPOINT_PERMIT_ALL");
        assertNotNull(swagger);
        JSONObject facts = JSON.parseObject(swagger.getEvidenceJson()).getJSONObject("facts");
        assertEquals("swagger-endpoint-permit-all", facts.getString("signal"));
        assertEquals("bypassed", facts.getString("authorization"));
        assertTrue(facts.getString("matcherScope").contains("swagger")
                || facts.getString("matcherScope").contains("api-docs")
                || facts.getString("matcherScope").contains("doc.html"));
    }

    private SecurityAgentCandidate findByRule(List<SecurityAgentCandidate> findings, String ruleKey) {
        for (SecurityAgentCandidate finding : findings) {
            if (ruleKey.equals(finding.getRuleKey())) {
                return finding;
            }
        }
        return null;
    }

    private void writeZip(Path path, String[] entryNames, String[] contents) throws Exception {
        try (OutputStream output = Files.newOutputStream(path);
             ZipOutputStream zip = new ZipOutputStream(output)) {
            for (int i = 0; i < entryNames.length; i++) {
                zip.putNextEntry(new ZipEntry(entryNames[i]));
                zip.write(contents[i].getBytes(StandardCharsets.UTF_8));
                zip.closeEntry();
            }
        }
    }
}
