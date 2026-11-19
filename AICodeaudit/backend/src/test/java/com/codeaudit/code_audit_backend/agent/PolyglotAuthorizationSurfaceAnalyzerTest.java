package com.codeaudit.code_audit_backend.agent;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PolyglotAuthorizationSurfaceAnalyzerTest {

    @TempDir
    Path tempDir;

    @Test
    void detectsExpressMutationRouteWithoutAuthGuard() throws Exception {
        Path source = Files.createDirectories(tempDir.resolve("src")).resolve("routes.ts");
        Files.write(source, Arrays.asList(
                "import express from 'express';",
                "const router = express.Router();",
                "router.delete('/api/projects/:projectId', async (req, res) => {",
                "  await projectService.delete(req.params.projectId);",
                "  res.sendStatus(204);",
                "});"), StandardCharsets.UTF_8);

        List<SecurityAgentCandidate> findings = analyze();

        assertEquals(1, findings.size());
        SecurityAgentCandidate finding = findings.get(0);
        assertEquals("AUTHZ_MISSING_MUTATION_GUARD", finding.getRuleKey());
        assertEquals("HIGH", finding.getSeverity());
        JSONObject facts = JSON.parseObject(finding.getEvidenceJson()).getJSONObject("facts");
        assertEquals("Node/Express", facts.getString("framework"));
        assertEquals("DELETE", facts.getString("method"));
        assertEquals("/api/projects/:projectId", facts.getString("mapping"));
        assertEquals("not-observed", facts.getString("authorizationGuard"));
        assertTrue(facts.getIntValue("sinkLine") >= 3);
    }

    @Test
    void retainsFastApiScopeCandidateWithCurrentUserDependency() throws Exception {
        Path source = Files.createDirectories(tempDir.resolve("app")).resolve("main.py");
        Files.write(source, Arrays.asList(
                "from fastapi import APIRouter, Depends",
                "router = APIRouter()",
                "@router.delete('/api/users/{user_id}')",
                "def delete_user(user_id: int, current_user = Depends(get_current_user)):",
                "    service.delete(user_id)"), StandardCharsets.UTF_8);

        List<SecurityAgentCandidate> findings = analyze();
        assertEquals(1, findings.size());
        assertEquals("observed", JSON.parseObject(findings.get(0).getEvidenceJson())
                .getJSONObject("facts").getString("authorizationGuard"));
    }

    @Test
    void detectsSensitiveGoGetRouteWithoutAuthGuard() throws Exception {
        Path source = Files.createDirectories(tempDir.resolve("cmd")).resolve("server.go");
        Files.write(source, Arrays.asList(
                "package main",
                "func routes(router *gin.Engine) {",
                "  router.GET(\"/api/admin/reports\", listReports)",
                "}"), StandardCharsets.UTF_8);

        List<SecurityAgentCandidate> findings = analyze();

        assertEquals(1, findings.size());
        assertEquals("AUTHZ_SENSITIVE_ENDPOINT_UNGUARDED", findings.get(0).getRuleKey());
        JSONObject facts = JSON.parseObject(findings.get(0).getEvidenceJson()).getJSONObject("facts");
        assertEquals("Go/Gin-Echo", facts.getString("framework"));
        assertEquals("GET", facts.getString("method"));
    }

    @Test
    void retainsAspNetScopeCandidateWithAuthorizeAttribute() throws Exception {
        Path source = Files.createDirectories(tempDir.resolve("Controllers")).resolve("UsersController.cs");
        Files.write(source, Arrays.asList(
                "[Authorize]",
                "[HttpPost(\"/api/users/{id}\")]",
                "public IActionResult Update(string id) {",
                "  service.Update(id);",
                "  return Ok();",
                "}"), StandardCharsets.UTF_8);

        assertEquals(1, analyze().size());
    }

    @Test
    void emitsRulesSupportedBySimpleVerifier() throws Exception {
        Path source = Files.createDirectories(tempDir.resolve("src")).resolve("routes.js");
        Files.write(source, Arrays.asList(
                "router.get('/api/admin/settings', (req, res) => {",
                "  res.json(settingsService.list());",
                "});",
                "router.post('/api/tasks', (req, res) => {",
                "  service.create(req.body);",
                "});"), StandardCharsets.UTF_8);

        Set<String> rules = analyze().stream()
                .map(SecurityAgentCandidate::getRuleKey)
                .collect(Collectors.toSet());

        assertTrue(rules.contains("AUTHZ_SENSITIVE_ENDPOINT_UNGUARDED"));
        assertTrue(rules.contains("AUTHZ_MISSING_MUTATION_GUARD"));
        for (SecurityAgentCandidate candidate : analyze()) {
            SecurityAgentVerifyResult result =
                    new AuthorizationSimpleStaticVerifier().verify(null, candidate);
            assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), result.getStatus());
            assertFalse(result.getPath().isEmpty());
        }
    }

    private List<SecurityAgentCandidate> analyze() throws Exception {
        return new PolyglotAuthorizationSurfaceAnalyzer().analyze(
                SecurityAgentAnalysisContext.builder()
                        .projectId(1L)
                        .artifactPath(tempDir)
                        .artifactSha256("abc")
                        .build());
    }
}
