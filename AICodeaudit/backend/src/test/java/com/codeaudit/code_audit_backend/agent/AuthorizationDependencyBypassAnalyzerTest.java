package com.codeaudit.code_audit_backend.agent;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.component.DependencyExtractionResult;
import com.codeaudit.code_audit_backend.component.DependencyExtractor;
import com.codeaudit.code_audit_backend.component.ResolvedDependency;
import com.codeaudit.code_audit_backend.dto.ComponentRiskFindingDTO;
import com.codeaudit.code_audit_backend.service.ComponentRiskService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuthorizationDependencyBypassAnalyzerTest {

    @Mock
    private DependencyExtractor dependencyExtractor;
    @Mock
    private ComponentRiskService componentRiskService;
    @TempDir
    Path tempDir;

    @Test
    void emitsCandidateWhenAuthDependencyMatchesBypassFindingAndUsage() throws Exception {
        Path sourceDir = Files.createDirectories(tempDir.resolve("src/main/java/demo"));
        Files.write(sourceDir.resolve("SecurityConfig.java"), Collections.singletonList(
                "package demo; import org.springframework.security.config.annotation.web.builders.HttpSecurity;"
                        + " import org.springframework.security.web.SecurityFilterChain;"
                        + " class SecurityConfig { SecurityFilterChain chain(HttpSecurity http){ return null; } }"),
                StandardCharsets.UTF_8);

        DependencyExtractionResult extraction = new DependencyExtractionResult();
        extraction.getWarnings().add("lock file truncated");
        extraction.getDependencies().add(ResolvedDependency.builder()
                .ecosystem("Maven")
                .packageName("org.springframework.security:spring-security-web")
                .version("5.6.0")
                .scope("compile")
                .sourcePath("pom.xml")
                .direct(true)
                .versionResolved(true)
                .resolutionConfidence("high")
                .resolutionSource("pom")
                .build());
        when(dependencyExtractor.extract(tempDir)).thenReturn(extraction);

        ComponentRiskFindingDTO finding = new ComponentRiskFindingDTO();
        finding.setVulnId("GHSA-1111-2222-3333");
        finding.setSummary("Authentication bypass in Spring Security");
        finding.setSeverity("HIGH");
        finding.setPublished("2026-01-01");
        finding.setDetailsUrl("https://example.invalid/vuln");
        finding.setCveIds(Collections.singletonList("CVE-2026-0001"));
        when(componentRiskService.lookupPackageVulnerabilities(anyString(), anyString(), eq("5.6.0"), anyList()))
                .thenReturn(Collections.singletonList(finding));

        AuthorizationDependencyBypassAnalyzer analyzer =
                new AuthorizationDependencyBypassAnalyzer(dependencyExtractor, componentRiskService);
        SecurityAgentAnalysisContext context = SecurityAgentAnalysisContext.builder()
                .projectId(1L)
                .artifactPath(tempDir)
                .artifactSha256("abc")
                .build();

        List<SecurityAgentCandidate> candidates = analyzer.analyze(context);

        assertEquals(1, candidates.size());
        SecurityAgentCandidate candidate = candidates.get(0);
        assertEquals(SecurityAgentModules.AUTHZ, candidate.getModule());
        assertEquals("AUTHZ_DEPENDENCY_BYPASS", candidate.getRuleKey());
        assertEquals(SecurityAgentEvidenceLevel.E3.value(), candidate.getEvidenceLevel());
        JSONObject bundle = JSON.parseObject(candidate.getEvidenceJson());
        JSONObject facts = bundle.getJSONObject("facts");
        assertNotNull(facts);
        assertTrue(facts.getBooleanValue("authUsageMatched"));
        assertFalse(facts.getJSONArray("authUsageLocations").isEmpty());
        assertEquals(1, facts.getIntValue("matchedFindingCount"));
        assertEquals("org.springframework.security:spring-security-web", facts.getString("dependencyPackage"));
        assertFalse(facts.getJSONArray("warnings").isEmpty());
    }

    @Test
    void skipsNonAuthBypassFindings() throws Exception {
        DependencyExtractionResult extraction = new DependencyExtractionResult();
        extraction.getDependencies().add(ResolvedDependency.builder()
                .ecosystem("Maven")
                .packageName("org.springframework.security:spring-security-web")
                .version("5.6.0")
                .scope("compile")
                .sourcePath("pom.xml")
                .direct(true)
                .versionResolved(true)
                .resolutionConfidence("high")
                .resolutionSource("pom")
                .build());
        when(dependencyExtractor.extract(tempDir)).thenReturn(extraction);

        ComponentRiskFindingDTO finding = new ComponentRiskFindingDTO();
        finding.setVulnId("GHSA-1111-2222-3333");
        finding.setSummary("Denial of service in parser");
        finding.setSeverity("HIGH");
        when(componentRiskService.lookupPackageVulnerabilities(anyString(), anyString(), eq("5.6.0"), anyList()))
                .thenReturn(Collections.singletonList(finding));

        AuthorizationDependencyBypassAnalyzer analyzer =
                new AuthorizationDependencyBypassAnalyzer(dependencyExtractor, componentRiskService);
        SecurityAgentAnalysisContext context = SecurityAgentAnalysisContext.builder()
                .projectId(1L)
                .artifactPath(tempDir)
                .artifactSha256("abc")
                .build();

        List<SecurityAgentCandidate> candidates = analyzer.analyze(context);

        assertTrue(candidates.isEmpty());
    }

    @Test
    void skipsDevelopmentScopeAuthDependency() throws Exception {
        DependencyExtractionResult extraction = new DependencyExtractionResult();
        extraction.getDependencies().add(ResolvedDependency.builder()
                .ecosystem("npm")
                .packageName("jsonwebtoken")
                .version("8.5.1")
                .scope("dev")
                .sourcePath("package.json")
                .direct(true)
                .versionResolved(true)
                .resolutionConfidence("high")
                .resolutionSource("manifest")
                .build());
        when(dependencyExtractor.extract(tempDir)).thenReturn(extraction);

        AuthorizationDependencyBypassAnalyzer analyzer =
                new AuthorizationDependencyBypassAnalyzer(dependencyExtractor, componentRiskService);
        SecurityAgentAnalysisContext context = SecurityAgentAnalysisContext.builder()
                .projectId(1L)
                .artifactPath(tempDir)
                .artifactSha256("abc")
                .build();

        List<SecurityAgentCandidate> candidates = analyzer.analyze(context);

        assertTrue(candidates.isEmpty());
    }

    @Test
    void supportsNodeAuthDependencyUsageAndRanksCriticalFinding() throws Exception {
        Path sourceDir = Files.createDirectories(tempDir.resolve("src"));
        Files.write(sourceDir.resolve("auth.ts"), Collections.singletonList(
                "import jwt from 'jsonwebtoken'; export function verify(t:string){ return jwt.decode(t); }"),
                StandardCharsets.UTF_8);

        DependencyExtractionResult extraction = new DependencyExtractionResult();
        extraction.getDependencies().add(ResolvedDependency.builder()
                .ecosystem("npm")
                .packageName("jsonwebtoken")
                .version("8.5.1")
                .scope("runtime")
                .sourcePath("package-lock.json")
                .direct(true)
                .versionResolved(true)
                .resolutionConfidence("high")
                .resolutionSource("lock")
                .build());
        when(dependencyExtractor.extract(tempDir)).thenReturn(extraction);

        ComponentRiskFindingDTO medium = new ComponentRiskFindingDTO();
        medium.setVulnId("GHSA-medium");
        medium.setSummary("authorization bypass in token middleware");
        medium.setSeverity("MEDIUM");
        medium.setCvssScore(6.5D);
        ComponentRiskFindingDTO critical = new ComponentRiskFindingDTO();
        critical.setVulnId("GHSA-critical");
        critical.setSummary("signature verification bypass in jsonwebtoken");
        critical.setSeverity("CRITICAL");
        critical.setCvssScore(9.8D);
        when(componentRiskService.lookupPackageVulnerabilities(anyString(), anyString(), eq("8.5.1"), anyList()))
                .thenReturn(java.util.Arrays.asList(medium, critical));

        AuthorizationDependencyBypassAnalyzer analyzer =
                new AuthorizationDependencyBypassAnalyzer(dependencyExtractor, componentRiskService);
        SecurityAgentAnalysisContext context = SecurityAgentAnalysisContext.builder()
                .projectId(1L)
                .artifactPath(tempDir)
                .artifactSha256("abc")
                .build();

        List<SecurityAgentCandidate> candidates = analyzer.analyze(context);

        assertEquals(1, candidates.size());
        SecurityAgentCandidate candidate = candidates.get(0);
        assertEquals("CRITICAL", candidate.getSeverity());
        assertTrue(candidate.getFingerprint().startsWith("agent|"));
        JSONObject facts = JSON.parseObject(candidate.getEvidenceJson()).getJSONObject("facts");
        assertEquals("runtime", facts.getString("dependencyScope"));
        assertTrue(facts.getBooleanValue("authUsageMatched"));
        assertEquals("auth-dependency-known-bypass", facts.getString("riskClassifier"));
    }
}
