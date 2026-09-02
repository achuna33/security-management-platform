package com.codeaudit.code_audit_backend.agent;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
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
import java.util.Set;
import java.util.stream.Collectors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ConfigurationRiskAnalyzerTest {

    @TempDir
    Path tempDir;

    @Test
    void detectsConfigurationRisksWithoutPersistingSecretValue() throws Exception {
        Path artifact = tempDir.resolve("sample.zip");
        String config = "app.password: 123456\n"
                + "safe.password: ${DB_PASSWORD}\n"
                + "cors.allowed-origins: \"*\"\n"
                + "cors.allow-credentials: true\n"
                + "remote.url: http://api.internal.example\n"
                + "client.verify-ssl: false\n";
        writeZip(artifact, "src/main/resources/application.yml", config);

        ConfigurationRiskAnalyzer analyzer = new ConfigurationRiskAnalyzer();
        List<SecurityAgentCandidate> findings = analyzer.analyze(
                SecurityAgentAnalysisContext.builder()
                        .projectId(7L)
                        .auditTaskId(9L)
                        .artifactPath(artifact)
                        .build());

        Set<String> rules = findings.stream()
                .map(SecurityAgentCandidate::getRuleKey)
                .collect(Collectors.toSet());
        assertEquals(4, findings.size());
        assertTrue(rules.contains("CONFIG_WEAK_LITERAL_SECRET"));
        assertTrue(rules.contains("CONFIG_CORS_WILDCARD_WITH_CREDENTIALS"));
        assertTrue(rules.contains("CONFIG_INSECURE_PROTOCOL"));
        assertTrue(rules.contains("CONFIG_TLS_VERIFICATION_DISABLED"));
        for (SecurityAgentCandidate finding : findings) {
            assertFalse(finding.getEvidenceJson().contains("123456"));
            assertFalse(finding.getDescription().contains("123456"));
            assertEquals(SecurityAgentVerificationStatus.STATIC_DETECTED.value(),
                    finding.getVerificationStatus());
            assertEquals(SecurityAgentEvidenceLevel.E1.value(), finding.getEvidenceLevel());
            assertTrue(finding.getRuleVersion().startsWith("2026."));

            JSONObject evidence = JSON.parseObject(finding.getEvidenceJson());
            assertEquals("1.0", evidence.getString("schemaVersion"));
            assertEquals(finding.getRuleVersion(), evidence.getString("ruleVersion"));
            assertEquals(finding.getModule(), evidence.getString("module"));
            assertEquals(finding.getRuleKey(), evidence.getString("ruleKey"));
            assertEquals("E1", evidence.getString("evidenceLevel"));
            assertTrue(evidence.getJSONObject("facts").containsKey("configKey"));
            assertEquals(EffectiveConfigResolver.RESOLVER_VERSION,
                    evidence.getJSONObject("facts").getString("resolverVersion"));
            assertFalse(evidence.getJSONObject("facts").getJSONArray("provenance").isEmpty());
            assertFalse(evidence.getJSONArray("limitations").isEmpty());
            assertEquals(Boolean.TRUE, evidence.getJSONObject("redaction").getBoolean("applied"));
        }
    }

    @Test
    void appliesActiveProfileOverrideAndPersistsProvenance() throws Exception {
        Path artifact = tempDir.resolve("profiles.zip");
        Map<String, String> sources = new LinkedHashMap<String, String>();
        sources.put("src/main/resources/application.yml",
                "spring:\n"
                        + "  profiles:\n"
                        + "    active: prod\n"
                        + "cors:\n"
                        + "  allowed-origins: https://safe.example\n"
                        + "  allow-credentials: true\n"
                        + "client:\n"
                        + "  verify-ssl: true\n");
        sources.put("src/main/resources/application-prod.yml",
                "cors:\n"
                        + "  allowed-origins: \"*\"\n"
                        + "client:\n"
                        + "  verify-ssl: false\n");
        writeZip(artifact, sources);

        List<SecurityAgentCandidate> findings = new ConfigurationRiskAnalyzer().analyze(
                SecurityAgentAnalysisContext.builder()
                        .projectId(7L)
                        .auditTaskId(10L)
                        .artifactPath(artifact)
                        .build());

        assertEquals(2, findings.size());
        SecurityAgentCandidate corsFinding = findings.stream()
                .filter(item -> "CONFIG_CORS_WILDCARD_WITH_CREDENTIALS".equals(item.getRuleKey()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("missing CORS profile override finding"));
        assertEquals("src/main/resources/application-prod.yml", corsFinding.getFilePath());
        assertEquals(SecurityAgentEvidenceLevel.E2.value(), corsFinding.getEvidenceLevel());

        JSONObject bundle = JSON.parseObject(corsFinding.getEvidenceJson());
        JSONObject facts = bundle.getJSONObject("facts");
        assertEquals("prod", facts.getJSONArray("activeProfiles").getString(0));
        JSONArray provenance = facts.getJSONArray("provenance");
        assertEquals(2, provenance.size());
        assertEquals(Boolean.TRUE, provenance.getJSONObject(0).getBoolean("winning"));
        assertEquals("src/main/resources/application-prod.yml",
                provenance.getJSONObject(0).getString("sourcePath"));
        assertEquals(Boolean.TRUE, provenance.getJSONObject(1).getBoolean("overridden"));
    }

    @Test
    void environmentOverrideUsesSpringRelaxedBinding() throws Exception {
        Path artifact = tempDir.resolve("env-override.zip");
        Map<String, String> sources = new LinkedHashMap<String, String>();
        sources.put("src/main/resources/application.properties", "app.password=123456\n");
        sources.put(".env", "APP_PASSWORD=${APP_PASSWORD}\n");
        writeZip(artifact, sources);

        EffectiveConfigSnapshot snapshot = new EffectiveConfigResolver().resolve(artifact);
        EffectiveConfigEntry password = snapshot.getEntries().stream()
                .filter(entry -> "app.password".equals(entry.getKeyPath()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("missing relaxed-binding config entry"));
        assertEquals(".env", password.getSourcePath());
        assertEquals(2, password.getProvenance().size());
        assertEquals(1, password.getUnresolvedReferences().size());

        List<SecurityAgentCandidate> findings = new ConfigurationRiskAnalyzer().analyze(
                SecurityAgentAnalysisContext.builder()
                        .projectId(7L)
                        .auditTaskId(11L)
                        .artifactPath(artifact)
                        .build());
        assertTrue(findings.stream().noneMatch(item ->
                item.getRuleKey().startsWith("CONFIG_") && item.getRuleKey().contains("SECRET")));
    }

    @Test
    void ignoresExternalDtdWhenReadingXmlConfigEvidence() throws Exception {
        Path artifact = tempDir.resolve("mybatis-dtd-config.zip");
        String mapperXml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                + "<!DOCTYPE mapper PUBLIC \"-//mybatis.org//DTD Mapper 3.0//EN\" "
                + "\"http://mybatis.org/dtd/mybatis-3-mapper.dtd\">\n"
                + "<mapper namespace=\"demo.UserMapper\">\n"
                + "  <select id=\"listUsers\">select * from users order by ${sort}</select>\n"
                + "</mapper>";
        writeZip(artifact, "src/main/resources/mapper/UserMapper.xml", mapperXml);

        EffectiveConfigSnapshot snapshot = new EffectiveConfigResolver().resolve(artifact);

        assertTrue(snapshot.getSourcePaths().contains("src/main/resources/mapper/UserMapper.xml"));
    }

    private void writeZip(Path path, String entryName, String content) throws Exception {
        Map<String, String> entries = new LinkedHashMap<String, String>();
        entries.put(entryName, content);
        writeZip(path, entries);
    }

    private void writeZip(Path path, Map<String, String> entries) throws Exception {
        try (OutputStream output = Files.newOutputStream(path);
             ZipOutputStream zip = new ZipOutputStream(output)) {
            for (Map.Entry<String, String> entry : entries.entrySet()) {
                zip.putNextEntry(new ZipEntry(entry.getKey()));
                zip.write(entry.getValue().getBytes(StandardCharsets.UTF_8));
                zip.closeEntry();
            }
        }
    }
}
