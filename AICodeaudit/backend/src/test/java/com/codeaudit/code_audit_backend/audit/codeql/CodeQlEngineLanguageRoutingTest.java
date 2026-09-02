package com.codeaudit.code_audit_backend.audit.codeql;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.repository.CodeQlRuleRepository;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class CodeQlEngineLanguageRoutingTest {

    @Test
    void executeCodeQlScan_goUsesGoRunnerLanguageAndDefaultSuitePath() throws Exception {
        ProjectConfigService projectConfigService = mock(ProjectConfigService.class);
        VulnerabilityService vulnerabilityService = mock(VulnerabilityService.class);
        CodeQlRuleRepository codeQlRuleRepository = mock(CodeQlRuleRepository.class);
        RecordingRunner runner = new RecordingRunner();
        CodeQlEngine engine = new CodeQlEngine(
                projectConfigService,
                vulnerabilityService,
                codeQlRuleRepository,
                runner,
                new CodeQlSarifParser(new ObjectMapper()),
                new CodeQlFindingMapper());

        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setProjectId(42L);
        config.setLanguage("go");
        config.setFileUuid("go-demo.zip");
        when(projectConfigService.getProjectConfigByProjectId(42L)).thenReturn(config);
        when(vulnerabilityService.addVulnerabilityReturnId(any(VulnerabilityDTO.class), eq(1001L))).thenReturn(9001L);

        Map<Long, List<Map<String, Object>>> result = engine.executeCodeQlScan(42, 1001L, null);

        assertEquals("go", runner.createLanguage);
        assertEquals("go", runner.analyzeLanguage);
        assertFalse(runner.usedRuleQueries);
        verify(codeQlRuleRepository, never()).findByEnabledTrueAndCodeqlQueryIsNotNull();

        ArgumentCaptor<VulnerabilityDTO> captor = ArgumentCaptor.forClass(VulnerabilityDTO.class);
        verify(vulnerabilityService).addVulnerabilityReturnId(captor.capture(), eq(1001L));
        VulnerabilityDTO saved = captor.getValue();
        assertEquals("internal/api/handler.go", saved.getFile());
        assertEquals("search", saved.getMethodName());
        assertEquals("injection", saved.getType());
        assertEquals(1, result.get(1L).size());
    }

    private static final class RecordingRunner implements CodeQlRunner {
        private String createLanguage;
        private String analyzeLanguage;
        private boolean usedRuleQueries;

        @Override
        public Path resolveUploadedArchive(ProjectConfigDTO projectConfigDTO) throws IllegalArgumentException {
            try {
                Path archive = Files.createTempFile("go-codeql-upload", ".zip");
                Files.write(archive, new byte[] {1});
                return archive;
            } catch (IOException e) {
                throw new IllegalArgumentException(e);
            }
        }

        @Override
        public void extractUploadedArchive(Path uploadedArchivePath, Path srcDir) throws IOException {
            Path goFile = srcDir.resolve("internal/api/handler.go");
            Files.createDirectories(goFile.getParent());
            String code = "package api\n"
                    + "\n"
                    + "import \"database/sql\"\n"
                    + "\n"
                    + "func search(db *sql.DB, name string) {\n"
                    + "    query := \"select * from users where name='\" + name + \"'\"\n"
                    + "    db.Query(query)\n"
                    + "}\n";
            Files.write(goFile, code.getBytes(StandardCharsets.UTF_8));
        }

        @Override
        public void runDatabaseCreate(Path srcDir, Path resultsDir) throws IOException {
            runDatabaseCreate(srcDir, resultsDir, "java");
        }

        @Override
        public void runDatabaseCreate(Path srcDir, Path resultsDir, String codeqlLanguage) throws IOException {
            this.createLanguage = codeqlLanguage;
        }

        @Override
        public void runDatabaseUpgrade(Path srcDir, Path resultsDir) throws IOException {
        }

        @Override
        public void runDatabaseAnalyze(Path srcDir, Path resultsDir) throws IOException {
            runDatabaseAnalyze(srcDir, resultsDir, "java");
        }

        @Override
        public void runDatabaseAnalyze(Path srcDir, Path resultsDir, String codeqlLanguage) throws IOException {
            this.analyzeLanguage = codeqlLanguage;
            Files.createDirectories(resultsDir);
            String sarif = "{\n"
                    + "  \"runs\": [{\n"
                    + "    \"results\": [{\n"
                    + "      \"ruleId\": \"go/sql-injection\",\n"
                    + "      \"level\": \"warning\",\n"
                    + "      \"message\": {\"text\": \"Database query built from user-controlled sources\"},\n"
                    + "      \"locations\": [{\n"
                    + "        \"physicalLocation\": {\n"
                    + "          \"artifactLocation\": {\"uri\": \"internal/api/handler.go\"},\n"
                    + "          \"region\": {\"startLine\": 7}\n"
                    + "        }\n"
                    + "      }]\n"
                    + "    }]\n"
                    + "  }]\n"
                    + "}";
            Files.write(resultsDir.resolve("issues.sarif"), sarif.getBytes(StandardCharsets.UTF_8));
        }

        @Override
        public void runDatabaseAnalyzeWithRuleQueries(Path srcDir, Path resultsDir, List<String> queryPathsInContainer)
                throws IOException {
            this.usedRuleQueries = true;
        }

        @Override
        public String runnerMode() {
            return "test";
        }
    }
}
