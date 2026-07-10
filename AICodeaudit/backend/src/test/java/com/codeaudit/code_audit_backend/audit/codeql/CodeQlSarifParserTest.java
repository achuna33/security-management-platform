package com.codeaudit.code_audit_backend.audit.codeql;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class CodeQlSarifParserTest {

    @Test
    void parseSarif_extractBasicFields() throws Exception {
        Path tempDir = Files.createTempDirectory("codeql-sarif-test-");
        Path sarifPath = tempDir.resolve("issues.sarif");

        String sarif = "{\n" +
                "  \"runs\": [\n" +
                "    {\n" +
                "      \"results\": [\n" +
                "        {\n" +
                "          \"ruleId\": \"potential-sql-injection\",\n" +
                "          \"level\": \"warning\",\n" +
                "          \"message\": {\"text\": \"Possible SQL injection\"},\n" +
                "          \"locations\": [\n" +
                "            {\n" +
                "              \"physicalLocation\": {\n" +
                "                \"artifactLocation\": {\"uri\": \"file:///dummy/src/main/java/com/example/Test.java\"},\n" +
                "                \"region\": {\"startLine\": 4}\n" +
                "              }\n" +
                "            }\n" +
                "          ]\n" +
                "        }\n" +
                "      ]\n" +
                "    }\n" +
                "  ]\n" +
                "}";

        Files.write(sarifPath, sarif.getBytes(StandardCharsets.UTF_8));

        CodeQlSarifParser parser = new CodeQlSarifParser(new ObjectMapper());
        List<CodeQlFinding> findings = parser.parseSarif(sarifPath);

        assertEquals(1, findings.size());
        CodeQlFinding f = findings.get(0);
        assertEquals("potential-sql-injection", f.getRuleId());
        assertEquals("Possible SQL injection", f.getMessage());
        assertEquals("warning", f.getLevel());
        assertEquals("file:///dummy/src/main/java/com/example/Test.java", f.getFileUri());
        assertEquals(4, f.getStartLine().intValue());
    }
}

