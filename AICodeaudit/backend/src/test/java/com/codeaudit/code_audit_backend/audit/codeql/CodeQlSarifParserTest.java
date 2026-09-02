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

    // ── 以下用例锁定流式化改造（方案 §2.7）后的语义等价性 ──────────────

    private static List<CodeQlFinding> parse(String sarif) throws Exception {
        Path dir = Files.createTempDirectory("codeql-sarif-edge-");
        Path p = dir.resolve("issues.sarif");
        Files.write(p, sarif.getBytes(StandardCharsets.UTF_8));
        return new CodeQlSarifParser(new ObjectMapper()).parseSarif(p);
    }

    private static String resultOf(String ruleId, String uri, String startLineJson) {
        return "{\"ruleId\":\"" + ruleId + "\",\"level\":\"warning\","
                + "\"message\":{\"text\":\"m\"},"
                + "\"locations\":[{\"physicalLocation\":{"
                + "\"artifactLocation\":{\"uri\":\"" + uri + "\"},"
                + "\"region\":{\"startLine\":" + startLineJson + "}}}]}";
    }

    @Test
    void parseSarif_returnsEmptyWhenRunsMissing() throws Exception {
        assertTrue(parse("{\"version\":\"2.1.0\"}").isEmpty());
    }

    @Test
    void parseSarif_returnsEmptyWhenRunsNotArray() throws Exception {
        assertTrue(parse("{\"runs\":{\"not\":\"anArray\"}}").isEmpty());
    }

    @Test
    void parseSarif_returnsEmptyWhenRunsEmpty() throws Exception {
        assertTrue(parse("{\"runs\":[]}").isEmpty());
    }

    @Test
    void parseSarif_returnsEmptyWhenResultsMissingOrNotArray() throws Exception {
        assertTrue(parse("{\"runs\":[{\"tool\":{}}]}").isEmpty());
        assertTrue(parse("{\"runs\":[{\"results\":\"nope\"}]}").isEmpty());
    }

    @Test
    void parseSarif_skipsResultsMissingKeyFields() throws Exception {
        String sarif = "{\"runs\":[{\"results\":["
                // 缺 ruleId
                + "{\"message\":{\"text\":\"m\"},\"locations\":[{\"physicalLocation\":{"
                + "\"artifactLocation\":{\"uri\":\"a.java\"},\"region\":{\"startLine\":1}}}]},"
                // 缺 locations（=> 无 uri / startLine）
                + "{\"ruleId\":\"r2\",\"message\":{\"text\":\"m\"}},"
                // 缺 startLine
                + "{\"ruleId\":\"r3\",\"message\":{\"text\":\"m\"},\"locations\":[{\"physicalLocation\":{"
                + "\"artifactLocation\":{\"uri\":\"c.java\"},\"region\":{}}}]},"
                // 完整
                + resultOf("r4", "d.java", "42")
                + "]}]}";
        List<CodeQlFinding> findings = parse(sarif);
        assertEquals(1, findings.size());
        assertEquals("r4", findings.get(0).getRuleId());
        assertEquals(42, findings.get(0).getStartLine().intValue());
    }

    @Test
    void parseSarif_readsOnlyFirstRun() throws Exception {
        String sarif = "{\"runs\":["
                + "{\"results\":[" + resultOf("first", "a.java", "1") + "]},"
                + "{\"results\":[" + resultOf("second", "b.java", "2") + "]}"
                + "]}";
        List<CodeQlFinding> findings = parse(sarif);
        assertEquals(1, findings.size());
        assertEquals("first", findings.get(0).getRuleId());
    }

    /** 流式导航必须能正确跳过 runs 前后的兄弟字段，以及 run/result 内的无关嵌套结构。 */
    @Test
    void parseSarif_skipsSiblingAndNestedFieldsAroundRuns() throws Exception {
        String sarif = "{"
                + "\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\","
                + "\"version\":\"2.1.0\","
                + "\"inlineExternalProperties\":[{\"guid\":\"x\",\"runs\":[{\"results\":[]}]}],"
                + "\"runs\":[{"
                + "  \"tool\":{\"driver\":{\"name\":\"CodeQL\",\"rules\":[{\"id\":\"q1\"},{\"id\":\"q2\"}]}},"
                + "  \"artifacts\":[{\"location\":{\"uri\":\"z.java\"}}],"
                + "  \"results\":[" + resultOf("real", "r.java", "7") + "],"
                + "  \"columnKind\":\"utf16CodeUnits\""
                + "}],"
                + "\"properties\":{\"trailing\":true}"
                + "}";
        List<CodeQlFinding> findings = parse(sarif);
        assertEquals(1, findings.size());
        assertEquals("real", findings.get(0).getRuleId());
        assertEquals("r.java", findings.get(0).getFileUri());
        assertEquals(7, findings.get(0).getStartLine().intValue());
    }

    @Test
    void parseSarif_handlesManyResultsStreaming() throws Exception {
        StringBuilder sb = new StringBuilder("{\"runs\":[{\"results\":[");
        int n = 500;
        for (int i = 0; i < n; i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(resultOf("rule-" + i, "f" + i + ".java", String.valueOf(i + 1)));
        }
        sb.append("]}]}");
        List<CodeQlFinding> findings = parse(sb.toString());
        assertEquals(n, findings.size());
        assertEquals("rule-0", findings.get(0).getRuleId());
        assertEquals("rule-499", findings.get(n - 1).getRuleId());
        assertEquals(500, findings.get(n - 1).getStartLine().intValue());
    }
}

