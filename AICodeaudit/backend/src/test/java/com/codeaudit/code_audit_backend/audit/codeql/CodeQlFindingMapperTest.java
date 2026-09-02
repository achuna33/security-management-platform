package com.codeaudit.code_audit_backend.audit.codeql;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class CodeQlFindingMapperTest {

    @Test
    void mapFindings_buildCompatibleCallGraphAndFields() throws Exception {
        Path tempDir = Files.createTempDirectory("codeql-mapper-test-");

        // 让 resolveSourceFile 能通过 endsWith 找到该文件
        Path javaFile = tempDir.resolve("src/main/java/com/example/Test.java");
        Files.createDirectories(javaFile.getParent());
        String code =
                "package com.example;\n" +
                "\n" +
                "public class Test {\n" +
                "    public String foo(int a) {\n" +
                "        return \"x\";\n" +
                "    }\n" +
                "\n" +
                "}\n";
        // 行号：foo 方法签名在第 4 行
        Files.write(javaFile, code.getBytes(StandardCharsets.UTF_8));

        CodeQlFindingMapper mapper = new CodeQlFindingMapper();

        CodeQlFinding finding = new CodeQlFinding();
        finding.setRuleId("potential-sql-injection");
        finding.setMessage("Possible SQL injection");
        finding.setLevel("warning");
        finding.setFileUri("file:///dummy/src/main/java/com/example/Test.java");
        finding.setStartLine(4);

        List<VulnerabilityDTO> vulns = mapper.mapFindings(Collections.singletonList(finding), 1L, tempDir);
        assertEquals(1, vulns.size());

        VulnerabilityDTO dto = vulns.get(0);
        assertEquals("injection", dto.getType());
        assertEquals("HIGH", dto.getSeverity());
        assertEquals("com.example.Test", dto.getFile());
        assertEquals("4", dto.getLine());

        assertNotNull(dto.getCallGraph());
        Map<String, Object> callGraph = JSON.parseObject(dto.getCallGraph(), Map.class);
        assertEquals("x->z", callGraph.get("relationship"));

        Map<String, Object> xNode = (Map<String, Object>) callGraph.get("x");
        Map<String, Object> xProps = (Map<String, Object>) xNode.get("properties");
        assertEquals("com.example.Test.foo(I)", xProps.get("id"));
        assertEquals("com.example.Test", xProps.get("className"));
        assertEquals("foo", xProps.get("name"));
    }

    @Test
    void mapFindings_goKeepsRelativeFilePathAndFunctionName() throws Exception {
        Path tempDir = Files.createTempDirectory("codeql-go-mapper-test-");
        Path goFile = tempDir.resolve("internal/api/handler.go");
        Files.createDirectories(goFile.getParent());
        String code =
                "package api\n" +
                "\n" +
                "import \"database/sql\"\n" +
                "\n" +
                "func search(db *sql.DB, name string) {\n" +
                "    query := \"select * from users where name='\" + name + \"'\"\n" +
                "    db.Query(query)\n" +
                "}\n";
        Files.write(goFile, code.getBytes(StandardCharsets.UTF_8));

        CodeQlFindingMapper mapper = new CodeQlFindingMapper();

        CodeQlFinding finding = new CodeQlFinding();
        finding.setRuleId("go/sql-injection");
        finding.setMessage("Database query built from user-controlled sources");
        finding.setLevel("warning");
        finding.setFileUri("file:///workspace/internal/api/handler.go");
        finding.setStartLine(7);

        List<VulnerabilityDTO> vulns = mapper.mapFindings(Collections.singletonList(finding), 1L, tempDir, "go");

        assertEquals(1, vulns.size());
        VulnerabilityDTO dto = vulns.get(0);
        assertEquals("injection", dto.getType());
        assertEquals("HIGH", dto.getSeverity());
        assertEquals("internal/api/handler.go", dto.getFile());
        assertEquals("7", dto.getLine());
        assertEquals("search", dto.getMethodName());

        Map<String, Object> callGraph = JSON.parseObject(dto.getCallGraph(), Map.class);
        Map<String, Object> xNode = (Map<String, Object>) callGraph.get("x");
        Map<String, Object> xProps = (Map<String, Object>) xNode.get("properties");
        assertEquals("internal/api/handler.go.search()", xProps.get("id"));
        assertEquals("internal/api/handler.go", xProps.get("className"));
        assertEquals("search", xProps.get("name"));
    }

    @Test
    void mapFindings_keepsFilePathFindingsOutOfUploadBucket() throws Exception {
        Path tempDir = Files.createTempDirectory("codeql-path-mapper-test-");
        Path javaFile = tempDir.resolve("src/main/java/com/example/FileApi.java");
        Files.createDirectories(javaFile.getParent());
        String code =
                "package com.example;\n" +
                "\n" +
                "public class FileApi {\n" +
                "    public void handle() {\n" +
                "    }\n" +
                "}\n";
        Files.write(javaFile, code.getBytes(StandardCharsets.UTF_8));

        CodeQlFindingMapper mapper = new CodeQlFindingMapper();

        List<VulnerabilityDTO> vulns = mapper.mapFindings(Arrays.asList(
                finding("java/path-traversal", "User-controlled path traversal", javaFile, 4),
                finding("java/arbitrary-file-write", "User-controlled file write", javaFile, 4),
                finding("java/file-upload", "File upload sink detected", javaFile, 4)
        ), 1L, tempDir);

        assertEquals(3, vulns.size());
        assertEquals("PATH_TRAVERSAL", vulns.get(0).getType());
        assertEquals("ARBITRARY_FILE_WRITE", vulns.get(1).getType());
        assertEquals("file_upload", vulns.get(2).getType());
    }

    private static CodeQlFinding finding(String ruleId, String message, Path file, int startLine) {
        CodeQlFinding finding = new CodeQlFinding();
        finding.setRuleId(ruleId);
        finding.setMessage(message);
        finding.setLevel("warning");
        finding.setFileUri(file.toUri().toString());
        finding.setStartLine(startLine);
        return finding;
    }
}
