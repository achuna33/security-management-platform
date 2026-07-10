package com.codeaudit.code_audit_backend.audit.codeql;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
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
}

