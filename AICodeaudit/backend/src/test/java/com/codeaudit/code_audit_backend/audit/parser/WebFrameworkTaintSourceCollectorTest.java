package com.codeaudit.code_audit_backend.audit.parser;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Web 污点源收集器单元测试（H12：方法实参内 Web 读取）。
 */
class WebFrameworkTaintSourceCollectorTest {

    private final DefaultCodeParser parser = new DefaultCodeParser();

    @Test
    void collect_marksVariableFromReadValueWithInputStreamInArgument() {
        String code =
                "import javax.servlet.http.HttpServletRequest;\n" +
                "import com.fasterxml.jackson.databind.ObjectMapper;\n" +
                "class T {\n" +
                "  void m(HttpServletRequest request, ObjectMapper mapper) throws Exception {\n" +
                "    Object dto = mapper.readValue(request.getInputStream(), Object.class);\n" +
                "  }\n" +
                "}\n";
        CodeParser.ParseResult parseResult = parser.parseSourceCode(code);
        CodeParser.MethodInfo method = parseResult.getMethods().get(0);

        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(method, code);
        assertTrue(sources.containsKey("dto"),
                "readValue 实参中的 getInputStream 应将赋值目标 dto 标为 Web 污点源");
    }
}
