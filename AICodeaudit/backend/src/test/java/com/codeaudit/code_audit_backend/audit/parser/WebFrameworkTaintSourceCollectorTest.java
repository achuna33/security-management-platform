package com.codeaudit.code_audit_backend.audit.parser;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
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

    @Test
    void collect_marksImplicitSimpleParamsOnSpringHandlerMethods() {
        String code =
                "import org.springframework.web.bind.annotation.GetMapping;\n" +
                "class T {\n" +
                "  @GetMapping(\"/search\")\n" +
                "  String search(String keyword, Integer page, SearchFilter filter) {\n" +
                "    return keyword;\n" +
                "  }\n" +
                "}\n" +
                "class SearchFilter {}\n";
        CodeParser.ParseResult parseResult = parser.parseSourceCode(code);
        CodeParser.MethodInfo method = parseResult.getMethods().get(0);

        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(method, code);

        assertTrue(sources.containsKey("keyword"));
        assertTrue(sources.containsKey("page"));
        // Spring 语义演进：未注解 POJO 同样走模型绑定（字段集来自 HTTP）——按 HTTP_PARAMETER 记源
        //（旧断言"复杂对象不标源"会让表单/JSON 绑定对象成为漏检盲区）
        assertTrue(sources.containsKey("filter"),
                "未注解 POJO 经模型绑定成为 Web 污点源");
    }

    @Test
    void collect_doesNotMarkImplicitSimpleParamsOnPlainServiceMethods() {
        String code =
                "class T {\n" +
                "  String search(String keyword) {\n" +
                "    return keyword;\n" +
                "  }\n" +
                "}\n";
        CodeParser.ParseResult parseResult = parser.parseSourceCode(code);
        CodeParser.MethodInfo method = parseResult.getMethods().get(0);

        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(method, code);

        assertFalse(sources.containsKey("keyword"));
    }
}
