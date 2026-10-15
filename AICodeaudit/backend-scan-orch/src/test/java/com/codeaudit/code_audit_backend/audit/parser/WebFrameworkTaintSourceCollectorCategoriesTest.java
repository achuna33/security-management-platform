package com.codeaudit.code_audit_backend.audit.parser;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-138：Web 输入源细档类别（SourceType）收集回归。
 *
 * Header/Cookie 与参数/请求体/路径变量/文件上传同为攻击者可控 Web 输入面，
 * {@link WebFrameworkTaintSourceCollector#collectCategories} 须逐注解/读取方法给出正确细档，
 * 且不影响既有 {@link WebFrameworkTaintSourceCollector#collect} 污点表行为。
 */
class WebFrameworkTaintSourceCollectorCategoriesTest {

    private static CodeParser.MethodInfo method(String name, int paramCount) {
        CodeParser.MethodInfo method = new CodeParser.MethodInfo();
        method.setName(name);
        CodeParser.ParameterInfo[] params = new CodeParser.ParameterInfo[paramCount];
        for (int i = 0; i < paramCount; i++) {
            CodeParser.ParameterInfo p = new CodeParser.ParameterInfo();
            p.setName("p" + i);
            p.setType("String");
            params[i] = p;
        }
        method.setParameters(Arrays.asList(params));
        return method;
    }

    @Test
    void bindingAnnotationsMapToFineGrainedCategories() {
        String code = "import org.springframework.web.bind.annotation.*;\n"
                + "public class Foo {\n"
                + "  @GetMapping(\"/x\")\n"
                + "  public String handler(@RequestParam String q, @RequestHeader(\"X-A\") String ua,\n"
                + "      @CookieValue(\"sid\") String sid, @PathVariable String id, @RequestBody String body,\n"
                + "      @RequestPart(\"f\") org.springframework.web.multipart.MultipartFile file,\n"
                + "      String implicit) {\n"
                + "    return ua + q;\n"
                + "  }\n"
                + "}";
        Set<String> categories = WebFrameworkTaintSourceCollector.collectCategories(
                method("handler", 7), code);
        assertEquals(new java.util.LinkedHashSet<>(Arrays.asList(
                "HTTP_PARAMETER", "HTTP_HEADER", "COOKIE", "PATH_VARIABLE",
                "HTTP_BODY", "FILE_UPLOAD")), categories);
    }

    @Test
    void servletApiReadsMapToCategories() {
        String code = "public class Foo {\n"
                + "  public String handler(javax.servlet.http.HttpServletRequest request) {\n"
                + "    String ua = request.getHeader(\"User-Agent\");\n"
                + "    String q = request.getParameter(\"q\");\n"
                + "    String qs = request.getQueryString();\n"
                + "    java.io.BufferedReader reader = request.getReader();\n"
                + "    return ua + q;\n"
                + "  }\n"
                + "}";
        Set<String> categories = WebFrameworkTaintSourceCollector.collectCategories(
                method("handler", 1), code);
        assertEquals(new java.util.LinkedHashSet<>(Arrays.asList(
                "HTTP_HEADER", "HTTP_PARAMETER", "SERVER_META", "HTTP_BODY")), categories);
    }

    @Test
    void collectStillReturnsTaintVarsUnchanged() {
        String code = "public class Foo {\n"
                + "  public String handler(javax.servlet.http.HttpServletRequest request) {\n"
                + "    String ua = request.getHeader(\"User-Agent\");\n"
                + "    return ua;\n"
                + "  }\n"
                + "}";
        Map<String, String> taint = WebFrameworkTaintSourceCollector.collect(method("handler", 1), code);
        assertTrue(taint.containsKey("ua"), "getHeader 赋值变量仍是污点源: " + taint);
    }

    @Test
    void defaultParserCategoryOverrideSharesContext() {
        DefaultCodeParser parser = new DefaultCodeParser();
        String code = "public class Foo {\n"
                + "  public String handler(javax.servlet.http.HttpServletRequest request) {\n"
                + "    String token = request.getHeader(\"X-Token\");\n"
                + "    return token;\n"
                + "  }\n"
                + "}";
        assertEquals(Collections.singleton("HTTP_HEADER"),
                parser.collectWebInputTaintSourceCategories(method("handler", 1), code));
    }
}
