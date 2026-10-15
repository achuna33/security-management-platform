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

    // ---- TODO-141：Spring 隐式 POJO 数据绑定视作 Web 输入（AVUL-SAST-00016749 根因）----

    @Test
    void implicitPojoBindingMarkedAsHttpParameter() {
        String code = "import org.springframework.web.bind.annotation.*;\n"
                + "public class DbController {\n"
                + "  @PostMapping(\"/test\")\n"
                + "  public Result test(javax.servlet.http.HttpServletRequest request,\n"
                + "      JmreportDynamicDataSourceVo dbSource, Model model, BindingResult br,\n"
                + "      String token) {\n"
                + "    return service.run(dbSource);\n"
                + "  }\n"
                + "}";
        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(
                method("test", 5), code);
        assertTrue(sources.containsKey("dbSource"), "无注解 POJO 应按隐式绑定标污: " + sources);
        assertTrue(sources.containsKey("token"), "简单类型维持旧口径: " + sources);
        assertTrue(!sources.containsKey("request"),
                "request 对象本身不经 collector 标污（body 读取与 V2 proven-type 路径负责）: " + sources);
        assertTrue(!sources.containsKey("model") && !sources.containsKey("br"),
                "框架注入型参数不标污: " + sources);
        Set<String> categories = WebFrameworkTaintSourceCollector.collectCategories(
                method("test", 5), code);
        assertTrue(categories.contains("HTTP_PARAMETER"), "POJO 隐式绑定细档为 HTTP_PARAMETER: " + categories);
    }

    @Test
    void obfuscatedControllerWithoutMethodAnnotationMarkedViaRequestSignature() {
        // 混淆构建可能剥离方法注解；controller 签名携带 HttpServletRequest 即视为 handler
        String code = "public class a {\n"
                + "  public Result a(JmreportDynamicDataSourceVo dbSource,\n"
                + "      jakarta.servlet.http.HttpServletRequest request) {\n"
                + "    return Result.ok();\n"
                + "  }\n"
                + "}";
        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(
                method("a", 2), code);
        assertTrue(sources.containsKey("dbSource"), "混淆 controller 的 POJO 形参应标污: " + sources);
        assertTrue(!sources.containsKey("request"), "request 对象不在此路径标污: " + sources);
    }

    @Test
    void nonHandlerPojoNotMarked() {
        String code = "public class Service {\n"
                + "  public void biz(JmreportDynamicDataSourceVo dbSource, int depth) {\n"
                + "    dao.run(dbSource);\n"
                + "  }\n"
                + "}";
        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(
                method("biz", 2), code);
        assertTrue(sources.isEmpty(), "非 handler、无 request 签名的方法不启用隐式绑定: " + sources);
    }

    @Test
    void frameworkCarrierTypesNotMarked() {
        String code = "import org.springframework.web.bind.annotation.*;\n"
                + "public class Foo {\n"
                + "  @GetMapping(\"/l\")\n"
                + "  public String list(java.util.List<String> rows,\n"
                + "      org.springframework.web.multipart.MultipartFile file,\n"
                + "      java.util.Locale locale) {\n"
                + "    return rows.toString();\n"
                + "  }\n"
                + "}";
        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(
                method("list", 3), code);
        assertTrue(!sources.containsKey("rows") && !sources.containsKey("file") && !sources.containsKey("locale"),
                "容器/上传/本地化等框架承载类型不启用隐式绑定: " + sources);
    }
}
