package com.codeaudit.code_audit_backend.audit.parser;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.lang.reflect.Method;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 污点数据流分析上下文（导入表 + 字段表）：
 * 1) 导入表改为行级正则后语义与 AST 版一致（普通/static/通配 import，映射 简名→全限定名）；
 * 2) 同源码重复分析复用同一上下文实例（同类多方法不重复全类 AST 解析）。
 */
class DataFlowAnalysisContextTest {

    private static final String SOURCE = "package com.foo;\n"
            + "import java.util.Map;\n"
            + "import java.util.Collections;\n"
            + "import static java.util.Collections.emptyList;\n"
            + "import com.foo.bar.*;\n"
            + "public class A {\n"
            + "    private String name;\n"
            + "    public static int COUNT = 1;\n"
            + "    void run() { String s = \"not an import x.y.Z;\"; }\n"
            + "}\n";

    @SuppressWarnings("unchecked")
    private Map<String, String> extractImports(String code) throws Exception {
        DefaultCodeParser parser = new DefaultCodeParser();
        Method m = DefaultCodeParser.class.getDeclaredMethod("extractImportMap", String.class);
        m.setAccessible(true);
        return (Map<String, String>) m.invoke(parser, code);
    }

    @Test
    void importMapByRegexMatchesAstSemantics() throws Exception {
        Map<String, String> imports = extractImports(SOURCE);
        assertEquals("java.util.Map", imports.get("Map"));
        assertEquals("java.util.Collections", imports.get("Collections"));
        // static import：简名=末段（方法名），与原 AST 版 lastIndexOf('.') 语义一致
        assertEquals("java.util.Collections.emptyList", imports.get("emptyList"));
        // 通配 import：简名为 *，与原 AST 版一致
        assertEquals("com.foo.bar.*", imports.get("*"));
        // 字符串字面量里的伪 import 语句不应命中（行首锚定）
        assertTrue(!imports.containsKey("Z"));
        assertTrue(imports.size() == 4);
    }

    @Test
    void analysisContextReusedForSameSource() {
        DefaultCodeParser parser = new DefaultCodeParser();
        CodeParser.MethodInfo method = new CodeParser.MethodInfo();
        method.setName("run");
        method.setReturnType("void");
        method.setBody("int x = 1;");

        assertNotNull(parser.analyzeDataFlow(method, SOURCE));
        assertNotNull(parser.analyzeDataFlow(method, SOURCE));

        @SuppressWarnings("unchecked")
        com.github.benmanes.caffeine.cache.Cache<String, Object> cache =
                (com.github.benmanes.caffeine.cache.Cache<String, Object>)
                        ReflectionTestUtils.getField(DefaultCodeParser.class, "analysisContextCache");
        assertNotNull(cache);
        String key = ReflectionTestUtils.invokeMethod(DefaultCodeParser.class, "sha256Hex", SOURCE);
        Object cached = cache.getIfPresent(key);
        assertNotNull(cached, "同源码第二次分析应命中静态缓存");
        Object fields = ReflectionTestUtils.getField(cached, "fields");
        assertTrue(((List<?>) fields).size() >= 2, "字段表应含 name/COUNT，实际: " + fields);
        Object importMap = ReflectionTestUtils.getField(cached, "importMap");
        assertEquals("java.util.Map", ((Map<?, ?>) importMap).get("Map"));
    }
}
