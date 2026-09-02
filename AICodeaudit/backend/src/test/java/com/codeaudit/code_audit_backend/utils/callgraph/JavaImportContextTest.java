package com.codeaudit.code_audit_backend.utils.callgraph;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JavaImportContextTest {

    @Test
    void resolvesSingleStaticImportMember() {
        JavaImportContext ctx = parseContext(
                "import static java.lang.Math.abs;\n"
                        + "class T { void f(double x) { abs(x); } }");
        assertEquals("java.lang.Math", ctx.resolveStaticCallOwner("abs"));
    }

    @Test
    void resolvesStaticWildcardImport() {
        JavaImportContext ctx = parseContext(
                "import static java.lang.Math.*;\n"
                        + "class T { void f(double x) { max(1, 2); } }");
        assertEquals("java.lang.Math", ctx.resolveStaticCallOwner("max"));
    }

    @Test
    void retainsOrdinaryWildcardImportPackage() {
        JavaImportContext ctx = parseContext(
                "import com.demo.service.*;\n"
                        + "class T { IUserService service; }\n");

        assertTrue(ctx.getTypeWildcardPackages().contains("com.demo.service"));
    }

    @Test
    void astGeneratorResolvesStaticImportCall() {
        String src = "package com.demo;\n"
                + "import static java.lang.Math.abs;\n"
                + "class Calc {\n"
                + "  void f(double x) { abs(x); }\n"
                + "}\n";
        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(Collections.<String, String>emptyMap());
        Map<String, Set<String>> graph = generator.analyzeFile(
                src.getBytes(StandardCharsets.UTF_8), "com.demo.Calc");

        Set<String> callees = graph.get("com.demo.Calc.f(D)");
        assertTrue(callees != null && callees.stream().anyMatch(c -> c.startsWith("java.lang.Math.abs(")),
                "callees=" + callees);
    }

    @Test
    void wildcardStaticImportDoesNotStealInstanceMethodCalls() {
        String src = "package com.demo;\n"
                + "import static java.lang.Math.*;\n"
                + "class Calc {\n"
                + "  void run() { helper(); }\n"
                + "  void helper() {}\n"
                + "}\n";
        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(Collections.<String, String>emptyMap());
        Map<String, Set<String>> graph = generator.analyzeFile(
                src.getBytes(StandardCharsets.UTF_8), "com.demo.Calc");

        Set<String> callees = graph.get("com.demo.Calc.run()");
        assertTrue(callees != null && callees.stream().anyMatch(c -> c.startsWith("com.demo.Calc.helper(")),
                "实例方法 helper() 不应被 Math.* 抢走，callees=" + callees);
    }

    private static JavaImportContext parseContext(String src) {
        com.github.javaparser.JavaParser parser = new com.github.javaparser.JavaParser();
        return JavaImportContext.from(parser.parse(src).getResult().get());
    }
}
