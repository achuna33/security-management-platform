package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 验证 MethodCallGraphGenerator 对 Java 源码参数类型的推断能力。
 * 测试方法：解析内嵌源码 → 检查 sink() 调用描述符中实参的 JVM 类型字符串。
 */
class MethodCallGraphGeneratorTest {

    private static final String CLASS_PREFIX = "com.example.test.Demo";
    private final MethodCallGraphGenerator gen = new MethodCallGraphGenerator();

    /**
     * 给定若干 sink() 调用语句，解析源码并收集实际产生的调用描述符中的参数类型。
     */
    private Set<String> parseSinkCallees(String methodBody) {
        String src = "package com.example.test;\n" +
                "import java.util.List;\n" +
                "import java.util.ArrayList;\n" +
                "import java.util.Collections;\n" +
                "import org.springframework.http.HttpMethod;\n" +
                "public class Demo {\n" +
                "    private String name;\n" +
                "    private int count;\n" +
                "    private List<String> items;\n" +
                methodBody + "\n" +
                "    native void sink(Object o);\n" +
                "    native void sink(int i);\n" +
                "    native void sink(long l);\n" +
                "    native void sink(double d);\n" +
                "    native void sink(char c);\n" +
                "    native void sink(boolean b);\n" +
                "    native void sink(String s);\n" +
                "    native void sink(byte[] bytes);\n" +
                "}\n";
        Map<String, Set<String>> graph = gen.analyzeJavaSource(src, CLASS_PREFIX);
        // 找到唯一的业务方法节点（不是 sink）
        for (Map.Entry<String, Set<String>> e : graph.entrySet()) {
            if (e.getKey().contains(".test(")) {
                return e.getValue();
            }
        }
        return java.util.Collections.emptySet();
    }

    /** 从调用集合中提取满足方法名前缀的实参描述符列表 */
    private java.util.List<String> argTypesForCallee(Set<String> callees, String calleeSubstr) {
        java.util.List<String> result = new java.util.ArrayList<>();
        for (String callee : callees) {
            if (!callee.contains(calleeSubstr)) continue;
            int p1 = callee.indexOf('('), p2 = callee.indexOf(')');
            if (p1 >= 0 && p2 > p1) result.add(callee.substring(p1 + 1, p2));
        }
        return result;
    }

    // ─────────────────────────────────────────────────────────────────────
    // 1. 字面量参数
    // ─────────────────────────────────────────────────────────────────────

    @Test
    void testIntLiteral() {
        Set<String> callees = parseSinkCallees("void test() { sink(42); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(I)")),
                "整数字面量应推断为 I，实际: " + callees);
    }

    @Test
    void testLongLiteral() {
        Set<String> callees = parseSinkCallees("void test() { sink(100L); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(J)")),
                "长整数字面量应推断为 J，实际: " + callees);
    }

    @Test
    void testDoubleLiteral() {
        Set<String> callees = parseSinkCallees("void test() { sink(3.14); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(D)")),
                "浮点字面量应推断为 D，实际: " + callees);
    }

    @Test
    void testBooleanLiteral() {
        Set<String> callees = parseSinkCallees("void test() { sink(true); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(Z)")),
                "布尔字面量应推断为 Z，实际: " + callees);
    }

    @Test
    void testStringLiteral() {
        Set<String> callees = parseSinkCallees("void test() { sink(\"hello\"); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(Ljava/lang/String;)")),
                "字符串字面量应推断为 Ljava/lang/String;，实际: " + callees);
    }

    // ─────────────────────────────────────────────────────────────────────
    // 2. 变量引用参数（依赖 localTypeMap）
    // ─────────────────────────────────────────────────────────────────────

    @Test
    void testIntParam() {
        Set<String> callees = parseSinkCallees("void test(int x) { sink(x); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(I)")),
                "int 参数变量应推断为 I，实际: " + callees);
    }

    @Test
    void testStringParam() {
        Set<String> callees = parseSinkCallees("void test(String msg) { sink(msg); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(Ljava/lang/String;)")),
                "String 参数变量应推断为 Ljava/lang/String;，实际: " + callees);
    }

    @Test
    void testStringField() {
        // name 是 String 类型的字段
        Set<String> callees = parseSinkCallees("void test() { sink(name); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(Ljava/lang/String;)")),
                "String 字段变量应推断为 Ljava/lang/String;，实际: " + callees);
    }

    @Test
    void testIntField() {
        // count 是 int 类型的字段
        Set<String> callees = parseSinkCallees("void test() { sink(count); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(I)")),
                "int 字段变量应推断为 I，实际: " + callees);
    }

    @Test
    void testLocalVar() {
        // 局部变量声明后传递
        Set<String> callees = parseSinkCallees(
                "void test() { long val = 123L; sink(val); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(J)")),
                "long 局部变量应推断为 J，实际: " + callees);
    }

    // ─────────────────────────────────────────────────────────────────────
    // 3. 表达式推断
    // ─────────────────────────────────────────────────────────────────────

    @Test
    void testArithmeticIntPlusInt() {
        Set<String> callees = parseSinkCallees("void test(int a, int b) { sink(a + b); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(I)")),
                "int+int 应推断为 I，实际: " + callees);
    }

    @Test
    void testArithmeticIntPlusLong() {
        Set<String> callees = parseSinkCallees("void test(int a, long l) { sink(a + l); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(J)")),
                "int+long 应加宽为 J，实际: " + callees);
    }

    @Test
    void testComparisonExpr() {
        Set<String> callees = parseSinkCallees("void test(int a, int b) { sink(a > b); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(Z)")),
                "比较表达式应推断为 Z，实际: " + callees);
    }

    @Test
    void testStringConcat() {
        Set<String> callees = parseSinkCallees("void test(int a) { sink(\"x=\" + a); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(Ljava/lang/String;)")),
                "String 拼接应推断为 Ljava/lang/String;，实际: " + callees);
    }

    @Test
    void testCastExpr() {
        Set<String> callees = parseSinkCallees("void test(double d) { sink((int) d); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(I)")),
                "强制转换为 int 应推断为 I，实际: " + callees);
    }

    @Test
    void testEnclosedExpr() {
        Set<String> callees = parseSinkCallees("void test(double d) { sink((d)); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(D)")),
                "括号表达式应透传为 D，实际: " + callees);
    }

    @Test
    void testTernaryHomogeneous() {
        // 两个分支都是 int
        Set<String> callees = parseSinkCallees(
                "void test(boolean flag, int x, int y) { sink(flag ? x : y); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(I)")),
                "同类型三元表达式应推断为 I，实际: " + callees);
    }

    @Test
    void testObjectCreationArg() {
        Set<String> callees = parseSinkCallees("void test() { sink(new ArrayList<>()); }");
        // 应推断为 Ljava/util/ArrayList;
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(Ljava/util/ArrayList;)")),
                "new ArrayList() 应推断为 Ljava/util/ArrayList;，实际: " + callees);
    }

    @Test
    void testArrayCreation() {
        Set<String> callees = parseSinkCallees("void test() { sink(new int[10]); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink([I)")),
                "new int[10] 应推断为 [I，实际: " + callees);
    }

    @Test
    void testArrayAccess() {
        Set<String> callees = parseSinkCallees("void test(int[] arr) { sink(arr[0]); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(I)")),
                "int[] 元素访问应推断为 I，实际: " + callees);
    }

    @Test
    void testNestedCallLength() {
        Set<String> callees = parseSinkCallees("void test() { sink(\"hello\".length()); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(I)")),
                "String.length() 应启发式推断为 I，实际: " + callees);
    }

    @Test
    void testNestedCallIsEmpty() {
        Set<String> callees = parseSinkCallees("void test() { sink(\"world\".isEmpty()); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(Z)")),
                "String.isEmpty() 应启发式推断为 Z，实际: " + callees);
    }

    @Test
    void testNestedCallToLowerCase() {
        Set<String> callees = parseSinkCallees("void test() { sink(\"world\".toLowerCase()); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(Ljava/lang/String;)")),
                "String.toLowerCase() 应启发式推断为 Ljava/lang/String;，实际: " + callees);
    }

    @Test
    void testStaticEnumFieldAccessArg() {
        Set<String> callees = parseSinkCallees("void test() { sink(HttpMethod.GET); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(Lorg/springframework/http/HttpMethod;)")),
                "HttpMethod.GET 应推断为 HttpMethod，实际: " + callees);
    }

    @Test
    void testClassLiteralArg() {
        Set<String> callees = parseSinkCallees("void test() { sink(byte[].class); }");
        assertTrue(callees.stream().anyMatch(c -> c.contains(".sink(Ljava/lang/Class;)")),
                "byte[].class 应推断为 Class，实际: " + callees);
    }

    @Test
    void testRestTemplateExchangeCallSignature() {
        String src = "package com.example.test;\n" +
                "import java.util.Collections;\n" +
                "import org.springframework.http.HttpEntity;\n" +
                "import org.springframework.http.HttpHeaders;\n" +
                "import org.springframework.http.HttpMethod;\n" +
                "import org.springframework.http.MediaType;\n" +
                "import org.springframework.http.ResponseEntity;\n" +
                "import org.springframework.web.client.RestTemplate;\n" +
                "public class Demo {\n" +
                "    private final RestTemplate restTemplate = new RestTemplate();\n" +
                "    void test(String imageUrl) {\n" +
                "        HttpHeaders headers = new HttpHeaders();\n" +
                "        headers.setAccept(Collections.singletonList(MediaType.ALL));\n" +
                "        HttpEntity<String> entity = new HttpEntity<>(headers);\n" +
                "        ResponseEntity<byte[]> response = restTemplate.exchange(imageUrl, HttpMethod.GET, entity, byte[].class);\n" +
                "    }\n" +
                "}\n";
        Map<String, Set<String>> graph = gen.analyzeJavaSource(src, CLASS_PREFIX);

        Set<String> testCallees = null;
        for (Map.Entry<String, Set<String>> e : graph.entrySet()) {
            if (e.getKey().contains(".test(")) {
                testCallees = e.getValue();
                break;
            }
        }
        assertNotNull(testCallees, "test() 方法节点应存在");
        String allCallees = String.join("\n", testCallees);

        assertTrue(testCallees.stream().anyMatch(c -> c.contains(
                        ".exchange(Ljava/lang/String;Lorg/springframework/http/HttpMethod;Lorg/springframework/http/HttpEntity;Ljava/lang/Class;)Lorg/springframework/http/ResponseEntity;")),
                "RestTemplate.exchange 签名应保留 HttpMethod/HttpEntity/Class/ResponseEntity，实际: " + allCallees);
        assertFalse(testCallees.stream().anyMatch(c -> c.contains(
                        ".exchange(Ljava/lang/String;Ljava/lang/Object;Lorg/springframework/http/HttpEntity;Ljava/lang/Object;)Ljava/lang/Object;")),
                "RestTemplate.exchange 不应退化为 Object/Object/Object，实际: " + allCallees);
    }

    @Test
    void testResponseEntityGetBodyPreservesByteArrayGeneric() {
        String src = "package com.example.test;\n" +
                "import org.springframework.http.ResponseEntity;\n" +
                "public class Demo {\n" +
                "    void test(ResponseEntity<byte[]> response) {\n" +
                "        sink(response.getBody());\n" +
                "    }\n" +
                "    native void sink(Object o);\n" +
                "    native void sink(byte[] bytes);\n" +
                "}\n";
        Map<String, Set<String>> graph = gen.analyzeJavaSource(src, CLASS_PREFIX);

        Set<String> testCallees = null;
        for (Map.Entry<String, Set<String>> e : graph.entrySet()) {
            if (e.getKey().contains(".test(")) {
                testCallees = e.getValue();
                break;
            }
        }
        assertNotNull(testCallees, "test() 方法节点应存在");
        String allCallees = String.join("\n", testCallees);

        assertTrue(testCallees.stream().anyMatch(c -> c.contains(".getBody()Lbyte[];")),
                "ResponseEntity<byte[]>.getBody() 应保留 byte[] 返回，实际: " + allCallees);
        assertTrue(testCallees.stream().anyMatch(c -> c.contains(".sink(Lbyte[];)")),
                "sink(response.getBody()) 应推断为 byte[]，实际: " + allCallees);
    }

    @Test
    void testRestTemplateGetForObjectUsesClassLiteralReturnType() {
        String src = "package com.example.test;\n" +
                "import org.springframework.web.client.RestTemplate;\n" +
                "public class Demo {\n" +
                "    private final RestTemplate restTemplate = new RestTemplate();\n" +
                "    void test(String imageUrl) {\n" +
                "        sink(restTemplate.getForObject(imageUrl, byte[].class));\n" +
                "    }\n" +
                "    native void sink(Object o);\n" +
                "    native void sink(byte[] bytes);\n" +
                "}\n";
        Map<String, Set<String>> graph = gen.analyzeJavaSource(src, CLASS_PREFIX);

        Set<String> testCallees = null;
        for (Map.Entry<String, Set<String>> e : graph.entrySet()) {
            if (e.getKey().contains(".test(")) {
                testCallees = e.getValue();
                break;
            }
        }
        assertNotNull(testCallees, "test() 方法节点应存在");
        String allCallees = String.join("\n", testCallees);

        assertTrue(testCallees.stream().anyMatch(c -> c.contains(".getForObject(Ljava/lang/String;Ljava/lang/Class;)Lbyte[];")),
                "RestTemplate.getForObject 应从 byte[].class 推断返回值，实际: " + allCallees);
        assertTrue(testCallees.stream().anyMatch(c -> c.contains(".sink(Lbyte[];)")),
                "sink(getForObject(...)) 应推断为 byte[]，实际: " + allCallees);
    }

    @Test
    void testParameterizedTypeReferencePreservesBodyType() {
        String src = "package com.example.test;\n" +
                "import java.util.List;\n" +
                "import org.springframework.core.ParameterizedTypeReference;\n" +
                "import org.springframework.web.reactive.function.client.WebClient;\n" +
                "public class Demo {\n" +
                "    private final WebClient webClient = WebClient.builder().build();\n" +
                "    void test(String url) {\n" +
                "        sink(webClient.get().uri(url).retrieve().bodyToMono(new ParameterizedTypeReference<byte[]>() {}).block());\n" +
                "    }\n" +
                "    native void sink(Object o);\n" +
                "    native void sink(byte[] bytes);\n" +
                "}\n";
        Map<String, Set<String>> graph = gen.analyzeJavaSource(src, CLASS_PREFIX);

        Set<String> testCallees = null;
        for (Map.Entry<String, Set<String>> e : graph.entrySet()) {
            if (e.getKey().contains(".test(")) {
                testCallees = e.getValue();
                break;
            }
        }
        assertNotNull(testCallees, "test() 方法节点应存在");
        String allCallees = String.join("\n", testCallees);

        assertTrue(testCallees.stream().anyMatch(c -> c.contains(".bodyToMono(Lorg/springframework/core/ParameterizedTypeReference;)Lreactor/core/publisher/Mono;")),
                "bodyToMono(ParameterizedTypeReference) 应被识别为 Mono 返回，实际: " + allCallees);
        assertTrue(testCallees.stream().anyMatch(c -> c.contains(".block()Lbyte[];")),
                "Mono<byte[]>.block() 应保留 byte[] 返回，实际: " + allCallees);
        assertTrue(testCallees.stream().anyMatch(c -> c.contains(".sink(Lbyte[];)")),
                "sink(...block()) 应推断为 byte[]，实际: " + allCallees);
    }

    @Test
    void testWebClientBodyToMonoClassLiteralThenBlock() {
        String src = "package com.example.test;\n" +
                "import org.springframework.web.reactive.function.client.WebClient;\n" +
                "public class Demo {\n" +
                "    private final WebClient webClient = WebClient.builder().build();\n" +
                "    void test(String url) {\n" +
                "        sink(webClient.get().uri(url).retrieve().bodyToMono(byte[].class).block());\n" +
                "    }\n" +
                "    native void sink(Object o);\n" +
                "    native void sink(byte[] bytes);\n" +
                "}\n";
        Map<String, Set<String>> graph = gen.analyzeJavaSource(src, CLASS_PREFIX);

        Set<String> testCallees = null;
        for (Map.Entry<String, Set<String>> e : graph.entrySet()) {
            if (e.getKey().contains(".test(")) {
                testCallees = e.getValue();
                break;
            }
        }
        assertNotNull(testCallees, "test() 方法节点应存在");
        String allCallees = String.join("\n", testCallees);

        assertTrue(testCallees.stream().anyMatch(c -> c.contains(".bodyToMono(Ljava/lang/Class;)Lreactor/core/publisher/Mono;")),
                "bodyToMono(byte[].class) 应被识别为 Mono 返回，实际: " + allCallees);
        assertTrue(testCallees.stream().anyMatch(c -> c.contains(".block()Lbyte[];")),
                "Mono<byte[]>.block() 应保留 byte[] 返回，实际: " + allCallees);
        assertTrue(testCallees.stream().anyMatch(c -> c.contains(".sink(Lbyte[];)")),
                "sink(...block()) 应推断为 byte[]，实际: " + allCallees);
    }

    // ─────────────────────────────────────────────────────────────────────
    // 7. 方案一：key 不含返回类型（调用方/声明方格式统一）
    // ─────────────────────────────────────────────────────────────────────

    /**
     * 验证同类方法调用的 callee key 不含返回类型（方案一）。
     * key 格式：className.methodName(paramDescriptor)
     */
    @Test
    void testSameClassMethodReturnType() {
        String src = "package com.example.test;\n" +
                "public class Demo {\n" +
                "    private String name;\n" +
                "    String readFile(String path) { return \"\"; }\n" +
                "    void test() { readFile(name); }\n" +
                "}\n";
        Map<String, Set<String>> graph = gen.analyzeJavaSource(src, "com.example.test.Demo");

        Set<String> testCallees = null;
        for (Map.Entry<String, Set<String>> e : graph.entrySet()) {
            if (e.getKey().contains(".test(")) { testCallees = e.getValue(); break; }
        }
        assertNotNull(testCallees, "test() 方法节点应存在");
        Set<String> fc = testCallees;

        // 方案一：callee key 的格式为 className.methodName(params) — 无返回类型
        assertTrue(fc.stream().anyMatch(c -> c.contains(".readFile(Ljava/lang/String;)")),
                "同类方法 readFile(String) 的被调用 key 应包含 .readFile(Ljava/lang/String;)，实际: " + fc);

        // 不应出现任何带返回类型的旧格式
        assertFalse(fc.stream().anyMatch(c -> c.contains(".readFile(Ljava/lang/String;)Ljava/lang/Object;")),
                "不应出现 Ljava/lang/Object; 占位，实际: " + fc);
        assertFalse(fc.stream().anyMatch(c -> c.contains(".readFile(Ljava/lang/String;)Ljava/lang/String;")),
                "方案一不应含显式返回类型 Ljava/lang/String;，实际: " + fc);
    }

    /**
     * 验证跨类调用（globalDeclarationIndex）的 callee key 也不含返回类型（方案一）。
     */
    @Test
    void testCrossClassMethodReturnType() {
        MethodCallGraphGenerator crossGen = new MethodCallGraphGenerator();

        String serviceSrc = "package com.example.vuln.service;\n" +
                "public class FileReadService {\n" +
                "    public String readFile(String path) { return \"\"; }\n" +
                "}\n";
        crossGen.analyzeJavaSource(serviceSrc, "com.example.vuln.service.FileReadService");

        String controllerSrc = "package com.example.vuln.controller;\n" +
                "import com.example.vuln.service.FileReadService;\n" +
                "public class FileReadController {\n" +
                "    private FileReadService fileReadService;\n" +
                "    public String test(String path) {\n" +
                "        return fileReadService.readFile(path);\n" +
                "    }\n" +
                "}\n";
        Map<String, Set<String>> graph =
                crossGen.analyzeJavaSource(controllerSrc, "com.example.vuln.controller.FileReadController");

        Set<String> testCallees = null;
        for (Map.Entry<String, Set<String>> e : graph.entrySet()) {
            if (e.getKey().contains(".test(")) { testCallees = e.getValue(); break; }
        }
        assertNotNull(testCallees, "test() 方法节点应存在");
        Set<String> fc = testCallees;

        // 方案一：跨类 callee key 格式同样为无返回类型
        assertTrue(fc.stream().anyMatch(c -> c.contains(".readFile(Ljava/lang/String;)")),
                "跨类调用 readFile 的 key 应包含 .readFile(Ljava/lang/String;)，实际: " + fc);
        assertFalse(fc.stream().anyMatch(c -> c.contains(".readFile(Ljava/lang/String;)Ljava/lang/Object;")),
                "不应出现 Ljava/lang/Object; 占位，实际: " + fc);
        assertFalse(fc.stream().anyMatch(c -> c.contains(".readFile(Ljava/lang/String;)Ljava/lang/String;")),
                "方案一不应含显式返回类型，实际: " + fc);
    }

    /**
     * 验证方案一对 int 返回类型方法同样生效：callee key 不含 I 后缀。
     */
    @Test
    void testSameClassMethodReturnTypeInt() {
        String src = "package com.example.test;\n" +
                "public class Demo {\n" +
                "    private int count;\n" +
                "    int getCount() { return count; }\n" +
                "    void test() { sink(getCount()); }\n" +
                "    native void sink(Object o);\n" +
                "    native void sink(int i);\n" +
                "}\n";
        Map<String, Set<String>> graph = gen.analyzeJavaSource(src, "com.example.test.Demo");

        Set<String> testCallees = null;
        for (Map.Entry<String, Set<String>> e : graph.entrySet()) {
            if (e.getKey().contains(".test(")) { testCallees = e.getValue(); break; }
        }
        assertNotNull(testCallees, "test() 方法节点应存在");
        Set<String> fc = testCallees;

        // sink(getCount()) → getCount() 的 count 字段为 int → sink 参数推断为 I
        assertTrue(fc.stream().anyMatch(c -> c.contains(".sink(I)")),
                "getCount() 返回 int，sink(getCount()) 参数应为 I，实际: " + fc);

        // 方案一：getCount() 的 callee key 不含返回类型，格式为 .getCount()
        assertTrue(fc.stream().anyMatch(c -> c.contains(".getCount()")),
                "方案一 getCount() 的 callee key 应为 .getCount()，实际: " + fc);
        // 反向：不应出现带 I 后缀的格式
        assertFalse(fc.stream().anyMatch(c -> c.contains(".getCount()I")),
                "方案一不应含显式返回类型 I，实际: " + fc);
    }

    @Test
    void testObjectProviderGetIfAvailablePreservesGenericType() {
        String src = "package com.example.test;\n" +
                "import org.springframework.beans.factory.ObjectProvider;\n" +
                "public class Demo {\n" +
                "    private ObjectProvider<FooService> provider;\n" +
                "    void test() {\n" +
                "        sink(provider.getIfAvailable());\n" +
                "    }\n" +
                "    static class FooService {}\n" +
                "    native void sink(Object o);\n" +
                "    native void sink(FooService service);\n" +
                "}\n";
        Map<String, Set<String>> graph = gen.analyzeJavaSource(src, CLASS_PREFIX);

        Set<String> testCallees = null;
        for (Map.Entry<String, Set<String>> e : graph.entrySet()) {
            if (e.getKey().contains(".test(")) { testCallees = e.getValue(); break; }
        }
        assertNotNull(testCallees, "test() 方法节点应存在");
        String allCallees = String.join("\n", testCallees);

        assertTrue(testCallees.stream().anyMatch(c -> c.contains(".getIfAvailable()Lcom/example/test/Demo$FooService;")),
                "ObjectProvider<FooService>.getIfAvailable() 应保留泛型返回，实际: " + allCallees);
        assertTrue(testCallees.stream().anyMatch(c -> c.contains(".sink(Lcom/example/test/Demo$FooService;)")),
                "sink(provider.getIfAvailable()) 应推断为 FooService，实际: " + allCallees);
    }

    @Test
    void testLombokStyleBuilderBuildResolvesBuiltType() {
        String src = "package com.example.test;\n" +
                "public class Demo {\n" +
                "    void test() {\n" +
                "        sink(Result.builder().name(\"ok\").build());\n" +
                "    }\n" +
                "    static class Result {\n" +
                "        static ResultBuilder builder() { return new ResultBuilder(); }\n" +
                "        static class ResultBuilder {\n" +
                "            ResultBuilder name(String value) { return this; }\n" +
                "            Result build() { return new Result(); }\n" +
                "        }\n" +
                "    }\n" +
                "    native void sink(Object o);\n" +
                "    native void sink(Result result);\n" +
                "}\n";
        Map<String, Set<String>> graph = gen.analyzeJavaSource(src, CLASS_PREFIX);

        Set<String> testCallees = null;
        for (Map.Entry<String, Set<String>> e : graph.entrySet()) {
            if (e.getKey().contains(".test(")) { testCallees = e.getValue(); break; }
        }
        assertNotNull(testCallees, "test() 方法节点应存在");
        String allCallees = String.join("\n", testCallees);

        assertTrue(testCallees.stream().anyMatch(c -> c.contains(".builder()Lcom/example/test/Demo$Result$ResultBuilder;")),
                "builder() 应解析为嵌套 Builder 类型，实际: " + allCallees);
        assertTrue(testCallees.stream().anyMatch(c -> c.contains(".build()Lcom/example/test/Demo$Result;")),
                "Builder.build() 应回到宿主类型，实际: " + allCallees);
        assertTrue(testCallees.stream().anyMatch(c -> c.contains(".sink(Lcom/example/test/Demo$Result;)")),
                "sink(builder().build()) 应推断为 Result，实际: " + allCallees);
    }
}
