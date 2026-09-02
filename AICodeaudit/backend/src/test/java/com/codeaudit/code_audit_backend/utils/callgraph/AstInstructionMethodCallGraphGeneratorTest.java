package com.codeaudit.code_audit_backend.utils.callgraph;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * AST 调用图 golden test：{@code CommandExecutionService} 关键边须与 ASM 字节码路径对齐。
 *
 * @see backend/src/main/java/com/codeaudit/code_audit_backend/controller/对比.md
 */
class AstInstructionMethodCallGraphGeneratorTest {

    private static final String CLASS_NAME = "com.example.vuln.service.CommandExecutionService";
    private static final String EXECUTE_COMMAND =
            CLASS_NAME + ".executeCommand(Ljava/lang/String;)";

    @Test
    void shouldCollectMethodAndCtorCalls() {
        String src = "package com.demo;\n"
                + "class A {\n"
                + "  void f(){ B b = new B(); b.g(); }\n"
                + "}\n"
                + "class B { void g(){} }\n";

        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(Collections.emptyMap());
        Map<String, Set<String>> graph = generator.analyzeFile(src.getBytes(StandardCharsets.UTF_8), "com.demo.A");

        assertFalse(graph.isEmpty());
        String caller = "com.demo.A.f()";
        assertTrue(graph.containsKey(caller), "caller keys: " + graph.keySet());
        Set<String> callees = graph.get(caller);
        assertTrue(callees.stream().anyMatch(c -> c.contains(".<init>(")));
        assertTrue(callees.stream().anyMatch(c -> c.contains(".g(")));
    }

    @Test
    void overloadedMethodCallsKeepArgumentDescriptors() {
        String src = "package com.demo;\n"
                + "class OverloadDemo {\n"
                + "  void run(){ String cmd = source(); sink(cmd); sink(1); sink(new Object()); }\n"
                + "  String source(){ return \"x\"; }\n"
                + "  void sink(String value){}\n"
                + "  void sink(int value){}\n"
                + "  void sink(Object value){}\n"
                + "}\n";

        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(Collections.<String, String>emptyMap());
        Map<String, Set<String>> graph = generator.analyzeFile(
                src.getBytes(StandardCharsets.UTF_8), "com.demo.OverloadDemo");

        String caller = "com.demo.OverloadDemo.run()";
        assertTrue(graph.containsKey(caller), "caller keys: " + graph.keySet());
        Set<String> callees = graph.get(caller);
        String allCallees = callees.stream().sorted().collect(Collectors.joining("\n"));

        assertTrue(callees.contains("com.demo.OverloadDemo.sink(Ljava/lang/String;)"),
                "String 重载应保留 String 描述符\n" + allCallees);
        assertTrue(callees.contains("com.demo.OverloadDemo.sink(I)"),
                "int 重载应保留 I 描述符\n" + allCallees);
        assertTrue(callees.contains("com.demo.OverloadDemo.sink(Ljava/lang/Object;)"),
                "Object 重载应保留对象描述符\n" + allCallees);
        assertFalse(callees.contains("com.demo.OverloadDemo.sink()"),
                "重载调用不应退化为空参\n" + allCallees);
    }

    @Test
    void commandExecutionServiceGoldenEdgesAlignWithBytecodeExpectations() throws IOException {
        byte[] source = loadGoldenSource();
        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(Collections.emptyMap());
        Map<String, Set<String>> graph = generator.analyzeFile(source, CLASS_NAME);

        assertFalse(graph.isEmpty(), "CommandExecutionService 调用图不应为空");
        assertTrue(graph.containsKey(EXECUTE_COMMAND),
                "应包含 executeCommand(String) 调用方节点");

        Set<String> callees = graph.get(EXECUTE_COMMAND);
        String allCallees = callees.stream().sorted().collect(Collectors.joining("\n"));

        assertTrue(callees.stream().anyMatch(c -> c.contains("java.lang.Runtime.getRuntime(")),
                "应解析 Runtime.getRuntime()\n" + allCallees);
        assertTrue(callees.stream().anyMatch(c -> c.contains("java.lang.Runtime.exec(Ljava/lang/String;)")),
                "Runtime.exec 参数应为 String，而非 Object/D\n" + allCallees);
        assertTrue(callees.stream().anyMatch(c -> c.contains("java.lang.StringBuilder.append(Ljava/lang/String;)")),
                "链式 append owner 应为 StringBuilder\n" + allCallees);
        assertTrue(callees.stream().anyMatch(c -> c.contains("java.lang.StringBuilder.<init>()")),
                "应识别 StringBuilder 构造\n" + allCallees);
        assertTrue(callees.stream().anyMatch(c -> c.contains("java.io.BufferedReader.<init>(")),
                "应识别 BufferedReader 构造\n" + allCallees);
        assertTrue(callees.stream().anyMatch(c -> c.contains("java.io.InputStreamReader.<init>(")),
                "应识别 InputStreamReader 构造\n" + allCallees);

        assertFalse(callees.stream().anyMatch(c -> c.contains("exec(D)")),
                "不应出现错误的 exec(D) 描述符\n" + allCallees);
        assertFalse(callees.stream().anyMatch(c -> c.contains(CLASS_NAME + ".append(")),
                "append 不应挂在业务类上\n" + allCallees);
        assertFalse(callees.stream().anyMatch(c -> c.contains(CLASS_NAME + ".getRuntime(")),
                "getRuntime 不应挂在业务类上\n" + allCallees);
    }

    private static byte[] loadGoldenSource() throws IOException {
        try (InputStream in = AstInstructionMethodCallGraphGeneratorTest.class
                .getResourceAsStream("/callgraph-golden/CommandExecutionService.java")) {
            if (in == null) {
                throw new IOException("missing test resource callgraph-golden/CommandExecutionService.java");
            }
            return readAllBytes(in);
        }
    }

    private static byte[] readAllBytes(InputStream in) throws IOException {
        java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
        byte[] chunk = new byte[4096];
        int read;
        while ((read = in.read(chunk)) != -1) {
            buffer.write(chunk, 0, read);
        }
        return buffer.toByteArray();
    }
}
