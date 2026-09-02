package com.codeaudit.code_audit_backend.utils.callgraph;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AstLambdaCallGraphTest {

    @Test
    void streamLambdaCreatesPseudoMethodBetweenCallerAndSink() {
        String source = "package com.demo;\n"
                + "import java.util.List;\n"
                + "class LambdaDemo {\n"
                + "  void run(List<String> input, String cmd) {\n"
                + "    input.stream().map(x -> sink(cmd + x)).forEach(y -> audit(y));\n"
                + "  }\n"
                + "  String sink(String value) { return value; }\n"
                + "  void audit(String value) { }\n"
                + "}\n";

        Map<String, Set<String>> graph = analyze(source);
        String caller = "com.demo.LambdaDemo.run(Ljava/util/List;Ljava/lang/String;)";
        assertTrue(graph.containsKey(caller), "graph keys=" + graph.keySet());
        String lambdaKey = findLambdaCalleeCalling(graph, graph.get(caller), "LambdaDemo.sink(Ljava/lang/String;)");
        assertFalse(lambdaKey.isEmpty(), "caller 应先连到 lambda 伪方法: " + graph.get(caller));
        assertTrue(lambdaKey.contains("Ljava/lang/String;"),
                "lambda 伪方法参数应包含捕获变量 cmd 类型: " + lambdaKey);
        assertTrue(graph.containsKey(lambdaKey), "lambda node missing: " + lambdaKey);
        assertTrue(graph.get(lambdaKey).stream().anyMatch(c -> c.contains("LambdaDemo.sink(Ljava/lang/String;)")),
                "lambda body 应连到 sink: " + graph.get(lambdaKey));
    }

    @Test
    void asyncLambdaCreatesPseudoMethodBetweenCallerAndSink() {
        String source = "package com.demo;\n"
                + "import java.util.concurrent.CompletableFuture;\n"
                + "class AsyncDemo {\n"
                + "  void run(String cmd) {\n"
                + "    CompletableFuture.supplyAsync(() -> { sink(cmd); return cmd; });\n"
                + "  }\n"
                + "  void sink(String value) { }\n"
                + "}\n";

        Map<String, Set<String>> graph = analyze(source);
        String caller = "com.demo.AsyncDemo.run(Ljava/lang/String;)";
        assertTrue(graph.containsKey(caller), "graph keys=" + graph.keySet());
        String lambdaKey = findLambdaCalleeCalling(graph, graph.get(caller), "AsyncDemo.sink(Ljava/lang/String;)");
        assertFalse(lambdaKey.isEmpty(), "caller 应先连到 async lambda 伪方法: " + graph.get(caller));
        assertTrue(graph.get(lambdaKey).stream().anyMatch(c -> c.contains("AsyncDemo.sink(Ljava/lang/String;)")),
                "async lambda body 应连到 sink: " + graph.get(lambdaKey));
    }

    private static Map<String, Set<String>> analyze(String source) {
        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(Collections.<String, String>emptyMap());
        return generator.analyzeFile(source.getBytes(StandardCharsets.UTF_8), "com.demo.LambdaDemo");
    }

    private static String findLambdaCalleeCalling(Map<String, Set<String>> graph, Set<String> callees, String target) {
        for (String callee : callees) {
            if (!callee.contains(".lambda$")) {
                continue;
            }
            Set<String> lambdaCallees = graph.get(callee);
            if (lambdaCallees != null && lambdaCallees.stream().anyMatch(item -> item.contains(target))) {
                return callee;
            }
        }
        return "";
    }
}
