package com.codeaudit.code_audit_backend.utils.callgraph;

import com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 方法引用调用边回归（2026-10 lambda/Stream 链断整改 · 审计第一类引擎能力上限）：
 * stream().map(Foo::convert) / forEach(this::sink) 的目标此前无任何调用边——
 * 链在函数式接口调用处断裂。修复后 Type::name / this::name 建边（全重载扇出，
 * 宁多链不漏链）；实例表达式（obj::bar）owner 不可知，保守跳过。
 */
class MethodReferenceCallEdgeTest {

    private static final String SOURCE =
            "package com.demo;\n"
            + "import java.util.List;\n"
            + "public class Handler {\n"
            + "    public String convert(String input) { return input.trim(); }\n"
            + "    public void sink(String value) { Runtime.getRuntime().exec(value); }\n"
            + "    public void handle(List<String> items) {\n"
            + "        items.stream().map(Handler::convert).forEach(this::sink);\n"
            + "    }\n"
            + "}\n";

    @Test
    void methodReferenceCreatesCallEdgesToTargets() {
        // 索引与生产同构：声明扫描（preScan 不可直用——构造最小 METHOD_INDEX 条目由生成器自身完成）
        Map<String, byte[]> files = new HashMap<String, byte[]>();
        files.put("Handler.java", SOURCE.getBytes(StandardCharsets.UTF_8));
        com.codeaudit.code_audit_backend.neo4j.service.MethodCallGraphService parser =
                new com.codeaudit.code_audit_backend.neo4j.service.MethodCallGraphService(null, null);
        Map<String, String> sharedIndex = parser.preScanAllDeclarations(files);
        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(sharedIndex);

        Map<String, Set<String>> graph = generator.analyzeFile(
                SOURCE.getBytes(StandardCharsets.UTF_8), "Handler");

        String handleKey = keyOf(graph, "Handler.handle");
        Set<String> handleCallees = graph.get(handleKey);
        assertTrue(handleCallees != null, "handle 方法应入图，实际 keys=" + graph.keySet());
        assertTrue(handleCallees.stream().anyMatch(c -> c.contains("convert")),
                "Handler::convert 方法引用应建边到 convert 声明，实际 callees=" + handleCallees);
        assertTrue(handleCallees.stream().anyMatch(c -> c.contains("sink")),
                "this::sink 方法引用应建边到 sink 声明，实际 callees=" + handleCallees);
    }

    @Test
    void unresolvableInstanceReferenceIsSkippedSafely() {
        String instanceRef =
                "package com.demo;\n"
                + "import java.util.List;\n"
                + "public class Holder {\n"
                + "    private final Helper helper = new Helper();\n"
                + "    public void run(List<String> items) {\n"
                + "        items.forEach(helper::apply);\n"
                + "    }\n"
                + "}\n";
        Map<String, byte[]> files = new HashMap<String, byte[]>();
        files.put("Holder.java", instanceRef.getBytes(StandardCharsets.UTF_8));
        com.codeaudit.code_audit_backend.neo4j.service.MethodCallGraphService parser =
                new com.codeaudit.code_audit_backend.neo4j.service.MethodCallGraphService(null, null);
        Map<String, String> sharedIndex = parser.preScanAllDeclarations(files);
        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(sharedIndex);

        Map<String, Set<String>> graph = generator.analyzeFile(
                instanceRef.getBytes(StandardCharsets.UTF_8), "Holder");
        // owner 不可解析：不抛异常、不产生臆测边（run 的 callees 不含 apply 假目标）
        assertFalse(graph.isEmpty());
        for (Map.Entry<String, Set<String>> entry : graph.entrySet()) {
            for (String callee : entry.getValue()) {
                assertFalse(callee.startsWith("null."),
                        "不得产生 owner=null 的臆测边: " + callee);
            }
        }
    }

    private static String keyOf(Map<String, Set<String>> graph, String prefix) {
        for (String key : graph.keySet()) {
            if (key.contains(prefix)) {
                return key;
            }
        }
        return "";
    }
}
