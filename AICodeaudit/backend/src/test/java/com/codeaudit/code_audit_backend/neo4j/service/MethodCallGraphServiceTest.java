package com.codeaudit.code_audit_backend.neo4j.service;

import com.codeaudit.code_audit_backend.config.ReflectionCallGraphProperties;
import com.codeaudit.code_audit_backend.config.ReflectionCallGraphSettings;
import com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator;
import com.codeaudit.code_audit_backend.utils.callgraph.AstInstructionMethodCallGraphGenerator;
import com.codeaudit.code_audit_backend.utils.callgraph.ReflectionCallGraphEnhancer;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MethodCallGraphServiceTest {

    @Test
    void resolveRelationshipSourceMarksJavaAndBytecodeEdges() {
        assertEquals("SOURCE", MethodCallGraphService.resolveRelationshipSource("com/demo/Foo.java"));
        assertEquals("BYTECODE", MethodCallGraphService.resolveRelationshipSource("com/demo/Foo.class"));
    }

    @Test
    void resolveRelationshipSourceMarksCommonSyntheticBytecodeEdges() {
        assertEquals("SYNTHETIC", MethodCallGraphService.resolveRelationshipSource("com/demo/Foo$1.class"));
        assertEquals("SYNTHETIC", MethodCallGraphService.resolveRelationshipSource("com/demo/Foo$$Lambda$42.class"));
        assertTrue(MethodCallGraphService.isSyntheticClassEntry("com/demo/Foo$1$Local.class"));
        assertFalse(MethodCallGraphService.isSyntheticClassEntry("com/demo/Foo$Inner.class"));
    }

    @Test
    void parseCallGraphFileMarksDynamicReflectionFallbackReason() {
        ReflectionCallGraphSettings previous = ReflectionCallGraphSettings.current();
        ReflectionCallGraphSettings enabled = new ReflectionCallGraphSettings();
        ReflectionCallGraphProperties props = new ReflectionCallGraphProperties();
        props.setEnabled(true);
        props.setDynamicMethodNameFallback(true);
        props.setMaxTargetsPerSite(12);
        enabled.apply(props);
        ReflectionCallGraphSettings.overrideInstance(enabled);
        try {
            String targetClass = "com.example.vuln.CommandExecutor";
            String targetSource = "package com.example.vuln;\n"
                    + "public class CommandExecutor {\n"
                    + "    public void run(String cmd) { Runtime.getRuntime().exec(cmd); }\n"
                    + "}\n";
            MethodCallGraphGenerator prescan = new MethodCallGraphGenerator();
            prescan.preScanDeclarations(targetSource.getBytes(StandardCharsets.UTF_8), targetClass);
            AstInstructionMethodCallGraphGenerator generator =
                    new AstInstructionMethodCallGraphGenerator(prescan.getGlobalDeclarationIndex());

            String callerSource = "package com.example.vuln;\n"
                    + "public class ReflectiveCaller {\n"
                    + "    private String userInput;\n"
                    + "    public void reflectCall(String methodName) throws Exception {\n"
                    + "        CommandExecutor.class.getMethod(methodName, String.class)\n"
                    + "            .invoke(null, userInput);\n"
                    + "    }\n"
                    + "}\n";
            MethodCallGraphService service = new MethodCallGraphService(null, null);
            CallGraphFilePayload payload = service.parseCallGraphFile(
                    "com/example/vuln/ReflectiveCaller.java",
                    generator,
                    callerSource.getBytes(StandardCharsets.UTF_8),
                    "com.example.vuln.ReflectiveCaller",
                    100L,
                    false);

            List<Map<String, Object>> relationships = payload.getRelationships();
            boolean found = false;
            for (Map<String, Object> rel : relationships) {
                Object calleeId = rel.get("calleeId");
                if (calleeId != null && String.valueOf(calleeId).contains("CommandExecutor.run")) {
                    found = true;
                    assertEquals(ReflectionCallGraphEnhancer.SYNTHETIC_REASON_DYNAMIC_FALLBACK,
                            rel.get("syntheticReason"));
                    assertTrue(String.valueOf(rel.get("sources")).contains("SYNTHETIC"),
                            "动态反射回退边应标记 SYNTHETIC，实际: " + rel);
                }
            }
            assertTrue(found, "应生成动态反射回退目标边，实际: " + relationships);
        } finally {
            ReflectionCallGraphSettings.overrideInstance(previous);
        }
    }
}
