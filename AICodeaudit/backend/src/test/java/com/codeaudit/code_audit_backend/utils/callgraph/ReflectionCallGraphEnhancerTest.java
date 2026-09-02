package com.codeaudit.code_audit_backend.utils.callgraph;

import com.codeaudit.code_audit_backend.config.ReflectionCallGraphSettings;
import com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReflectionCallGraphEnhancerTest {

    private static final String TARGET_CLASS = "com.example.vuln.CommandExecutor";
    private static final String CALLER_CLASS = "com.example.vuln.ReflectiveCaller";

    private static final String TARGET_SOURCE =
            "package com.example.vuln;\n"
                    + "public class CommandExecutor {\n"
                    + "    public void run(String cmd) {\n"
                    + "        Runtime.getRuntime().exec(cmd);\n"
                    + "    }\n"
                    + "}\n";

    @Test
    void chainedForNameGetMethodInvoke_linksToTargetRun() {
        Set<String> callees = parseCallerCallees(
                "    public void reflectCall() throws Exception {\n"
                        + "        Class.forName(\"com.example.vuln.CommandExecutor\")\n"
                        + "            .getMethod(\"run\", String.class)\n"
                        + "            .invoke(null, userInput);\n"
                        + "    }\n");
        assertTrue(callees.stream().anyMatch(c -> c.contains("CommandExecutor.run")
                        && c.contains("Ljava/lang/String;")),
                "链式反射应补边到 CommandExecutor.run(String)，实际: " + callees);
    }

    @Test
    void stepwiseBinding_linksToTargetRun() {
        Set<String> callees = parseCallerCallees(
                "    public void reflectCall() throws Exception {\n"
                        + "        Class<?> clazz = Class.forName(\"com.example.vuln.CommandExecutor\");\n"
                        + "        java.lang.reflect.Method method = clazz.getMethod(\"run\", String.class);\n"
                        + "        method.invoke(null, userInput);\n"
                        + "    }\n");
        assertTrue(callees.stream().anyMatch(c -> c.contains("CommandExecutor.run")),
                "分步反射应补边，实际: " + callees);
    }

    @Test
    void classLiteralGetMethod_linksToTargetRun() {
        Set<String> callees = parseCallerCallees(
                "    public void reflectCall() throws Exception {\n"
                        + "        CommandExecutor.class.getMethod(\"run\", String.class)\n"
                        + "            .invoke(null, userInput);\n"
                        + "    }\n");
        assertTrue(callees.stream().anyMatch(c -> c.contains("CommandExecutor.run")),
                "Class.literal 反射应补边，实际: " + callees);
    }

    @Test
    void stringConcatForName_linksToTargetRun() {
        Set<String> callees = parseCallerCallees(
                "    public void reflectCall() throws Exception {\n"
                        + "        Class.forName(\"com.example.vuln.\" + \"CommandExecutor\")\n"
                        + "            .getMethod(\"run\", String.class)\n"
                        + "            .invoke(null, userInput);\n"
                        + "    }\n");
        assertTrue(callees.stream().anyMatch(c -> c.contains("CommandExecutor.run")),
                "字符串拼接类名应补边，实际: " + callees);
    }

    @Test
    void loadClass_linksToTargetRun() {
        Set<String> callees = parseCallerCallees(
                "    public void reflectCall() throws Exception {\n"
                        + "        Thread.currentThread().getContextClassLoader()\n"
                        + "            .loadClass(\"com.example.vuln.CommandExecutor\")\n"
                        + "            .getMethod(\"run\", String.class)\n"
                        + "            .invoke(null, userInput);\n"
                        + "    }\n");
        assertTrue(callees.stream().anyMatch(c -> c.contains("CommandExecutor.run")),
                "ClassLoader.loadClass 应补边，实际: " + callees);
    }

    @Test
    void staticFinalFieldClassName_linksToTargetRun() {
        Set<String> callees = parseCallerCallees(
                "    private static final String TARGET = \"com.example.vuln.CommandExecutor\";\n"
                        + "    public void reflectCall() throws Exception {\n"
                        + "        Class.forName(TARGET).getMethod(\"run\", String.class).invoke(null, userInput);\n"
                        + "    }\n");
        assertTrue(callees.stream().anyMatch(c -> c.contains("CommandExecutor.run")),
                "静态常量类名应补边，实际: " + callees);
    }

    @Test
    void forNameNewInstance_linksToCtor() {
        String ctorSource =
                "package com.example.vuln;\n"
                        + "public class CommandExecutor {\n"
                        + "    public CommandExecutor() { }\n"
                        + "    public void run(String cmd) { Runtime.getRuntime().exec(cmd); }\n"
                        + "}\n";
        Set<String> callees = parseCallerCallees(
                "    public void reflectCall() throws Exception {\n"
                        + "        Class.forName(\"com.example.vuln.CommandExecutor\").newInstance();\n"
                        + "    }\n",
                ctorSource);
        assertTrue(callees.stream().anyMatch(c -> c.contains("CommandExecutor.<init>")),
                "Class.newInstance 应补边到构造器，实际: " + callees);
    }

    @Test
    void getDeclaredMethod_linksToTargetRun() {
        Set<String> callees = parseCallerCallees(
                "    public void reflectCall() throws Exception {\n"
                        + "        Class.forName(\"com.example.vuln.CommandExecutor\")\n"
                        + "            .getDeclaredMethod(\"run\", String.class)\n"
                        + "            .invoke(null, userInput);\n"
                        + "    }\n");
        assertTrue(callees.stream().anyMatch(c -> c.contains("CommandExecutor.run")),
                "getDeclaredMethod 应补边，实际: " + callees);
    }

    @Test
    void getConstructorNewInstance_linksToTargetCtor() {
        String ctorSource =
                "package com.example.vuln;\n"
                        + "public class CommandExecutor {\n"
                        + "    public CommandExecutor(String cmd) {\n"
                        + "        Runtime.getRuntime().exec(cmd);\n"
                        + "    }\n"
                        + "}\n";
        Set<String> callees = parseCallerCallees(
                "    public void reflectCall() throws Exception {\n"
                        + "        Class.forName(\"com.example.vuln.CommandExecutor\")\n"
                        + "            .getConstructor(String.class)\n"
                        + "            .newInstance(userInput);\n"
                        + "    }\n",
                ctorSource);
        assertTrue(callees.stream().anyMatch(c -> c.contains("CommandExecutor.<init>")),
                "反射构造应补边，实际: " + callees);
    }

    @Test
    void javaParserAlgorithm_alsoGetsReflectionEdge() {
        String callerSource = buildCallerSource(
                "    public void reflectCall() throws Exception {\n"
                        + "        Class.forName(\"com.example.vuln.CommandExecutor\")\n"
                        + "            .getMethod(\"run\", String.class)\n"
                        + "            .invoke(null, userInput);\n"
                        + "    }\n");

        MethodCallGraphGenerator prescan = new MethodCallGraphGenerator();
        prescan.preScanDeclarations(TARGET_SOURCE.getBytes(StandardCharsets.UTF_8), TARGET_CLASS);
        MethodCallGraphGenerator gen = new MethodCallGraphGenerator(prescan.getGlobalDeclarationIndex());
        Map<String, Set<String>> graph = gen.analyzeJavaSource(callerSource, CALLER_CLASS);

        assertTrue(graph.entrySet().stream()
                        .filter(e -> e.getKey().contains("reflectCall"))
                        .anyMatch(e -> e.getValue().stream().anyMatch(c -> c.contains("CommandExecutor.run"))),
                "JavaParser 路径应包含反射补边，实际: " + graph);
    }

    @Test
    void bytecodeEnhancer_linksFromLdcStrings() {
        MethodCallGraphGenerator prescan = new MethodCallGraphGenerator();
        prescan.preScanDeclarations(TARGET_SOURCE.getBytes(StandardCharsets.UTF_8), TARGET_CLASS);

        MethodNode method = new MethodNode();
        method.instructions.add(new LdcInsnNode("com.example.vuln.CommandExecutor"));
        method.instructions.add(new LdcInsnNode("run"));
        method.instructions.add(new MethodInsnNode(
                org.objectweb.asm.Opcodes.INVOKEVIRTUAL,
                "java/lang/reflect/Method",
                "invoke",
                "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;",
                false));

        Set<String> callees = new HashSet<String>();
        ReflectionBytecodeCallGraphEnhancer.enhance(
                method, "com.example.Caller.foo()V", prescan.getGlobalDeclarationIndex(), callees);

        assertTrue(callees.stream().anyMatch(c -> c.contains("CommandExecutor.run")),
                "字节码 ldc 启发式应补边，实际: " + callees);
    }

    @Test
    void bytecodeEnhancer_linksFromLdcClassType() {
        MethodCallGraphGenerator prescan = new MethodCallGraphGenerator();
        prescan.preScanDeclarations(TARGET_SOURCE.getBytes(StandardCharsets.UTF_8), TARGET_CLASS);

        MethodNode method = new MethodNode();
        method.instructions.add(new LdcInsnNode(
                org.objectweb.asm.Type.getObjectType("com/example/vuln/CommandExecutor")));
        method.instructions.add(new LdcInsnNode("run"));
        method.instructions.add(new MethodInsnNode(
                org.objectweb.asm.Opcodes.INVOKEVIRTUAL,
                "java/lang/reflect/Method",
                "invoke",
                "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;",
                false));

        Set<String> callees = new HashSet<String>();
        ReflectionBytecodeCallGraphEnhancer.enhance(
                method, "com.example.Caller.foo()V", prescan.getGlobalDeclarationIndex(), callees);

        assertTrue(callees.stream().anyMatch(c -> c.contains("CommandExecutor.run")),
                "字节码 ldc Class 应补边，实际: " + callees);
    }

    @Test
    void fieldInitExecuteSplit_linksViaClassContext() {
        Set<String> callees = parseCallerCallees(
                "    private Class<?> targetClass;\n"
                        + "    private java.lang.reflect.Method targetMethod;\n"
                        + "    {\n"
                        + "        targetClass = Class.forName(\"com.example.vuln.CommandExecutor\");\n"
                        + "        targetMethod = targetClass.getMethod(\"run\", String.class);\n"
                        + "    }\n"
                        + "    public void reflectCall() throws Exception {\n"
                        + "        targetMethod.invoke(null, userInput);\n"
                        + "    }\n");
        assertTrue(callees.stream().anyMatch(c -> c.contains("CommandExecutor.run")),
                "字段跨方法反射应补边，实际: " + callees);
    }

    @Test
    void methodRegistryMapGetInvoke_linksToTargetRun() {
        Set<String> callees = parseCallerCallees(
                "    public void reflectCall() throws Exception {\n"
                        + "        java.util.Map<String, java.lang.reflect.Method> registry = new java.util.HashMap<>();\n"
                        + "        registry.put(\"run\", CommandExecutor.class.getMethod(\"run\", String.class));\n"
                        + "        registry.get(\"run\").invoke(null, userInput);\n"
                        + "    }\n");
        assertTrue(callees.stream().anyMatch(c -> c.contains("CommandExecutor.run")
                        && c.contains("Ljava/lang/String;")),
                "Map<String, Method> 注册表应补边，实际: " + callees);
    }

    @Test
    void enumMethodNameConstant_linksToTargetRun() {
        Set<String> callees = parseCallerCallees(
                "    enum ReflectiveAction {\n"
                        + "        RUN(\"run\");\n"
                        + "        private final String method;\n"
                        + "        ReflectiveAction(String method) { this.method = method; }\n"
                        + "        String methodName() { return method; }\n"
                        + "    }\n"
                        + "    public void reflectCall() throws Exception {\n"
                        + "        CommandExecutor.class.getMethod(ReflectiveAction.RUN.methodName(), String.class)\n"
                        + "            .invoke(null, userInput);\n"
                        + "    }\n");
        assertTrue(callees.stream().anyMatch(c -> c.contains("CommandExecutor.run")
                        && c.contains("Ljava/lang/String;")),
                "枚举方法名常量应补边，实际: " + callees);
    }

    @Test
    void staticConfigConstantViaLocalVariable_linksToTargetRun() {
        Set<String> callees = parseCallerCallees(
                "    static final class ReflectionConfig {\n"
                        + "        static final String METHOD = \"run\";\n"
                        + "    }\n"
                        + "    public void reflectCall() throws Exception {\n"
                        + "        String method = ReflectionConfig.METHOD;\n"
                        + "        CommandExecutor.class.getMethod(method, String.class).invoke(null, userInput);\n"
                        + "    }\n");
        assertTrue(callees.stream().anyMatch(c -> c.contains("CommandExecutor.run")
                        && c.contains("Ljava/lang/String;")),
                "静态配置常量传播应补边，实际: " + callees);
    }

    @Test
    void dynamicMethodNameWithKnownClass_fallsBackByArgCountWhenEnabled() {
        ReflectionCallGraphSettings previous = enableDynamicReflectionFallback();
        try {
            Set<String> callees = parseCallerCallees(
                    "    public void reflectCall(String methodName) throws Exception {\n"
                            + "        CommandExecutor.class.getMethod(methodName, String.class)\n"
                            + "            .invoke(null, userInput);\n"
                            + "    }\n");
            assertTrue(callees.stream().anyMatch(c -> c.contains("CommandExecutor.run")
                            && c.contains("Ljava/lang/String;")),
                    "类名已知但方法名动态时，应按参数数补候选方法，实际: " + callees);
        } finally {
            ReflectionCallGraphSettings.overrideInstance(previous);
        }
    }

    @Test
    void dynamicMethodNameFallback_narrowsUnknownClassByCurrentPackage() {
        Map<String, String> index = new LinkedHashMap<String, String>();
        index.put("com.example.vuln.CommandExecutor.run#1",
                "com.example.vuln.CommandExecutor.run(Ljava/lang/String;)V");
        index.put("com.other.CommandExecutor.run#1",
                "com.other.CommandExecutor.run(Ljava/lang/String;)V");

        Set<String> targets = ReflectionTargetResolver.resolveByMethodNameAcrossPackage(
                "run", "com.example.vuln", index, 12);

        assertTrue(targets.contains("com.example.vuln.CommandExecutor.run(Ljava/lang/String;)V"),
                "应保留当前包候选: " + targets);
        assertFalse(targets.contains("com.other.CommandExecutor.run(Ljava/lang/String;)V"),
                "不应跨包误连: " + targets);
    }

    @Test
    void disabledSettings_skipsEnhancement() {
        ReflectionCallGraphSettings disabled = new ReflectionCallGraphSettings();
        com.codeaudit.code_audit_backend.config.ReflectionCallGraphProperties props =
                new com.codeaudit.code_audit_backend.config.ReflectionCallGraphProperties();
        props.setEnabled(false);
        disabled.apply(props);
        ReflectionCallGraphSettings previous = ReflectionCallGraphSettings.current();
        ReflectionCallGraphSettings.overrideInstance(disabled);
        try {
            Set<String> callees = parseCallerCallees(
                    "    public void reflectCall() throws Exception {\n"
                            + "        Class.forName(\"com.example.vuln.CommandExecutor\")\n"
                            + "            .getMethod(\"run\", String.class).invoke(null, userInput);\n"
                            + "    }\n");
            assertFalse(callees.stream().anyMatch(c -> c.contains("CommandExecutor.run")
                            && !c.contains("reflect.Method")),
                    "关闭反射补边时不应出现目标方法边，实际: " + callees);
        } finally {
            ReflectionCallGraphSettings.overrideInstance(previous);
        }
    }

    private static Set<String> parseCallerCallees(String methodBody) {
        return parseCallerCallees(methodBody, TARGET_SOURCE);
    }

    private static Set<String> parseCallerCallees(String methodBody, String targetSource) {
        MethodCallGraphGenerator prescan = new MethodCallGraphGenerator();
        prescan.preScanDeclarations(targetSource.getBytes(StandardCharsets.UTF_8), TARGET_CLASS);

        AstInstructionMethodCallGraphGenerator gen =
                new AstInstructionMethodCallGraphGenerator(prescan.getGlobalDeclarationIndex());
        Map<String, Set<String>> graph = gen.analyzeFile(
                buildCallerSource(methodBody).getBytes(StandardCharsets.UTF_8), CALLER_CLASS);

        for (Map.Entry<String, Set<String>> e : graph.entrySet()) {
            if (e.getKey().contains("reflectCall")) {
                return e.getValue();
            }
        }
        return java.util.Collections.emptySet();
    }

    private static String buildCallerSource(String methodBody) {
        return "package com.example.vuln;\n"
                + "public class ReflectiveCaller {\n"
                + "    private String userInput;\n"
                + methodBody
                + "}\n";
    }

    private static ReflectionCallGraphSettings enableDynamicReflectionFallback() {
        ReflectionCallGraphSettings previous = ReflectionCallGraphSettings.current();
        ReflectionCallGraphSettings enabled = new ReflectionCallGraphSettings();
        com.codeaudit.code_audit_backend.config.ReflectionCallGraphProperties props =
                new com.codeaudit.code_audit_backend.config.ReflectionCallGraphProperties();
        props.setEnabled(true);
        props.setDynamicMethodNameFallback(true);
        props.setMaxTargetsPerSite(12);
        enabled.apply(props);
        ReflectionCallGraphSettings.overrideInstance(enabled);
        return previous;
    }
}
