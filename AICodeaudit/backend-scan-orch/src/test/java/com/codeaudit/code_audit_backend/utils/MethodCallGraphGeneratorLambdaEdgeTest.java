package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;

import javax.tools.JavaCompiler;
import javax.tools.SimpleJavaFileObject;
import javax.tools.ToolProvider;
import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.net.URI;
import java.util.Collections;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-142 待办③：字节码 invokedynamic（lambda/方法引用）补边回归。
 *
 * <p>lambda/方法引用编译为 invokedynamic + LambdaMetafactory，此前字节码两条路径只扫
 * MethodInsnNode/visitMethodInsn——class-only 制品里 lambda 体与方法引用目标结构性零边。
 * 修复后 implMethod（bsmArgs 中的 Handle）按 MethodInsnNode 同口径建 CALLS 边。</p>
 */
class MethodCallGraphGeneratorLambdaEdgeTest {

    private static final String SOURCE = String.join("\n",
            "package com.example.lambda;",
            "import java.util.function.Function;",
            "import java.util.function.Supplier;",
            "public class Handler {",
            "    public String viaLambda(String input) {",
            "        Function<String, String> fn = s -> sanitize(s);",
            "        return fn.apply(input);",
            "    }",
            "    public String viaMethodRef(String input) {",
            "        Supplier<String> s = this::load;",
            "        return s.get() + input;",
            "    }",
            "    String sanitize(String value) {",
            "        return value.trim();",
            "    }",
            "    String load() {",
            "        return \"base\";",
            "    }",
            "}",
            "");

    @Test
    void lambdaBodyImplMethodGetsEdgeFromEnclosingMethod() {
        Map<String, Set<String>> graph = new MethodCallGraphGenerator()
                .analyzeClass(compileInMemory(), "com.example.lambda.Handler");

        // viaLambda → lambda$viaLambda$0（lambda 体合成的 implMethod）
        // 字节码图的方法 id 不带返回类型尾巴（JvmMethodIds.normalizeIndexId），与索引登记、源码侧节点同形
        Set<String> viaLambdaCallees = graph.get(
                "com.example.lambda.Handler.viaLambda(Ljava/lang/String;)");
        assertNotNull(viaLambdaCallees, "viaLambda 应入图");
        boolean hasLambdaImplEdge = false;
        for (String callee : viaLambdaCallees) {
            if (callee.startsWith("com.example.lambda.Handler.lambda$viaLambda$0")) {
                hasLambdaImplEdge = true;
            }
        }
        assertTrue(hasLambdaImplEdge,
                "viaLambda 应有指向 lambda$viaLambda$0 的 invokedynamic 补边，实际: " + viaLambdaCallees);

        // lambda$viaLambda$0 → sanitize（lambda 体内调用随合成方法体正常扫出）
        boolean lambdaToSanitize = false;
        for (Map.Entry<String, Set<String>> entry : graph.entrySet()) {
            if (entry.getKey().contains("lambda$viaLambda$0")
                    && entry.getValue().toString().contains("Handler.sanitize")) {
                lambdaToSanitize = true;
            }
        }
        assertTrue(lambdaToSanitize, "lambda 合成方法体内应扫出 sanitize 调用");
    }

    @Test
    void methodReferenceTargetGetsEdgeFromEnclosingMethod() {
        Map<String, Set<String>> graph = new MethodCallGraphGenerator()
                .analyzeClass(compileInMemory(), "com.example.lambda.Handler");

        Set<String> viaRefCallees = graph.get(
                "com.example.lambda.Handler.viaMethodRef(Ljava/lang/String;)");
        assertNotNull(viaRefCallees, "viaMethodRef 应入图");
        boolean hasLoadEdge = false;
        for (String callee : viaRefCallees) {
            if (callee.startsWith("com.example.lambda.Handler.load")) {
                hasLoadEdge = true;
            }
        }
        assertTrue(hasLoadEdge,
                "this::load 方法引用应建边到 Handler.load，实际: " + viaRefCallees);
    }

    /** 内存编译：源码 → class 字节（JDK8 系统 javac，-g 保留行号；输出经 ForwardingFileManager 捕获）。 */
    private static byte[] compileInMemory() {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler, "测试环境需提供系统 javac");
        ClassOutput classOutput = new ClassOutput("com.example.lambda.Handler");
        javax.tools.JavaFileManager fileManager =
                new javax.tools.ForwardingJavaFileManager<javax.tools.JavaFileManager>(
                        compiler.getStandardFileManager(null, null, null)) {
                    @Override
                    public javax.tools.JavaFileObject getJavaFileForOutput(
                            javax.tools.JavaFileManager.Location location,
                            String className,
                            javax.tools.JavaFileObject.Kind kind,
                            javax.tools.FileObject sibling) {
                        return classOutput;
                    }
                };
        JavaCompiler.CompilationTask task = compiler.getTask(
                null, fileManager, null,
                Collections.singletonList("-g"),
                null,
                Collections.singletonList(new SourceObject("com.example.lambda.Handler", SOURCE)));
        assertTrue(task.call(), "夹具源码应编译成功");
        return classOutput.out.toByteArray();
    }

    private static final class SourceObject extends SimpleJavaFileObject {
        private final String content;

        SourceObject(String className, String content) {
            super(URI.create("string:///" + className.replace('.', '/') + ".java"), Kind.SOURCE);
            this.content = content;
        }

        @Override
        public CharSequence getCharContent(boolean ignoreEncodingErrors) {
            return content;
        }
    }

    private static final class ClassOutput extends SimpleJavaFileObject {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();

        ClassOutput(String className) {
            super(URI.create("bytes:///" + className.replace('.', '/') + ".class"), Kind.CLASS);
        }

        @Override
        public OutputStream openOutputStream() {
            return out;
        }
    }
}
