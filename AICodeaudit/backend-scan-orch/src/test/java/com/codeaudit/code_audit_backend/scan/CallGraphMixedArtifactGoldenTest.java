package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.neo4j.service.CallGraphFilePayload;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphProjectAccumulator;
import com.codeaudit.code_audit_backend.neo4j.service.MethodCallGraphService;
import com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator;
import com.codeaudit.code_audit_backend.utils.callgraph.AstInstructionMethodCallGraphGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CallGraphMixedArtifactGoldenTest {

    private static final String ENTRY_SOURCE = "src/main/java/com/demo/MixedEdgeGolden.java";
    private static final String ENTRY_CLASS = "BOOT-INF/classes/com/demo/MixedEdgeGolden.class";
    private static final String ENTRY_ANONYMOUS_CLASS = "BOOT-INF/classes/com/demo/MixedEdgeGolden$1.class";
    private static final String ENTRY_IMPL_CLASS = "BOOT-INF/classes/com/demo/BillingServiceImpl.class";

    @TempDir
    Path tempDir;

    @Test
    void mixedSourceAndBytecodeArtifactKeepsBytecodeEdgesWithSourceTags() throws Exception {
        String source = goldenSource();
        Path classesDir = compileGoldenSource(source);

        Map<String, byte[]> raw = new LinkedHashMap<String, byte[]>();
        raw.put(ENTRY_SOURCE, source.getBytes(StandardCharsets.UTF_8));
        raw.put(ENTRY_CLASS, Files.readAllBytes(classesDir.resolve("com/demo/MixedEdgeGolden.class")));
        raw.put(ENTRY_ANONYMOUS_CLASS, Files.readAllBytes(classesDir.resolve("com/demo/MixedEdgeGolden$1.class")));
        raw.put(ENTRY_IMPL_CLASS, Files.readAllBytes(classesDir.resolve("com/demo/BillingServiceImpl.class")));

        CallGraphArtifactSplit split = CallGraphArtifactSplit.split(raw, "java源码");
        assertEquals(CallGraphArtifactSplit.Mode.MIXED, split.getMode());
        assertEquals(1, split.getJavaFiles().size());
        assertEquals(3, split.getClassFiles().size());
        assertEquals(1, split.getOverlappingClassFiles());
        assertTrue(split.getClassFiles().containsKey(ENTRY_CLASS));
        assertTrue(split.getClassFiles().containsKey(ENTRY_ANONYMOUS_CLASS));
        assertTrue(split.getClassFiles().containsKey(ENTRY_IMPL_CLASS));

        MethodCallGraphService parser = new MethodCallGraphService(null, null);
        Map<String, byte[]> combined = new LinkedHashMap<String, byte[]>();
        combined.putAll(split.getJavaFiles());
        combined.putAll(split.getClassFiles());
        Map<String, String> sharedIndex = parser.preScanAllDeclarations(combined);
        CallGraphProjectAccumulator accumulator = new CallGraphProjectAccumulator();

        for (Map.Entry<String, byte[]> entry : split.getJavaFiles().entrySet()) {
            String className = CallGraphClassNameResolver.entryToClassName(entry.getKey());
            CallGraphFilePayload payload = parser.parseCallGraphFile(entry.getKey(),
                    new AstInstructionMethodCallGraphGenerator(sharedIndex),
                    entry.getValue(), className, 7L, false);
            accumulator.merge(payload);
        }
        for (Map.Entry<String, byte[]> entry : split.getClassFiles().entrySet()) {
            String className = CallGraphClassNameResolver.entryToClassName(entry.getKey());
            CallGraphFilePayload payload = parser.parseCallGraphFile(entry.getKey(),
                    new MethodCallGraphGenerator(sharedIndex),
                    entry.getValue(), className, 7L, false);
            accumulator.merge(payload);
        }

        assertTrue(accumulator.getNodeCount() > 0);
        assertTrue(accumulator.getRelationshipCount() > 0);
        assertTrue(hasRelationshipSource(accumulator, "SOURCE"));
        assertTrue(hasRelationshipSource(accumulator, "BYTECODE"));
        assertTrue(hasRelationshipSource(accumulator, "SYNTHETIC"));
        assertFalse(findSyntheticAnonymousRunEdge(accumulator).isEmpty(),
                "匿名内部类 run() -> outer.helper() 字节码边应进入混编聚合结果");
        assertTrue(hasLogicalEdge(accumulator,
                        "MixedEdgeGolden.callService(Ljava/lang/String;)",
                        "BillingServiceImpl.charge(Ljava/lang/String;)"),
                "源码接口调用应通过混编预扫描补齐到 class-only 实现类");
    }

    private Path compileGoldenSource(String source) throws Exception {
        Path sourceDir = tempDir.resolve("src/com/demo");
        Path classesDir = tempDir.resolve("classes");
        Files.createDirectories(sourceDir);
        Files.createDirectories(classesDir);
        Path sourceFile = sourceDir.resolve("MixedEdgeGolden.java");
        Path implSourceFile = sourceDir.resolve("BillingServiceImpl.java");
        Files.write(sourceFile, source.getBytes(StandardCharsets.UTF_8));
        Files.write(implSourceFile, billingServiceImplSource().getBytes(StandardCharsets.UTF_8));

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler, "需要 JDK JavaCompiler，不能使用 JRE 运行该测试");
        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<JavaFileObject>();
        StandardJavaFileManager fileManager = compiler.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8);
        Iterable<? extends JavaFileObject> units = fileManager.getJavaFileObjectsFromFiles(
                Arrays.asList(sourceFile.toFile(), implSourceFile.toFile()));
        Boolean ok = compiler.getTask(null, fileManager, diagnostics,
                Arrays.asList("-source", "8", "-target", "8", "-d", classesDir.toString()),
                null, units).call();
        fileManager.close();
        assertTrue(Boolean.TRUE.equals(ok), formatDiagnostics(diagnostics));
        return classesDir;
    }

    private static boolean hasRelationshipSource(CallGraphProjectAccumulator accumulator, String expectedSource) {
        for (Map<String, Object> rel : accumulator.getRelationshipsList()) {
            Object sources = rel.get("sources");
            if (sources instanceof Iterable<?>) {
                for (Object source : (Iterable<?>) sources) {
                    if (expectedSource.equals(source)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static String findSyntheticAnonymousRunEdge(CallGraphProjectAccumulator accumulator) {
        // 字节码边的方法 id 不带返回类型尾巴：与源码侧节点、索引登记同形，混编时两边才能连到同一个节点
        for (Map<String, Object> rel : accumulator.getRelationshipsList()) {
            Object callerId = rel.get("callerId");
            Object calleeId = rel.get("calleeId");
            Object sources = rel.get("sources");
            String caller = callerId != null ? String.valueOf(callerId) : "";
            String callee = calleeId != null ? String.valueOf(calleeId) : "";
            if (caller.contains("MixedEdgeGolden$1.run()")
                    && callee.contains("MixedEdgeGolden.helper()")
                    && containsSource(sources, "SYNTHETIC")) {
                return caller + " -> " + callee;
            }
        }
        return "";
    }

    private static boolean containsSource(Object sources, String expectedSource) {
        if (sources instanceof Iterable<?>) {
            for (Object source : (Iterable<?>) sources) {
                if (expectedSource.equals(source)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean hasLogicalEdge(CallGraphProjectAccumulator accumulator,
                                          String expectedCaller,
                                          String expectedCallee) {
        for (Map<String, Object> rel : accumulator.getRelationshipsList()) {
            String caller = String.valueOf(rel.get("callerId"));
            String callee = String.valueOf(rel.get("calleeId"));
            if (caller.contains(expectedCaller) && callee.contains(expectedCallee)) {
                return true;
            }
        }
        return false;
    }

    private static String formatDiagnostics(DiagnosticCollector<JavaFileObject> diagnostics) {
        StringBuilder out = new StringBuilder("golden source 编译失败:");
        List<Diagnostic<? extends JavaFileObject>> items = diagnostics.getDiagnostics();
        for (Diagnostic<? extends JavaFileObject> item : items) {
            out.append('\n').append(item);
        }
        return out.toString();
    }

    private static String goldenSource() {
        return "package com.demo;\n"
                + "interface BillingService { void charge(String cmd); }\n"
                + "public class MixedEdgeGolden {\n"
                + "  private BillingService billingService;\n"
                + "  public void callService(String cmd) { billingService.charge(cmd); }\n"
                + "  public void fromSource() { helper(); }\n"
                + "  public void helper() { }\n"
                + "  public Runnable anonymousTask() {\n"
                + "    return new Runnable() {\n"
                + "      public void run() { helper(); }\n"
                + "    };\n"
                + "  }\n"
                + "}\n";
    }

    private static String billingServiceImplSource() {
        return "package com.demo;\n"
                + "class BillingServiceImpl implements BillingService {\n"
                + "  public void charge(String cmd) { cmd.length(); }\n"
                + "}\n";
    }
}
