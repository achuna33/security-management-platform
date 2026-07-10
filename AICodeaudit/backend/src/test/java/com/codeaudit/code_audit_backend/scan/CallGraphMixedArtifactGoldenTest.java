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

        CallGraphArtifactSplit split = CallGraphArtifactSplit.split(raw, "java源码");
        assertEquals(CallGraphArtifactSplit.Mode.MIXED, split.getMode());
        assertEquals(1, split.getJavaFiles().size());
        assertEquals(2, split.getClassFiles().size());
        assertEquals(1, split.getOverlappingClassFiles());
        assertTrue(split.getClassFiles().containsKey(ENTRY_CLASS));
        assertTrue(split.getClassFiles().containsKey(ENTRY_ANONYMOUS_CLASS));

        MethodCallGraphService parser = new MethodCallGraphService(null, null);
        Map<String, String> sharedIndex = parser.preScanAllDeclarations(split.getJavaFiles());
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
                    new MethodCallGraphGenerator(),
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
    }

    private Path compileGoldenSource(String source) throws Exception {
        Path sourceDir = tempDir.resolve("src/com/demo");
        Path classesDir = tempDir.resolve("classes");
        Files.createDirectories(sourceDir);
        Files.createDirectories(classesDir);
        Path sourceFile = sourceDir.resolve("MixedEdgeGolden.java");
        Files.write(sourceFile, source.getBytes(StandardCharsets.UTF_8));

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler, "需要 JDK JavaCompiler，不能使用 JRE 运行该测试");
        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<JavaFileObject>();
        StandardJavaFileManager fileManager = compiler.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8);
        Iterable<? extends JavaFileObject> units = fileManager.getJavaFileObjectsFromFiles(
                Arrays.asList(sourceFile.toFile()));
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
        for (Map<String, Object> rel : accumulator.getRelationshipsList()) {
            Object callerId = rel.get("callerId");
            Object calleeId = rel.get("calleeId");
            Object sources = rel.get("sources");
            String caller = callerId != null ? String.valueOf(callerId) : "";
            String callee = calleeId != null ? String.valueOf(calleeId) : "";
            if (caller.contains("MixedEdgeGolden$1.run()V")
                    && callee.contains("MixedEdgeGolden.helper()V")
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
                + "public class MixedEdgeGolden {\n"
                + "  public void fromSource() { helper(); }\n"
                + "  public void helper() { }\n"
                + "  public Runnable anonymousTask() {\n"
                + "    return new Runnable() {\n"
                + "      public void run() { helper(); }\n"
                + "    };\n"
                + "  }\n"
                + "}\n";
    }
}
