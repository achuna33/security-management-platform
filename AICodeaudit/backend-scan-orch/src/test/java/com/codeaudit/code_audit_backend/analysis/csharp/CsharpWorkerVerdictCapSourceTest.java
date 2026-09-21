package com.codeaudit.code_audit_backend.analysis.csharp;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CsharpWorkerVerdictCapSourceTest {

    private static final Pattern ASSIGN_PROVEN = Pattern.compile(
            "verdict\\s*=\\s*\"PROVEN\"|\"PROVEN\",\\s*0\\.");

    @Test
    void markupAnalyzersStillDoNotEmitProvenVerdict() throws Exception {
        Path root = workerRoot();
        List<Path> files = Arrays.asList(
                root.resolve("ClassicAsp/ClassicAspAnalyzer.cs"),
                root.resolve("Aspx/AspxAnalyzer.cs"),
                root.resolve("Taint/TaintEngine.cs"));
        for (Path file : files) {
            assertTrue(Files.isRegularFile(file), "missing " + file);
            String src = new String(Files.readAllBytes(file), StandardCharsets.UTF_8);
            assertFalse(ASSIGN_PROVEN.matcher(src).find(), "line-level analyzer still assigns PROVEN in " + file);
            assertTrue(src.contains("CANDIDATE"), file + " should keep CANDIDATE");
        }
    }

    @Test
    void sourcePipelineDoesNotRunLineTaintEngine() throws Exception {
        Path pipeline = workerRoot().resolve("Pipeline/AnalysisPipeline.cs");
        String src = new String(Files.readAllBytes(pipeline), StandardCharsets.UTF_8);
        assertTrue(src.contains("new CompilationTaintEngine(spec).Analyze"));
        assertFalse(src.contains("new TaintEngine(spec).Analyze(inventory, facts)"),
                "source path must not dual-run line-level TaintEngine");
        Path dnlib = workerRoot().resolve("Il/DnlibAnalyzer.cs");
        String il = new String(Files.readAllBytes(dnlib), StandardCharsets.UTF_8);
        assertTrue(il.contains("new TaintEngine(_spec)"),
                "IL decompile compat must keep TaintEngine");
    }

    @Test
    void compilationTaintEngineEmitsProvenViaIOperation() throws Exception {
        Path file = workerRoot().resolve("Taint/CompilationTaintEngine.cs");
        assertTrue(Files.isRegularFile(file));
        String src = new String(Files.readAllBytes(file), StandardCharsets.UTF_8);
        assertTrue(src.contains("IOperation"));
        assertTrue(src.contains("CSharpCompilation"));
        assertTrue(src.contains("PROVEN"));
        assertTrue(src.contains("DefaultMaxDepth = 8"));
    }

    private static Path workerRoot() {
        Path root = Paths.get("..", "csharp-analysis-worker");
        if (!Files.isDirectory(root)) {
            root = Paths.get("csharp-analysis-worker");
        }
        return root;
    }
}
