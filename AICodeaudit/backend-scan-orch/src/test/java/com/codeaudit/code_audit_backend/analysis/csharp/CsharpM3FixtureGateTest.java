package com.codeaudit.code_audit_backend.analysis.csharp;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.jupiter.api.Assertions.assertTrue;

class CsharpM3FixtureGateTest {

    @Test
    void classicAspAndWebformsAndHybridFixturesExist() throws Exception {
        Path root = workerRoot();
        Path classic = root.resolve("tests/fixtures/classic-asp/vulnerable.asp");
        Path encoded = root.resolve("tests/fixtures/classic-asp/encoded.asp");
        Path aspx = root.resolve("tests/fixtures/webforms-demo/Default.aspx");
        Path codeBehind = root.resolve("tests/fixtures/webforms-demo/Default.aspx.cs");
        Path hybrid = root.resolve("tests/fixtures/hybrid-bin/src/VulnerableLib.cs");
        assertTrue(Files.isRegularFile(classic), classic.toString());
        assertTrue(Files.isRegularFile(encoded));
        assertTrue(Files.isRegularFile(aspx));
        assertTrue(Files.isRegularFile(codeBehind));
        assertTrue(Files.isRegularFile(hybrid));
        String asp = read(classic);
        assertTrue(asp.contains("Request"));
        assertTrue(asp.contains("Response.Write"));
        assertTrue(asp.contains("Execute"));
        String page = read(aspx);
        assertTrue(page.contains("Request"));
        assertTrue(page.contains("<%="));
        String lib = read(hybrid);
        assertTrue(lib.contains("SqlCommand"));
    }

    @Test
    void ilValueFlowAndOptionalDecompilerAreShipped() throws Exception {
        Path root = workerRoot();
        String flow = read(root.resolve("Il/IlValueFlow.cs"));
        assertTrue(flow.contains("Ldarg"));
        assertTrue(flow.contains("PROVEN"));
        assertTrue(flow.contains("CANDIDATE"));
        String decompiler = read(root.resolve("Il/OptionalDecompiler.cs"));
        assertTrue(decompiler.contains("CSHARP_WORKER_DECOMPILE"));
        assertTrue(decompiler.contains("IsEnabled"));
        String aspx = read(root.resolve("Aspx/AspxAnalyzer.cs"));
        assertTrue(aspx.contains("HtmlEncode"));
        String asp = read(root.resolve("ClassicAsp/ClassicAspAnalyzer.cs"));
        assertTrue(asp.contains("Server.HTMLEncode"));
        assertTrue(asp.contains("CANDIDATE"));
    }

    private static String read(Path path) throws Exception {
        assertTrue(Files.isRegularFile(path), "missing " + path);
        return new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
    }

    private static Path workerRoot() {
        Path root = Paths.get("..", "csharp-analysis-worker");
        if (!Files.isDirectory(root)) {
            root = Paths.get("csharp-analysis-worker");
        }
        return root;
    }
}
