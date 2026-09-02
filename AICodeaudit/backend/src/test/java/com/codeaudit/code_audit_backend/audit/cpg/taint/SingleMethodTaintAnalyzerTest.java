package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class SingleMethodTaintAnalyzerTest {

    private static final String RUNTIME_SINK = "(?:java\\.lang\\.Runtime\\.exec).*";

    @Test
    void provesWebSourceReachingLocalSinkDangerousArgument() {
        SingleMethodTaintAnalyzer.Result result = analyze(
                "String command = request.getParameter(\"cmd\");\n"
                        + "Runtime.getRuntime().exec(command);",
                RUNTIME_SINK, null, "java.lang.Runtime.exec(Ljava/lang/String;)V");

        assertEquals(FindingVerdict.PROVEN, result.getVerdict());
    }

    @Test
    void constantOverwriteBeforeSinkIsNotReachable() {
        SingleMethodTaintAnalyzer.Result result = analyze(
                "String command = request.getParameter(\"cmd\");\n"
                        + "command = \"fixed\";\n"
                        + "Runtime.getRuntime().exec(command);",
                RUNTIME_SINK, null, "java.lang.Runtime.exec(Ljava/lang/String;)V");

        assertEquals(FindingVerdict.NOT_REACHABLE, result.getVerdict());
    }

    @Test
    void sanitizerBeforeSinkProducesSanitizedVerdict() {
        SingleMethodTaintAnalyzer.Result result = analyze(
                "String raw = request.getParameter(\"cmd\");\n"
                        + "String command = validateCommand(raw);\n"
                        + "Runtime.getRuntime().exec(command);",
                RUNTIME_SINK, "validateCommand", "java.lang.Runtime.exec(Ljava/lang/String;)V");

        assertEquals(FindingVerdict.SANITIZED, result.getVerdict());
    }

    @Test
    void sanitizerAfterSinkDoesNotProtectSink() {
        SingleMethodTaintAnalyzer.Result result = analyze(
                "String command = request.getParameter(\"cmd\");\n"
                        + "Runtime.getRuntime().exec(command);\n"
                        + "validateCommand(command);",
                RUNTIME_SINK, "validateCommand", "java.lang.Runtime.exec(Ljava/lang/String;)V");

        assertEquals(FindingVerdict.PROVEN, result.getVerdict());
    }

    @Test
    void sameNamedMethodOnUnrelatedReceiverIsNotSink() {
        SingleMethodTaintAnalyzer.Result result = analyze(
                "String command = request.getParameter(\"cmd\");\n"
                        + "Helper helper = new Helper();\n"
                        + "helper.exec(command);",
                RUNTIME_SINK, null, "java.lang.Runtime.exec(Ljava/lang/String;)V");

        assertEquals(FindingVerdict.NOT_REACHABLE, result.getVerdict());
    }

    @Test
    void unknownDangerousArgumentPolicyIsInconclusive() {
        SingleMethodTaintAnalyzer.Result result = analyze(
                "String value = request.getParameter(\"value\");\n"
                        + "CustomSink.consume(value);",
                "CustomSink\\.consume.*", null, "app.CustomSink.consume(Ljava/lang/String;)V");

        assertEquals(FindingVerdict.INCONCLUSIVE, result.getVerdict());
    }

    @Test
    void provesTaintedReceiverReachingNoArgumentSink() {
        SingleMethodTaintAnalyzer.Result result = analyze(
                "java.io.InputStream input = request.getInputStream();\n"
                        + "java.io.ObjectInputStream objectInput = new java.io.ObjectInputStream(input);\n"
                        + "objectInput.readObject();",
                "java\\.io\\.ObjectInputStream\\.readObject.*", null,
                "java.io.ObjectInputStream.readObject()Ljava/lang/Object;");

        assertEquals(FindingVerdict.PROVEN, result.getVerdict());
    }

    private SingleMethodTaintAnalyzer.Result analyze(String statements,
                                                      String sinkPattern,
                                                      String sanitizerPattern,
                                                      String sinkLogicalId) {
        String code = "import javax.servlet.http.HttpServletRequest;\n"
                + "class Demo {\n"
                + "  void run(HttpServletRequest request) throws Exception {\n"
                + statements + "\n"
                + "  }\n"
                + "  String validateCommand(String value) { return \"safe\"; }\n"
                + "  static class Helper { void exec(String value) {} }\n"
                + "  static class CustomSink { static void consume(String value) {} }\n"
                + "}";
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(code);
        TaintSinkSpec spec = new TaintSinkSpec(11L, sinkPattern, sanitizerPattern, sinkLogicalId);
        return SingleMethodTaintAnalyzer.analyze(parsed, code, "Demo.run", spec);
    }
}
