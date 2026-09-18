package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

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
    void sanitizerAfterUnhitSinkIsNotSanitized() {
        SingleMethodTaintAnalyzer.Result result = analyze(
                "String command = request.getParameter(\"cmd\");\n"
                        + "Runtime.getRuntime().exec(\"fixed\");\n"
                        + "validateCommand(command);",
                RUNTIME_SINK, "validateCommand", "java.lang.Runtime.exec(Ljava/lang/String;)V");

        assertEquals(FindingVerdict.NOT_REACHABLE, result.getVerdict());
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
    void unknownSinkFallsBackToDefaultDangerousArgumentZero() {
        // M1 修复：目录清单外的未知 Sink 默认危险位 {0}，污点进入 arg0 即可确认，
        // 不再因"规则未声明参数槽位"而永远 INCONCLUSIVE（结构性漏报修复）
        SingleMethodTaintAnalyzer.Result result = analyze(
                "String value = request.getParameter(\"value\");\n"
                        + "CustomSink.consume(value);",
                "CustomSink\\.consume.*", null, "app.CustomSink.consume(Ljava/lang/String;)V");

        assertEquals(FindingVerdict.PROVEN, result.getVerdict());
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

    @Test
    void allParamsFallbackExposesAssumedSource() {
        // M5 修复：无 Web 源、无 request 类型参数 → 全参回退入口，必须透出 assumedSource=true
        String code = "class Demo2 {\n"
                + "  void run(String raw) throws Exception {\n"
                + "    String command = raw;\n"
                + "    Runtime.getRuntime().exec(command);\n"
                + "  }\n"
                + "}";
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(code);
        TaintSinkSpec spec = new TaintSinkSpec(11L, RUNTIME_SINK, null,
                "java.lang.Runtime.exec(Ljava/lang/String;)V");
        SingleMethodTaintAnalyzer.Result result =
                SingleMethodTaintAnalyzer.analyze(parsed, code, "Demo2.run", spec);

        assertEquals(FindingVerdict.CANDIDATE, result.getVerdict());
        assertTrue(result.isAssumedSource(), "全参回退入口必须透出 assumedSource");
    }

    @Test
    void allParamsFallbackUnconfirmedIsInconclusiveNotNotReachable() {
        String code = "class Demo2 {\n"
                + "  void run(String raw) throws Exception {\n"
                + "    Runtime.getRuntime().exec(\"fixed\");\n"
                + "  }\n"
                + "}";
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(code);
        TaintSinkSpec spec = new TaintSinkSpec(11L, RUNTIME_SINK, null,
                "java.lang.Runtime.exec(Ljava/lang/String;)V");
        SingleMethodTaintAnalyzer.Result result =
                SingleMethodTaintAnalyzer.analyze(parsed, code, "Demo2.run", spec);

        assertEquals(FindingVerdict.INCONCLUSIVE, result.getVerdict());
        assertTrue(result.isAssumedSource());
    }

    @Test
    void webSourceDoesNotSetAssumedSource() {
        SingleMethodTaintAnalyzer.Result result = analyze(
                "String command = request.getParameter(\"cmd\");\n"
                        + "Runtime.getRuntime().exec(command);",
                RUNTIME_SINK, null, "java.lang.Runtime.exec(Ljava/lang/String;)V");

        assertEquals(FindingVerdict.PROVEN, result.getVerdict());
        assertFalse(result.isAssumedSource(), "真实 Web 源入口不得标记为 assumedSource");
        assertFalse(result.isIncompleteBinding());
    }

    @Test
    void identifiedMqEntryWithCompleteBindingIsProven() {
        String code = "class DemoMq {\n"
                + "  @org.springframework.kafka.annotation.KafkaListener(topics = \"cmds\")\n"
                + "  void onMessage(String command) throws Exception {\n"
                + "    Runtime.getRuntime().exec(command);\n"
                + "  }\n"
                + "}";
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(code);
        TaintSinkSpec spec = new TaintSinkSpec(11L, RUNTIME_SINK, null,
                "java.lang.Runtime.exec(Ljava/lang/String;)V");
        SingleMethodTaintAnalyzer.Result result =
                SingleMethodTaintAnalyzer.analyze(parsed, code, "DemoMq.onMessage", spec);

        assertEquals(FindingVerdict.PROVEN, result.getVerdict());
        assertFalse(result.isAssumedSource(), "已识别 MQ 入口完整绑定不得标 assumedSource");
    }

    @Test
    void identifiedScheduledEntryWithCompleteBindingIsProven() {
        String code = "class DemoJob {\n"
                + "  @org.springframework.scheduling.annotation.Scheduled(cron = \"0 * * * * ?\")\n"
                + "  void run(String command) throws Exception {\n"
                + "    Runtime.getRuntime().exec(command);\n"
                + "  }\n"
                + "}";
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(code);
        TaintSinkSpec spec = new TaintSinkSpec(11L, RUNTIME_SINK, null,
                "java.lang.Runtime.exec(Ljava/lang/String;)V");
        SingleMethodTaintAnalyzer.Result result =
                SingleMethodTaintAnalyzer.analyze(parsed, code, "DemoJob.run", spec);

        assertEquals(FindingVerdict.PROVEN, result.getVerdict());
        assertFalse(result.isAssumedSource());
    }

    @Test
    void comparisonStatementIsNotMisreadAsCleaningAssignment() {
        // L2 回归：command 先被常量覆盖（真正净化），随后出现 == 比较语句。
        // 旧正则 \s*=\s* 会把 `command == "fixed";` 误当赋值（latest="= \"fixed\"" 非字面量），
        // 导致净化失效误判 PROVEN；修复后比较语句不参与赋值判定，保持 NOT_REACHABLE。
        SingleMethodTaintAnalyzer.Result result = analyze(
                "String command = request.getParameter(\"cmd\");\n"
                        + "command = \"fixed\";\n"
                        + "boolean same = command == \"fixed\";\n"
                        + "Runtime.getRuntime().exec(command);",
                RUNTIME_SINK, null, "java.lang.Runtime.exec(Ljava/lang/String;)V");

        assertEquals(FindingVerdict.NOT_REACHABLE, result.getVerdict());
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
