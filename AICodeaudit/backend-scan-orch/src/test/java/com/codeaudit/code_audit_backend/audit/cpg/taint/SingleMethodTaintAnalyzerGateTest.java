package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * P1/TODO-147：末跳假链剪枝门的保守性回归——
 * 只有「全部形参视为污点后，Sink 危险参数槽位仍不可达」才允许 PRUNABLE；
 * 可达 / 未见 Sink 调用 / 解析失败一律 KEEP（绝不因不确定而剪）。
 */
class SingleMethodTaintAnalyzerGateTest {

    private static final String RUNTIME_SINK = "(?:java\\.lang\\.Runtime\\.exec).*";
    private static final String SINK_LOGICAL_ID = "java.lang.Runtime.exec(Ljava/lang/String;)V";

    private static SingleMethodTaintAnalyzer.LastHopGateDecision gate(String code, String methodEntry) {
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(code);
        TaintSinkSpec spec = new TaintSinkSpec(11L, RUNTIME_SINK, null, SINK_LOGICAL_ID);
        return SingleMethodTaintAnalyzer.gateLastHop(parsed, code, methodEntry, spec);
    }

    /** 参数流入 Sink：全参污点下可达 → KEEP。 */
    @Test
    void paramFlowingToSinkIsKept() {
        String code = "class Gate1 {\n"
                + "  void relay(String cmd) throws Exception {\n"
                + "    Runtime.getRuntime().exec(cmd);\n"
                + "  }\n"
                + "}";
        assertEquals(SingleMethodTaintAnalyzer.LastHopGateDecision.KEEP,
                gate(code, "Gate1.relay"),
                "形参直达 Sink 危险槽位——全参污点必达，不得剪");
    }

    /** 参数间接（赋值中转）流入 Sink → KEEP。 */
    @Test
    void paramThroughLocalIsKept() {
        String code = "class Gate2 {\n"
                + "  void relay(String cmd) throws Exception {\n"
                + "    String c = cmd.trim();\n"
                + "    Runtime.getRuntime().exec(c);\n"
                + "  }\n"
                + "}";
        assertEquals(SingleMethodTaintAnalyzer.LastHopGateDecision.KEEP,
                gate(code, "Gate2.relay"));
    }

    /** 假链核心形态：有形参但 Sink 实参为字面量/常量（Md5Utils 型共享逻辑）→ PRUNABLE。 */
    @Test
    void literalArgWithUnrelatedParamIsPrunable() {
        String code = "class Gate3 {\n"
                + "  void housekeep(String name) throws Exception {\n"
                + "    Runtime.getRuntime().exec(\"killall stale-job\");\n"
                + "  }\n"
                + "}";
        assertEquals(SingleMethodTaintAnalyzer.LastHopGateDecision.PRUNABLE,
                gate(code, "Gate3.housekeep"),
                "全参污点也进不了字面量实参的 Sink 槽位——假链");
    }

    /** 无形式参数：引擎跨跳传播以形参为载体，上游污点无入口 → PRUNABLE。 */
    @Test
    void zeroParamMethodIsPrunable() {
        String code = "class Gate4 {\n"
                + "  void scheduled() throws Exception {\n"
                + "    Runtime.getRuntime().exec(\"df -h\");\n"
                + "  }\n"
                + "}";
        assertEquals(SingleMethodTaintAnalyzer.LastHopGateDecision.PRUNABLE,
                gate(code, "Gate4.scheduled"));
    }

    /** 方法体内未见规则 Sink 调用（动态/反射形态解析器可能看不见）→ 保守 KEEP。 */
    @Test
    void sinkCallNotVisibleInBodyIsKept() {
        String code = "class Gate5 {\n"
                + "  void relay(String cmd) {\n"
                + "    System.out.println(cmd);\n"
                + "  }\n"
                + "}";
        assertEquals(SingleMethodTaintAnalyzer.LastHopGateDecision.KEEP,
                gate(code, "Gate5.relay"),
                "解析模型未见 Sink 调用不构成安全性证明，不得剪");
    }

    /** 方法体未解析（entry 不存在）→ KEEP。 */
    @Test
    void unresolvedMethodIsKept() {
        String code = "class Gate6 {\n"
                + "  void relay(String cmd) throws Exception {\n"
                + "    Runtime.getRuntime().exec(cmd);\n"
                + "  }\n"
                + "}";
        assertEquals(SingleMethodTaintAnalyzer.LastHopGateDecision.KEEP,
                gate(code, "Gate6.missingMethod"));
    }

    /** 入口本身带 Web 源（单节点链形态：末跳即入口）→ KEEP（与多跳链首同口径）。 */
    @Test
    void webAnnotatedEntryIsKept() {
        String code = "import javax.servlet.http.HttpServletRequest;\n"
                + "class Gate7 {\n"
                + "  void handle(HttpServletRequest request) throws Exception {\n"
                + "    Runtime.getRuntime().exec(request.getParameter(\"cmd\"));\n"
                + "  }\n"
                + "}";
        assertEquals(SingleMethodTaintAnalyzer.LastHopGateDecision.KEEP,
                gate(code, "Gate7.handle"));
    }

    /** 污点可达但被净化：净化语义交给全链验证（TT-02 部分净化尚未根治）→ KEEP。 */
    @Test
    void sanitizedPathIsKept() {
        String code = "class Gate8 {\n"
                + "  void relay(String cmd) throws Exception {\n"
                + "    String safe = org.springframework.web.util.HtmlUtils.htmlEscape(cmd);\n"
                + "    Runtime.getRuntime().exec(safe);\n"
                + "  }\n"
                + "}";
        assertEquals(SingleMethodTaintAnalyzer.LastHopGateDecision.KEEP,
                gate(code, "Gate8.relay"),
                "净化判定的保守性由全链验证负责，剪枝门不据 SANITIZED 剪链");
    }
}
