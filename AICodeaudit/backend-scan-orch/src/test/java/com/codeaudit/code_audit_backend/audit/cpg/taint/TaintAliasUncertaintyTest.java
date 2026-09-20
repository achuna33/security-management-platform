package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TaintAliasUncertaintyTest {

    private static final String RUNTIME_SINK = "(?:java\\.lang\\.Runtime\\.exec).*";

    @Test
    void fieldAndIndexAccessAreUncertainAliases() {
        assertTrue(TaintAliasUncertainty.isUncertainAlias("holder.field"));
        assertTrue(TaintAliasUncertainty.isUncertainAlias("items[0]"));
        assertFalse(TaintAliasUncertainty.isUncertainAlias("command"));
        assertFalse(TaintAliasUncertainty.isUncertainAlias("request.getParameter("));
        assertFalse(TaintAliasUncertainty.isUncertainAlias("Runtime.getRuntime"));
    }

    @Test
    void fieldAliasReachSinkIsCandidateNotProven() {
        String code = "import javax.servlet.http.HttpServletRequest;\n"
                + "class Demo {\n"
                + "  static class Box { String value; }\n"
                + "  void run(HttpServletRequest request) throws Exception {\n"
                + "    String command = request.getParameter(\"cmd\");\n"
                + "    Box box = new Box();\n"
                + "    box.value = command;\n"
                + "    Runtime.getRuntime().exec(box.value);\n"
                + "  }\n"
                + "}";
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(code);
        TaintSinkSpec spec = new TaintSinkSpec(11L, RUNTIME_SINK, null,
                "java.lang.Runtime.exec(Ljava/lang/String;)V");
        SingleMethodTaintAnalyzer.Result result =
                SingleMethodTaintAnalyzer.analyze(parsed, code, "Demo.run", spec);
        assertEquals(FindingVerdict.CANDIDATE, result.getVerdict(),
                "field alias must not be authoritative PROVEN: " + result.getReason());
        assertTrue(result.isIncompleteBinding());
    }
}
