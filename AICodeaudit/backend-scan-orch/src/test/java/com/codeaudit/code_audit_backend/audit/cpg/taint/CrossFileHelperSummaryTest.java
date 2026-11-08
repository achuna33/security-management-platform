package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;

import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-211/J3② 跨类 helper 判净摘要：制品内跨文件 helper（净化语义在另一类）经
 * 同构摘要判净后，主类调用不再无差别穿透——fp 消减（00894 SeparateClassRequest
 * 形态的通用化；同文件版见第四轮 SameFileMethodSummarizer）。
 */
class CrossFileHelperSummaryTest {

    private static final String MAIN = "package org.owasp.benchmark.testcode;\n"
            + "import java.io.IOException;\n"
            + "import javax.servlet.ServletException;\n"
            + "import javax.servlet.http.HttpServlet;\n"
            + "import javax.servlet.http.HttpServletRequest;\n"
            + "import javax.servlet.http.HttpServletResponse;\n"
            + "import org.owasp.benchmark.helpers.ValueCleaner;\n"
            + "public class CrossFileMain extends HttpServlet {\n"
            + "  private static final long serialVersionUID = 1L;\n"
            + "  public void doPost(HttpServletRequest request, HttpServletResponse response)\n"
            + "          throws ServletException, IOException {\n"
            + "    response.setContentType(\"text/html;charset=UTF-8\");\n"
            + "    String param = request.getParameter(\"p\");\n"
            + "    String v = ValueCleaner.toClean(param);\n"
            + "    try {\n"
            + "      java.sql.Statement st = null;\n"
            + "      st.execute(\"SELECT * FROM t WHERE a='\" + v + \"'\");\n"
            + "    } catch (Exception e) {}\n"
            + "  }\n"
            + "}\n";

    private static final String HELPER = "package org.owasp.benchmark.helpers;\n"
            + "public class ValueCleaner {\n"
            + "  public static String toClean(String s) {\n"
            + "    int n = Integer.parseInt(s);\n"  // 数值强转净化（白名单内）+ 赋值式中转（第四轮先例形态）
            + "    return String.valueOf(n);\n"
            + "  }\n"
            + "}\n";

    private static boolean detected(Map<String, String> crossFile) {
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(MAIN);
        TaintSinkSpec spec = new TaintSinkSpec(9001L,
                "java\\.sql\\.(Statement|PreparedStatement|CallableStatement)\\.execute\\b.*", null,
                "java.sql.Statement.execute(Ljava/lang/String;)Z");
        SingleMethodTaintAnalyzer.Result r = SingleMethodTaintAnalyzer.analyze(
                parsed, MAIN, "CrossFileMain.doPost", spec, null, crossFile);
        return r != null && r.getVerdict() != null
                && (r.getVerdict() == FindingVerdict.PROVEN
                || r.getVerdict() == FindingVerdict.CANDIDATE);
    }

    @Test
    void 跨类净化helper判净_注入后不检出() {
        Map<String, String> cross = new HashMap<String, String>();
        cross.put("toClean", HELPER);
        assertFalse(detected(cross),
                "跨类 helper 判净（parseInt 数值强转）注入后，println 不应检出（fp 消减）");
    }

    @Test
    void 无注入保持穿透现状() {
        assertTrue(detected(Collections.<String, String>emptyMap()),
                "未注入跨类源码时保持既有穿透（判定不回退）——跨类 callee 污点传播到 println");
    }

    @Test
    void 穿透型helper不判净() {
        String passthrough = "package org.owasp.benchmark.helpers;\n"
                + "public class ValueCleaner {\n"
                + "  public static String toClean(String s) {\n"
                + "    return s.trim();\n"  // 穿透（trim 非净化语义面）
                + "  }\n"
                + "}\n";
        Map<String, String> cross = new HashMap<String, String>();
        cross.put("toClean", passthrough);
        assertTrue(detected(cross),
                "穿透型跨类 helper 不得判净（只收窄不放宽语义）");
    }
}
