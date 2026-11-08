package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-209/J1 净读出污点通道端到端（设计稿 §5b-1/2）：isTainted 词边界正则会把
 * {@code safe = m.get("safe")} 因 receiver 整体污（\bm\b 匹配）拉污——账本键位判净的
 * 调用键经 cleanValues 通道抵消（与 sanitizer/CLEAN helper 同通道）。
 *
 * <p>方法内形态（put/get 同方法）：污键检出 + 净键不检出（FP 消减）；跨方法重建形态
 * （预置切片）由 ContainerCrossHopLedgerTest 覆盖账本层、步骤 3 接线后补全链路。
 */
class ContainerCleanReadChannelTest {

    private static final String SQLI_SPEC_SIGNATURE = "java.sql.Statement.execute(Ljava/lang/String;)Z";

    private static SingleMethodTaintAnalyzer.Result analyze(String code, String entry) {
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(code);
        TaintSinkSpec spec = new TaintSinkSpec(9001L,
                "java\\.sql\\.(Statement|PreparedStatement|CallableStatement)\\.execute\\b.*", null,
                SQLI_SPEC_SIGNATURE);
        return SingleMethodTaintAnalyzer.analyze(parsed, code, entry, spec);
    }

    private static boolean detected(String code, String entry) {
        SingleMethodTaintAnalyzer.Result result = analyze(code, entry);
        return result != null && result.getVerdict() != null
                && (result.getVerdict() == FindingVerdict.PROVEN
                || result.getVerdict() == FindingVerdict.CANDIDATE);
    }

    private static final String HEAD = "import javax.servlet.http.*;\n"
            + "import java.io.IOException;\n"
            + "import java.sql.*;\n";

    private static final String MAP_BODY =
            "public class T extends HttpServlet {\n"
            + "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {\n"
            + "    String t = request.getParameter(\"p\");\n"
            + "    java.util.Map<String, String> m = new java.util.HashMap<String, String>();\n"
            + "    m.put(\"evil\", t);\n"
            + "    m.put(\"safe\", \"const\");\n"
            + "    String evil = m.get(\"evil\");\n"
            + "    String safe = m.get(\"safe\");\n"
            + "    try {\n"
            + "      java.sql.Statement st = null;\n"
            + "      st.execute(\"SELECT * FROM t WHERE a='\" + %s + \"'\");\n"
            + "    } catch (Exception e) {}\n"
            + "  }\n"
            + "}\n";

    @Test
    void 污键读点应检出() {
        String code = HEAD + String.format(MAP_BODY, "evil");
        assertTrue(detected(code, "doPost"), "get(\"evil\") 读污键 → execute 拼接应检出");
    }

    @Test
    void 净键读点不应检出_净读通道抵消正则拉污() {
        String code = HEAD + String.format(MAP_BODY, "safe");
        assertFalse(detected(code, "doPost"),
                "get(\"safe\") 键位判净——净读调用键应抵消 isTainted 对 receiver m 的词边界拉污");
    }
}
