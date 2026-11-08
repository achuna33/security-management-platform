package com.codeaudit.code_audit_backend.audit.cpg;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.CrossHopTaintState;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.TaintHopOptions;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-209/J1 步骤 4：容器键位跨跳全链路（flag 开启）——不走 Neo4j 直调两跳：
 * 上一跳（handler：put evil/safe → daoFind(m)）提取投影 → fromHopResult → hopOptions.v2
 * → 接收跳（daoFind：get 双键 → execute sink）presets 重建 + 污点读点物化。
 *
 * <p>设计稿 §3 形态 1 的跨方法版本（方法内版本见 ContainerCleanReadChannelTest）。
 */
class ContainerCrossHopWiringTest {

    private static final String SOURCE = "package org.owasp.benchmark.helpers;\n"
            + "import javax.servlet.http.*;\n"
            + "import java.io.IOException;\n"
            + "import java.sql.*;\n"
            + "public class T extends HttpServlet {\n"
            + "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {\n"
            + "    String t = request.getParameter(\"p\");\n"
            + "    java.util.Map<String, String> m = new java.util.HashMap<String, String>();\n"
            + "    m.put(\"evil\", t);\n"
            + "    m.put(\"safe\", \"const\");\n"
            + "    daoFind(m);\n"
            + "  }\n"
            + "  void daoFind(java.util.Map<String, String> m) throws IOException {\n"
            + "    java.sql.Statement st = null;\n"
            + "    st.execute(\"SELECT * FROM t WHERE a='\" + m.get(\"evil\") + \"'\");\n"
            + "    st.execute(\"SELECT * FROM t WHERE b='\" + m.get(\"safe\") + \"'\");\n"
            + "  }\n"
            + "}\n";

    private CPGFlowService service;

    @BeforeEach
    void setUp() {
        // J1 flag：携带与重建两侧都以该键门控（TaintTrackingProperties 亦读系统属性）
        System.setProperty("audit.taint-tracking.container-hop-enabled", "true");
        service = new CPGFlowService(null, null);  // Neo4j/框架包依赖仅落图时使用——直调路径可空
    }

    @AfterEach
    void tearDown() {
        System.clearProperty("audit.taint-tracking.container-hop-enabled");
    }

    @Test
    void 跨方法容器投影_携带到接收跳物化污键读点() {
        // 上一跳（链首 V2）：web 源 t 入 map 后 daoFind(m) 逃逸——sink 名 daoFind 触发索引收集
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(SOURCE);
        System.out.println("[wiring-diag] class=" + parsed.getClassName()
                + " methods=" + (parsed.getMethods() == null ? -1 : parsed.getMethods().size())
                + (parsed.getMethods() != null && !parsed.getMethods().isEmpty()
                        ? " first=" + parsed.getMethods().get(0).getName() + "/" + parsed.getMethods().get(0).getSignature()
                        : ""));
        // 方法过滤协议（matchesMethodFilter）：methodNameString = FQN.方法(参数简单名)，
        // nextEntryName = 下一跳入口（与引擎 memoizedHopResult 的 sign/next 同构）
        CPGGraph hop1 = service.buildFlowGraphFromDataFlow(parsed, 1L, SOURCE,
                "org.owasp.benchmark.helpers.T.doPost(javax.servlet.http.HttpServletRequest,javax.servlet.http.HttpServletResponse)",
                "org.owasp.benchmark.helpers.T.daoFind(java.util.Map)", null, TaintHopOptions.v2ChainEntry());

        // 携带侧：m 的全键位视图（evil=true / safe=false）
        Map<Integer, Map<String, Boolean>> projections = hop1.getTaintedArgContainerProjections();
        Map<String, Boolean> view = projections.get(0);
        assertNotNull(view, "flag 开启时容器实参应携带键位投影: " + projections);
        assertEquals(Boolean.TRUE, view.get("evil"));
        assertEquals(Boolean.FALSE, view.get("safe"));

        // 跨跳状态（与 StainTrackingEngineV2 主路径同构）
        CrossHopTaintState state = CrossHopTaintState.fromHopResult(
                new java.util.LinkedHashSet<Integer>(hop1.getTaintedArgIndices()),
                hop1.getTaintedArgVarNames(), hop1.getTaintedArgVarTypes(), projections);
        assertTrue(!state.isEmpty());

        // 接收跳（V2 后续跳）：presets 重建 → 污键读点物化（execute 拼接处 get("evil") 污点可达）
        CPGGraph hop2 = service.buildFlowGraphFromDataFlow(parsed, 1L, SOURCE,
                "org.owasp.benchmark.helpers.T.daoFind(java.util.Map)",
                "java.sql.Statement.execute(java.lang.String)", null, TaintHopOptions.v2(state));
        assertTrue(hop2.getTaintedArgIndices() != null && !hop2.getTaintedArgIndices().isEmpty()
                        || Boolean.TRUE.equals(hop2.getIsContinue()),
                "接收跳污键读点应物化并流向 execute（indices=" + hop2.getTaintedArgIndices()
                        + " continue=" + hop2.getIsContinue() + "）");
    }
}
