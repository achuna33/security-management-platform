package com.codeaudit.code_audit_backend.audit.cpg;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.CrossHopTaintState;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.TaintHopOptions;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-210/J2（D14）步骤 3 跨跳端到端：跳A（污形参 → this.x 写）提取字段槽 →
 * fromHopResult → 跳B（v = this.x 读 → execute sink）预注入 + 归一读回。
 *
 * <p>预测表（冻结）：①携带侧 {x:true}（只含污字段）；②跳B execute 实参污点收集
 * （预注入 + 步骤 1 归一双通道）；③弱绑定降信 incompleteTaintBinding=true（receiver 折叠）。
 */
class FieldCrossHopWiringTest {

    private static final String SOURCE = "package org.owasp.benchmark.helpers;\n"
            + "import java.io.IOException;\n"
            + "public class FieldHopT {\n"
            + "  private String x;\n"
            + "  public void writer(String param) {\n"
            + "    this.x = param;\n"
            + "  }\n"
            + "  public void reader() throws IOException {\n"
            + "    try {\n"
            + "      java.sql.Statement st = null;\n"
            + "      st.execute(\"SELECT * FROM t WHERE a='\" + this.x + \"'\");\n"
            + "    } catch (Exception e) {}\n"
            + "  }\n"
            + "}\n";

    private CPGFlowService service;

    @BeforeEach
    void setUp() {
        System.setProperty("audit.taint-tracking.field-hop-enabled", "true");
        service = new CPGFlowService(null, null);
    }

    @AfterEach
    void tearDown() {
        System.clearProperty("audit.taint-tracking.field-hop-enabled");
    }

    @Test
    void 字段槽跨跳_提取到预注入贯通() {
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(SOURCE);

        // 跳A（接收跳形态：污形参 param）→ this.x 写 → 字段槽提取
        CrossHopTaintState seed = CrossHopTaintState.fromHopResult(
                new java.util.LinkedHashSet<Integer>(java.util.Arrays.asList(0)),
                java.util.Collections.emptyMap(), null);
        CPGGraph hopA = service.buildFlowGraphFromDataFlow(parsed, 1L, SOURCE,
                "org.owasp.benchmark.helpers.FieldHopT.writer(java.lang.String)",
                "org.owasp.benchmark.helpers.FieldHopT.reader()",
                new java.util.LinkedHashSet<Integer>(java.util.Arrays.asList(0)),
                TaintHopOptions.v2(seed));
        Map<String, Boolean> projection = hopA.getTaintedFieldProjection();
        assertNotNull(projection);
        assertEquals(java.util.Collections.singletonMap("x", Boolean.TRUE), projection,
                "写侧证明：this.x = param（污）→ 槽投影只含污字段 x");

        // 跨跳（引擎主路径同构）
        CrossHopTaintState stateB = CrossHopTaintState.fromHopResult(
                new java.util.LinkedHashSet<Integer>(hopA.getTaintedArgIndices()),
                hopA.getTaintedArgVarNames(), hopA.getTaintedArgVarTypes(),
                hopA.getTaintedArgContainerProjections(), hopA.getTaintedFieldProjection());
        assertFalse(stateB.isEmpty());

        // 跳B（reader）：预注入 x + 步骤1 归一读回 this.x → execute 实参污点
        CPGGraph hopB = service.buildFlowGraphFromDataFlow(parsed, 1L, SOURCE,
                "org.owasp.benchmark.helpers.FieldHopT.reader()",
                "java.sql.Statement.execute(java.lang.String)",
                null, TaintHopOptions.v2(stateB));
        assertTrue(hopB.getTaintedArgIndices() != null && !hopB.getTaintedArgIndices().isEmpty(),
                "预注入+归一双通道：this.x 读回 → execute 实参污点应收集: " + hopB.getTaintedArgIndices());
        assertTrue(Boolean.TRUE.equals(hopB.isIncompleteTaintBinding()),
                "receiver 折叠弱绑定：字段槽消费应降信（M6 通道）");
    }
}
