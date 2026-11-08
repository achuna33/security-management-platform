package com.codeaudit.code_audit_backend.audit.cpg;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.TaintHopOptions;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-210/D14 步骤 1：CFS 读侧键归一——`this.field`/`obj.field` 读源与写侧裸键
 * `field`（D-III 入表口径）的精确失配修复（受字段表门控，防 a.b 局部链误归一）。
 *
 * <p>修复前：中央跳引擎无 SMTA 的 \b 正则兜底，`y = this.name` 的 source 整串
 * `this.name` 查表失配 → 单跳内字段读断链（taint-tracking-algorithm-analysis §D14 原点）。
 */
class FieldReadKeyNormalizationTest {

    @Test
    void 归一规则_末段入字段表才归一() {
        Set<String> fields = new HashSet<String>(Arrays.asList("name", "query"));
        assertEquals("name", CPGFlowService.normalizeFieldKey("this.name", fields));
        assertEquals("query", CPGFlowService.normalizeFieldKey("obj.query", fields));
        // 门控：末段不在字段表 / 无点 / 空表 → 原样（局部链 a.b 不误归一）
        assertEquals("a.util", CPGFlowService.normalizeFieldKey("a.util", fields));
        assertEquals("name", CPGFlowService.normalizeFieldKey("name", fields));
        assertEquals("this.name", CPGFlowService.normalizeFieldKey("this.name", null));
    }

    @Test
    void 接收跳字段写读链贯通_修复前断链() {
        // D14 接收跳形态（设计 §2.3 场景）：污形参（跨跳绑定）→ this.name 写（裸键入表，
        // D-III 口径）→ v = this.name 读（修复前精确失配）→ execute sink
        String source = "package org.owasp.benchmark.helpers;\n"
                + "import java.io.IOException;\n"
                + "public class FieldHopT {\n"
                + "  private String name;\n"
                + "  public void handler(String param) throws IOException {\n"
                + "    this.name = param;\n"
                + "    String v = this.name;\n"
                + "    try {\n"
                + "      java.sql.Statement st = null;\n"
                + "      st.execute(\"SELECT * FROM t WHERE a='\" + v + \"'\");\n"
                + "    } catch (Exception e) {}\n"
                + "  }\n"
                + "}\n";
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(source);
        CPGFlowService service = new CPGFlowService(null, null);
        // 跨跳状态：形参 0（param）污点（模拟上一跳传入）
        com.codeaudit.code_audit_backend.audit.cpg.taintv2.CrossHopTaintState state =
                com.codeaudit.code_audit_backend.audit.cpg.taintv2.CrossHopTaintState.fromHopResult(
                        new java.util.LinkedHashSet<Integer>(java.util.Arrays.asList(0)),
                        java.util.Collections.emptyMap(), null);
        CPGGraph hop = service.buildFlowGraphFromDataFlow(parsed, 1L, source,
                "org.owasp.benchmark.helpers.FieldHopT.handler(java.lang.String)",
                "java.sql.Statement.execute(java.lang.String)",
                new java.util.LinkedHashSet<Integer>(java.util.Arrays.asList(0)),
                TaintHopOptions.v2(state));
        // 修复前：this.name 读源精确失配 → execute 拿不到污点实参（indices 空）
        assertTrue(hop.getTaintedArgIndices() != null && !hop.getTaintedArgIndices().isEmpty(),
                "归一后 this.name 读回写侧入表的 name → execute 实参污点应被收集: "
                        + hop.getTaintedArgIndices());
        assertFalse(hop.getTaintedArgVarNames().isEmpty());
    }
}
