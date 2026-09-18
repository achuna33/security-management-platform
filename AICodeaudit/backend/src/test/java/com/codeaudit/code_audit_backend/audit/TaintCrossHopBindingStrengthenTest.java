package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.audit.cpg.CPGFlowService;
import com.codeaudit.code_audit_backend.audit.cpg.CPGGraph;
import com.codeaudit.code_audit_backend.audit.cpg.taint.ChainTrace;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintBindingCause;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintConfidencePolicy;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.CrossHopTaintState;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.TaintHopOptions;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.neo4j.service.CPGNeo4jService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 跨跳绑定加强（B1-B5 + Phase A 断因）单测：
 * B2 类名失配软化续链（降信）、B3 同类 this 调用、B4 回退跳净化对齐、
 * B5 弱绑定类型校验、A1/A2 断因枚举与聚合。
 */
class TaintCrossHopBindingStrengthenTest {

    private CPGFlowService cpgFlowService;
    private DefaultCodeParser parser;

    @BeforeEach
    void setUp() {
        cpgFlowService = new CPGFlowService(Mockito.mock(CPGNeo4jService.class),
                com.codeaudit.code_audit_backend.analysis.framework.JavaFrameworkModelPackService.disabled());
        parser = new DefaultCodeParser();
    }

    @Test
    void b2_classNameMismatch_softContinuesWithIncompleteBinding() {
        // 接收者声明类型（HelperApi）与链下一跳类名（Worker）不一致 → 类名双失配；
        // 实参数据流证据充分（arg0 污染流入 .process(）→ 软化续链但降信。
        String code =
                "package com.example.controller;\n" +
                "import org.springframework.web.bind.annotation.*;\n" +
                "import com.example.api.HelperApi;\n" +
                "public class EntryController {\n" +
                "    private HelperApi helper;\n" +
                "    public void handle(@RequestParam String input) {\n" +
                "        helper.process(input);\n" +
                "    }\n" +
                "}\n";
        CodeParser.ParseResult result = parser.parseSourceCode(code);
        String sign = "com.example.controller.EntryController.handle(Ljava/lang/String;)V";
        String next = "com.example.worker.Worker.process(Ljava/lang/String;)V";

        CPGGraph hop = cpgFlowService.buildAndSaveFlowGraphFull(
                result, 1L, code, sign, next, null, TaintHopOptions.v2ChainEntry());

        assertTrue(hop.getIsContinue(), "B2：类名失配但有实参数据流证据时应软化续链");
        assertTrue(hop.isIncompleteTaintBinding(), "B2：软化续链必须降信（verdict 闸门保持）");
        assertEquals(TaintBindingCause.CLASS_NAME_MISMATCH, hop.getBindingFailCause());
        assertTrue(hop.getTaintedArgIndices().contains(0), "arg0 污染应精确传递");
    }

    @Test
    void b3_thisCallToSameClass_continuesWithoutDegrade() {
        // this.run(input) 的 pollutionMethod 键 kClass="this"，与 nextClass FQN 必失配；
        // B3：nextClass 简单名与当前类一致时视为命中，不再依赖 H11/软化续链。
        String code =
                "package com.example.dao;\n" +
                "public class UserDao {\n" +
                "    public void entry(String input) {\n" +
                "        this.run(input);\n" +
                "    }\n" +
                "    public void run(String q) {}\n" +
                "}\n";
        CodeParser.ParseResult result = parser.parseSourceCode(code);
        String sign = "com.example.dao.UserDao.entry(Ljava/lang/String;)V";
        String next = "com.example.dao.UserDao.run(Ljava/lang/String;)V";

        CPGGraph hop = cpgFlowService.buildAndSaveFlowGraphFull(
                result, 1L, code, sign, next, null, TaintHopOptions.v2ChainEntry());

        assertTrue(hop.getIsContinue(), "B3：同类 this 调用应命中");
        assertFalse(hop.isIncompleteTaintBinding(), "B3：同类命中是精确绑定，不降信");
        assertEquals(TaintBindingCause.NONE, hop.getBindingFailCause());
    }

    @Test
    void b4_v1FallbackHop_interceptsCommonSanitizer() {
        // mid-chain 全参回退跳：B4 后回退跳同样应用净化白名单（escapeHtml 截断污点），
        // 此前 hopOptions=null 会让回退跳完全跳过净化判定。
        String code =
                "package com.example.dao;\n" +
                "public class SanitizingDao {\n" +
                "    public void run(String sql) {\n" +
                "        String safe = escapeHtml(sql);\n" +
                "        query(safe);\n" +
                "    }\n" +
                "    private void query(String q) {}\n" +
                "}\n";
        CodeParser.ParseResult result = parser.parseSourceCode(code);
        String sign = "com.example.dao.SanitizingDao.run(Ljava/lang/String;)V";
        String next = "com.example.dao.SanitizingDao.query(Ljava/lang/String;)V";

        CPGGraph fallback = cpgFlowService.buildAndSaveFlowGraphFull(
                result, 1L, code, sign, next, null, TaintHopOptions.v1Fallback(null));

        assertTrue(fallback.isSanitizerIntercepted(), "B4：回退跳应记录净化截断");
        assertFalse(fallback.getIsContinue(), "B4：污点被 escapeHtml 净化后不应续链");
        assertEquals(TaintBindingCause.SANITIZER, fallback.getBindingFailCause());

        // 对照：旧行为（hopOptions=null，无净化判定）会续链 —— 用于确认语义差异确实来自 B4
        CPGGraph legacy = cpgFlowService.buildAndSaveFlowGraphFull(
                result, 1L, code, sign, next, null, null);
        assertTrue(legacy.getIsContinue(), "对照：无净化判定的回退跳仍续链（历史行为）");
    }

    @Test
    void b5_nameOnlyBindingWithIncompatibleType_skipped() {
        // 上一跳污染实参 userId 类型 String；本跳形参 int userId —— 名字撞车但类型不符，
        // B5：不标污（否则假绑定会让 query(userId) 续链）。
        String code =
                "package com.example.service;\n" +
                "public class TypeCheckService {\n" +
                "    public void process(int userId, String token) {\n" +
                "        query(userId);\n" +
                "    }\n" +
                "    private void query(int id) {}\n" +
                "}\n";
        CodeParser.ParseResult result = parser.parseSourceCode(code);
        String sign = "com.example.service.TypeCheckService.process(ILjava/lang/String;)V";
        String next = "com.example.service.TypeCheckService.query(I)V";

        Map<Integer, String> varNames = new LinkedHashMap<Integer, String>();
        varNames.put(5, "userId"); // 索引越界 → 只能靠变量名弱绑定
        Map<Integer, String> varTypes = new LinkedHashMap<Integer, String>();
        varTypes.put(5, "java.lang.String");
        CrossHopTaintState state = CrossHopTaintState.fromHopResult(
                new LinkedHashSet<Integer>(java.util.Arrays.asList(5)), varNames, varTypes);

        CPGGraph hop = cpgFlowService.buildAndSaveFlowGraphFull(
                result, 1L, code, sign, next, state.getTaintedParamIndices(),
                TaintHopOptions.v2(state));

        assertFalse(hop.getIsContinue(), "B5：类型不符的弱绑定不得标污续链");

        // 对照：类型一致（String userId）时弱绑定仍生效（保召回）
        String compatCode =
                "package com.example.service;\n" +
                "public class TypeCheckService2 {\n" +
                "    public void process(String userId, String token) {\n" +
                "        query(userId);\n" +
                "    }\n" +
                "    private void query(String id) {}\n" +
                "}\n";
        CodeParser.ParseResult compat = parser.parseSourceCode(compatCode);
        CPGGraph compatHop = cpgFlowService.buildAndSaveFlowGraphFull(
                compat, 1L, compatCode,
                "com.example.service.TypeCheckService2.process(Ljava/lang/String;Ljava/lang/String;)V",
                "com.example.service.TypeCheckService2.query(Ljava/lang/String;)V",
                state.getTaintedParamIndices(), TaintHopOptions.v2(state));
        assertTrue(compatHop.getIsContinue(), "对照：类型一致的弱绑定仍续链（召回不损失）");
        assertTrue(compatHop.isIncompleteTaintBinding(), "弱绑定（仅名字命中）仍降信");
    }

    @Test
    void a1_lexicalMiss_reportsCause() {
        // 数据流中完全找不到指向下一跳方法的调用 → LEXICAL_SUFFIX_MISS 断因
        String code =
                "package com.example.service;\n" +
                "public class UnrelatedService {\n" +
                "    public void run(String input) {\n" +
                "        System.out.println(input);\n" +
                "    }\n" +
                "}\n";
        CodeParser.ParseResult result = parser.parseSourceCode(code);
        CPGGraph hop = cpgFlowService.buildAndSaveFlowGraphFull(
                result, 1L, code,
                "com.example.service.UnrelatedService.run(Ljava/lang/String;)V",
                "com.example.other.Nowhere.handle(Ljava/lang/String;)V",
                null, TaintHopOptions.v2ChainEntry());

        assertFalse(hop.getIsContinue());
        assertEquals(TaintBindingCause.LEXICAL_SUFFIX_MISS, hop.getBindingFailCause());
    }

    @Test
    void b6_bareInternalCall_argsCollectedPrecisely() {
        // 同类裸调用 doPost(request, response)：arg 关系 target 为 "doPost()"（无类前缀无点号），
        // 此前仅匹配 ".doPost(" 带点后缀 → 索引永不收集（EMPTY_INDICES 主因，实测 3105 次/扫描）。
        String code =
                "package com.example.controller;\n" +
                "import javax.servlet.http.HttpServletRequest;\n" +
                "import javax.servlet.http.HttpServletResponse;\n" +
                "public class DelegationController {\n" +
                "    public void doGet(HttpServletRequest request, HttpServletResponse response) {\n" +
                "        doPost(request, response);\n" +
                "    }\n" +
                "    public void doPost(HttpServletRequest request, HttpServletResponse response) {}\n" +
                "}\n";
        CodeParser.ParseResult result = parser.parseSourceCode(code);
        String sign = "com.example.controller.DelegationController.doGet"
                + "(Ljavax/servlet/http/HttpServletRequest;Ljavax/servlet/http/HttpServletResponse;)V";
        String next = "com.example.controller.DelegationController.doPost"
                + "(Ljavax/servlet/http/HttpServletRequest;Ljavax/servlet/http/HttpServletResponse;)V";

        CPGGraph hop = cpgFlowService.buildAndSaveFlowGraphFull(
                result, 1L, code, sign, next, null, TaintHopOptions.v2ChainEntry());

        assertTrue(hop.getIsContinue(), "裸调用应能续链");
        assertTrue(hop.getTaintedArgIndices().contains(0),
                "request 实参（arg0，Web 入口污染）应被精确收集，而非空索引/全参回退");
        assertFalse(hop.isIncompleteTaintBinding(), "精确绑定不应降信");
        assertEquals(TaintBindingCause.NONE, hop.getBindingFailCause());
        assertEquals("request", hop.getTaintedArgVarNames().get(0));
    }

    @Test
    void a2_bindingCauseCountsAggregateIntoSummary() {
        // Phase A：链轨迹的断因在聚合统计中按链计数（去重）
        ChainTrace trace = new ChainTrace(1L, "com.x.Foo:run:1", 2);
        trace.recordBindingCause("CLASS_NAME_MISMATCH");
        trace.recordBindingCause("CLASS_NAME_MISMATCH"); // 同链去重
        TaintConfidencePolicy.ChainTraceSummary summary =
                TaintConfidencePolicy.ChainTraceSummary.merge(null, trace);
        assertEquals(Integer.valueOf(1), summary.getBindingCauseCounts().get("CLASS_NAME_MISMATCH"));

        ChainTrace another = new ChainTrace(1L, "com.x.Bar:run:2", 2);
        another.recordBindingCause("CLASS_NAME_MISMATCH");
        another.recordBindingCause("EMPTY_INDICES");
        summary = TaintConfidencePolicy.ChainTraceSummary.merge(summary, another);
        assertEquals(Integer.valueOf(2), summary.getBindingCauseCounts().get("CLASS_NAME_MISMATCH"));
        assertEquals(Integer.valueOf(1), summary.getBindingCauseCounts().get("EMPTY_INDICES"));
        Map<String, Integer> snapshot = new HashMap<String, Integer>(summary.getBindingCauseCounts());
        assertEquals(2, snapshot.size());
    }
}
