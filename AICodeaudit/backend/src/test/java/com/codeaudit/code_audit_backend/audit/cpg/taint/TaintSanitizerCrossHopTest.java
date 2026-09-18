package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.audit.cpg.CPGFlowService;
import com.codeaudit.code_audit_backend.audit.cpg.CPGGraph;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.CrossHopTaintState;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.TaintHopOptions;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TT-01（跨跳 Sanitizer 拦截）与 TT-06（void Sink 续链）的行为回归。
 */
class TaintSanitizerCrossHopTest {

    private CPGFlowService cpgFlowService;
    private DefaultCodeParser parser;

    @BeforeEach
    void setUp() {
        com.codeaudit.code_audit_backend.neo4j.service.CPGNeo4jService mockNeo4j =
                Mockito.mock(com.codeaudit.code_audit_backend.neo4j.service.CPGNeo4jService.class);
        cpgFlowService = new CPGFlowService(mockNeo4j, com.codeaudit.code_audit_backend.analysis.framework.JavaFrameworkModelPackService.disabled());
        parser = new DefaultCodeParser();
    }

    @Test
    void sanitizerRegistryMatchesWhitelistAndRulePattern() {
        TaintSanitizerRegistry registry = TaintSanitizerRegistry.create("sanitizeInput");
        // 通用白名单（简单名匹配）
        assertTrue(registry.isSanitizerCall("HtmlUtils.htmlEscape"));
        assertTrue(registry.isSanitizerCall("stmt.setString"));
        assertTrue(registry.isSanitizerCall("Integer.parseInt"));
        // 规则正则
        assertTrue(registry.isSanitizerCall("com.demo.Validator.sanitizeInput"));
        // 非净化调用
        assertFalse(registry.isSanitizerCall("userService.query"));
        assertFalse(registry.isSanitizerCall("stmt.executeQuery"));
        // H1 修复：prepareStatement 不是净化点 —— SQL 文本拼接污点仍属注入，
        // 且它是 TaintSinkArgumentPolicy 中需要污染 SQL 文本的 Sink
        assertFalse(registry.isSanitizerCall("conn.prepareStatement"));
        assertFalse(registry.isSanitizerCall(""));
        assertFalse(registry.isSanitizerCall(null));
    }

    /**
     * TT-01：Service 跳内先 htmlEscape 再调 Dao —— 带跨跳污点上下文时净化应中断传播；
     * 同一代码在 hopOptions=null（全参回退跳，无净化判定）下仍可续链（对照）。
     */
    @Test
    void sanitizerStopsCrossHopTaint() {
        String serviceCode =
                "package com.example.service;\n" +
                "import org.springframework.web.util.HtmlUtils;\n" +
                "import com.example.dao.UserDao;\n" +
                "public class SanitizeService {\n" +
                "    private UserDao userDao;\n" +
                "    public String query(String userId) {\n" +
                "        String safe = HtmlUtils.htmlEscape(userId);\n" +
                "        return userDao.findById(safe);\n" +
                "    }\n" +
                "}\n";
        CodeParser.ParseResult result = parser.parseSourceCode(serviceCode);
        String sign = "com.example.service.SanitizeService.query(Ljava/lang/String;)Ljava/lang/String;";
        String nextHop = "com.example.dao.UserDao.findById(Ljava/lang/String;)Ljava/lang/String;";

        Set<Integer> indices = new HashSet<Integer>();
        indices.add(Integer.valueOf(0));
        HashMap<Integer, String> varNames = new HashMap<Integer, String>();
        varNames.put(Integer.valueOf(0), "userId");
        CrossHopTaintState state = CrossHopTaintState.fromHopResult(indices, varNames);

        // 带 V2 跨跳状态 + sanitizer：htmlEscape 拦截 → safe 干净 → Sink 实参未被污染
        CPGGraph sanitized = cpgFlowService.buildAndSaveFlowGraphFull(
                result, 1L, serviceCode, sign, nextHop,
                state.getTaintedParamIndices(), TaintHopOptions.v2(state));
        assertFalse(Boolean.TRUE.equals(sanitized.getIsContinue()),
                "污点经 htmlEscape 净化后不应继续流向下一跳");
        assertTrue(sanitized.isSanitizerIntercepted(),
                "证据层：sanitizer 截断必须记录事件，供多跳 SANITIZED 判定");

        // 对照：hopOptions=null（全参回退跳无净化判定）→ 仍续链
        CPGGraph unsanitized = cpgFlowService.buildAndSaveFlowGraphFull(
                result, 1L, serviceCode, sign, nextHop,
                state.getTaintedParamIndices(), null);
        assertTrue(Boolean.TRUE.equals(unsanitized.getIsContinue()),
                "无净化判定的回退跳应保持原续链行为");
        assertFalse(unsanitized.isSanitizerIntercepted(),
                "回退跳无净化判定，不应记录 sanitizer 截断事件");
    }

    /**
     * TT-06 / D-I：void Sink（response.sendRedirect(url)，无赋值）不得因类型前缀剥离失败而断链。
     */
    @Test
    void voidSinkCallContinuesChain() {
        String controllerCode =
                "package com.example.controller;\n" +
                "import javax.servlet.http.HttpServletResponse;\n" +
                "import org.springframework.web.bind.annotation.*;\n" +
                "public class RedirectController {\n" +
                "    @GetMapping(\"/redirect\")\n" +
                "    public void redirect(HttpServletResponse response, @RequestParam String url) {\n" +
                "        response.sendRedirect(url);\n" +
                "    }\n" +
                "}\n";
        CodeParser.ParseResult result = parser.parseSourceCode(controllerCode);
        String sign = "com.example.controller.RedirectController.redirect(Ljavax/servlet/http/HttpServletResponse;Ljava/lang/String;)V";
        String nextHop = "javax.servlet.http.HttpServletResponse.sendRedirect(Ljava/lang/String;)V";

        CPGGraph hop = cpgFlowService.buildAndSaveFlowGraphFull(
                result, 1L, controllerCode, sign, nextHop, null, TaintHopOptions.v2ChainEntry());

        assertTrue(Boolean.TRUE.equals(hop.getIsContinue()),
                "void Sink（sendRedirect）应能续链（D-I 类型前缀剥离修复）");
        assertTrue(hop.getTaintedArgIndices().contains(Integer.valueOf(0)),
                "污点实参 url 应绑定到 sendRedirect 的 0 号参数");
    }
}
