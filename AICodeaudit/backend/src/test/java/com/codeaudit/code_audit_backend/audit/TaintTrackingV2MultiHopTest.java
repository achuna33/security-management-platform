package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.audit.cpg.CPGFlowService;
import com.codeaudit.code_audit_backend.audit.cpg.CPGGraph;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.CrossHopTaintState;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.TaintHopOptions;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 污点追踪方案 2 单测（不经过 ZIP，直接 CPGFlowService + TaintHopOptions.v2）。
 */
class TaintTrackingV2MultiHopTest {

    private CPGFlowService cpgFlowService;
    private DefaultCodeParser parser;

    @BeforeEach
    void setUp() {
        cpgFlowService = new CPGFlowService(
                Mockito.mock(com.codeaudit.code_audit_backend.neo4j.service.CPGNeo4jService.class),
                com.codeaudit.code_audit_backend.analysis.framework.JavaFrameworkModelPackService.disabled());
        parser = new DefaultCodeParser();
    }

    @Test
    void v2_chainEntry_noWeb_fallsBackAllParamsLikeV1() {
        String code =
                "package com.example.service;\n" +
                "public class InternalService {\n" +
                "    public void run(String userInput, String configToken) {\n" +
                "        helper.echo(configToken);\n" +
                "    }\n" +
                "}\n";
        CodeParser.ParseResult result = parser.parseSourceCode(code);
        String sign = "com.example.service.InternalService.run(Ljava/lang/String;Ljava/lang/String;)V";
        String nextHop = "com.example.helper.Helper.echo(Ljava/lang/String;)V";

        CPGGraph hop = cpgFlowService.buildAndSaveFlowGraphFull(
                result, 1L, code, sign, nextHop, null, TaintHopOptions.v2ChainEntry());

        assertTrue(hop.getIsContinue(),
                "D3：链首无 Web 源时回退全参，应与 V1 一样能继续追踪");
        assertTrue(hop.isAssumedTaintSource(), "全参回退必须保留 ASSUMED provenance");
    }

    @Test
    void v2_midChainV1Fallback_allParamsReachSink() {
        String code =
                "package com.example.dao;\n" +
                "public class UserDao {\n" +
                "    public void runSql(String sql) {\n" +
                "        execute(sql);\n" +
                "    }\n" +
                "    private void execute(String q) {}\n" +
                "}\n";
        CodeParser.ParseResult result = parser.parseSourceCode(code);
        String sign = "com.example.dao.UserDao.runSql(Ljava/lang/String;)V";
        String nextHop = "com.example.dao.UserDao.execute(Ljava/lang/String;)V";

        CPGGraph hop = cpgFlowService.buildAndSaveFlowGraphFull(
                result, 1L, code, sign, nextHop, null, null);

        assertTrue(hop.getIsContinue(), "D2：mid-chain 回退 V1（hopOptions=null）应全参污点并命中");
    }

    @Test
    void v2_twoHop_argOrderMismatch_userIdReachesSink() {
        String controllerCode =
                "package com.example.controller;\n" +
                "import org.springframework.web.bind.annotation.*;\n" +
                "import com.example.service.AuthService;\n" +
                "public class AuthController {\n" +
                "    private AuthService authService;\n" +
                "    public void handle(@RequestParam String userId,\n" +
                "                      @RequestParam String token) {\n" +
                "        authService.execute(token, userId);\n" +
                "    }\n" +
                "}\n";
        CodeParser.ParseResult cResult = parser.parseSourceCode(controllerCode);
        String cSign = "com.example.controller.AuthController.handle(Ljava/lang/String;Ljava/lang/String;)V";
        String next1 = "com.example.service.AuthService.execute(Ljava/lang/String;Ljava/lang/String;)V";

        CPGGraph hop1 = cpgFlowService.buildAndSaveFlowGraphFull(
                cResult, 1L, controllerCode, cSign, next1, null, TaintHopOptions.v2ChainEntry());

        assertTrue(hop1.getIsContinue());
        assertFalse(hop1.isAssumedTaintSource());
        assertTrue(hop1.getTaintedArgIndices().contains(0) && hop1.getTaintedArgIndices().contains(1));

        CrossHopTaintState state = CrossHopTaintState.fromHopResult(
                new HashSet<Integer>(hop1.getTaintedArgIndices()),
                hop1.getTaintedArgVarNames());

        String serviceCode =
                "package com.example.service;\n" +
                "import com.example.dao.JdbcDao;\n" +
                "public class AuthService {\n" +
                "    private JdbcDao jdbcDao;\n" +
                "    public void execute(String token, String userId) {\n" +
                "        jdbcDao.runSql(userId);\n" +
                "    }\n" +
                "}\n";
        CodeParser.ParseResult sResult = parser.parseSourceCode(serviceCode);
        String sSign = "com.example.service.AuthService.execute(Ljava/lang/String;Ljava/lang/String;)V";
        String next2 = "com.example.dao.JdbcDao.runSql(Ljava/lang/String;)V";

        CPGGraph hop2 = cpgFlowService.buildAndSaveFlowGraphFull(
                sResult, 1L, serviceCode, sSign, next2, state.getTaintedParamIndices(),
                TaintHopOptions.v2(state));

        assertTrue(hop2.getIsContinue(), "方案2：跨跳 index+varName 并集应使 userId 传到 runSql");
    }
}
