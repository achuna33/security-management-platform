package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.audit.cpg.CPGFlowService;
import com.codeaudit.code_audit_backend.audit.cpg.CPGGraph;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 多跳污点追踪集成测试。
 *
 * 验证修复后的并集 Source 策略（CPGFlowService F1/F2）能正确处理：
 *  1. 跨跳参数传播（3 跳 Controller→Service→Dao）
 *  2. 实参顺序与形参不一致
 *  3. 后续跳形参有 @RequestParam 但不在 incoming 下标里
 *  4. 后续跳方法体内 Servlet API 读取
 *  5. incoming 形参传播到正确 taintedArgIndices
 *  6. 回归：单跳场景不退化
 *
 * 注意：sign（methodNameString）必须使用能被 methodNameString.startsWith(jniSignature) 通过的
 * 格式，即完整 JNI 签名（参数类型用 Ljava/lang/String; 格式）。
 * DefaultCodeParser.parseMethods 会将 String→java.lang.String，故参数 JNI 描述符为 Ljava/lang/String;。
 */
class TaintTrackingMultiHopTest {

    private CPGFlowService cpgFlowService;
    private DefaultCodeParser parser;

    @BeforeEach
    void setUp() {
        com.codeaudit.code_audit_backend.neo4j.service.CPGNeo4jService mockNeo4j =
                Mockito.mock(com.codeaudit.code_audit_backend.neo4j.service.CPGNeo4jService.class);
        cpgFlowService = new CPGFlowService(mockNeo4j, com.codeaudit.code_audit_backend.analysis.framework.JavaFrameworkModelPackService.disabled());
        parser = new DefaultCodeParser();
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 用例 1：3 跳 Controller→Service→Dao，参数顺序一致
    // ─────────────────────────────────────────────────────────────────────────

    @Test
    void testThreeHop_controllerToDao_paramOrderConsistent() {
        // 跳 1：Controller — userId 是 @RequestParam，传给 Service.query(userId)
        String controllerCode =
                "package com.example.controller;\n" +
                "import org.springframework.web.bind.annotation.*;\n" +
                "import com.example.service.UserService;\n" +
                "public class UserController {\n" +
                "    private UserService userService;\n" +
                "    @GetMapping(\"/user\")\n" +
                "    public String getUser(@RequestParam String userId) {\n" +
                "        return userService.query(userId);\n" +
                "    }\n" +
                "}\n";
        CodeParser.ParseResult controllerResult = parser.parseSourceCode(controllerCode);
        // className="com.example.controller.UserController", param String→java.lang.String→Ljava/lang/String;
        String controllerSign = "com.example.controller.UserController.getUser(Ljava/lang/String;)Ljava/lang/String;";
        String nextHop1 = "com.example.service.UserService.query(Ljava/lang/String;)Ljava/lang/String;";

        CPGGraph hop1 = cpgFlowService.buildAndSaveFlowGraphFull(
                controllerResult, 1L, controllerCode, controllerSign, nextHop1, null);

        assertTrue(hop1.getIsContinue(), "跳 1（Controller→Service）应 isContinue=true");

        // 跳 2：Service — incoming={0}（userId），传给 UserDao.findById(userId)
        String serviceCode =
                "package com.example.service;\n" +
                "import com.example.dao.UserDao;\n" +
                "public class UserService {\n" +
                "    private UserDao userDao;\n" +
                "    public String query(String userId) {\n" +
                "        return userDao.findById(userId);\n" +
                "    }\n" +
                "}\n";
        CodeParser.ParseResult serviceResult = parser.parseSourceCode(serviceCode);
        String serviceSign  = "com.example.service.UserService.query(Ljava/lang/String;)Ljava/lang/String;";
        String nextHop2 = "com.example.dao.UserDao.findById(Ljava/lang/String;)Ljava/lang/String;";

        Set<Integer> incomingHop2 = new HashSet<>(hop1.getTaintedArgIndices());
        if (incomingHop2.isEmpty()) {
            incomingHop2.add(0);
        }
        CPGGraph hop2 = cpgFlowService.buildAndSaveFlowGraphFull(
                serviceResult, 1L, serviceCode, serviceSign, nextHop2, incomingHop2);

        assertTrue(hop2.getIsContinue(), "跳 2（Service→Dao）应 isContinue=true");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 用例 2：实参顺序与形参不一致（token 先传，userId 后传，但 Sink 关注 userId）
    // ─────────────────────────────────────────────────────────────────────────

    @Test
    void testArgIndexMismatch_sinkUsesSecondParam() {
        // 跳 1：Controller — 调用 authService.execute(token, userId)
        // 两个 @RequestParam，均为污点；Sink="execute"，两个实参均被污染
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
        CodeParser.ParseResult controllerResult = parser.parseSourceCode(controllerCode);
        // void → V 但 generateJNISignature 不含 return type，故只需 param 部分即可
        String controllerSign = "com.example.controller.AuthController.handle(Ljava/lang/String;Ljava/lang/String;)V";
        String nextHop = "com.example.service.AuthService.execute(Ljava/lang/String;Ljava/lang/String;)V";

        CPGGraph hop1 = cpgFlowService.buildAndSaveFlowGraphFull(
                controllerResult, 1L, controllerCode, controllerSign, nextHop, null);

        assertTrue(hop1.getIsContinue(), "Controller 跳应 isContinue=true（两参均为 @RequestParam 污点）");
        List<Integer> indices = hop1.getTaintedArgIndices();
        assertFalse(indices.isEmpty(), "taintedArgIndices 不应为空");
        assertTrue(indices.contains(0) && indices.contains(1),
                "execute(token, userId) 两实参均应被收集为污染下标");

        // 跳 2：Service — 使用跳 1 传出的下标（token→形参0, userId→形参1）
        String serviceCode =
                "package com.example.service;\n" +
                "import com.example.dao.JdbcDao;\n" +
                "public class AuthService {\n" +
                "    private JdbcDao jdbcDao;\n" +
                "    public void execute(String token, String userId) {\n" +
                "        jdbcDao.runSql(userId);\n" +
                "    }\n" +
                "}\n";
        CodeParser.ParseResult serviceResult = parser.parseSourceCode(serviceCode);
        String serviceSign = "com.example.service.AuthService.execute(Ljava/lang/String;Ljava/lang/String;)V";
        String nextHop2 = "com.example.dao.JdbcDao.runSql(Ljava/lang/String;)V";

        Set<Integer> incomingHop2 = new HashSet<>(indices);
        CPGGraph hop2 = cpgFlowService.buildAndSaveFlowGraphFull(
                serviceResult, 1L, serviceCode, serviceSign, nextHop2, incomingHop2);

        assertTrue(hop2.getIsContinue(),
                "跳 2：incoming 含 userId 形参下标时，应传播到 runSql（实参顺序与形参不一致场景）");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 用例 3：后续跳形参有 @RequestParam 但不在 incoming 里（F1 修复的核心场景）
    // ─────────────────────────────────────────────────────────────────────────

    @Test
    void testSecondHop_webAnnotationNotInIncoming_shouldBeTainted() {
        // 跳 2：Service — keyword 在 incoming={0} 里；filter 有 @RequestParam 但不在 incoming 里
        // 修复前：filter 因不在 incoming 里，putIfAbsent 在 keyword 不存在时才会被 put，
        //        但由于 keyword 已占用 incoming 这条路，filter 依赖 Web 收集器 put
        // 修复后：Web 收集器改为 put，filter(@RequestParam) 一定进入 pollutionSourceMap
        String serviceCode =
                "package com.example.service;\n" +
                "import org.springframework.web.bind.annotation.RequestParam;\n" +
                "import com.example.dao.SearchDao;\n" +
                "public class SearchService {\n" +
                "    private SearchDao searchDao;\n" +
                "    public void search(String keyword,\n" +
                "                      @RequestParam String filter) {\n" +
                "        searchDao.query(filter);\n" +
                "    }\n" +
                "}\n";
        CodeParser.ParseResult result = parser.parseSourceCode(serviceCode);
        String sign = "com.example.service.SearchService.search(Ljava/lang/String;Ljava/lang/String;)V";
        String nextHop = "com.example.dao.SearchDao.query(Ljava/lang/String;)V";

        // incoming 只有 {0}（keyword），filter 不在 incoming 里但有 @RequestParam
        Set<Integer> incoming = new HashSet<>();
        incoming.add(0);
        CPGGraph graph = cpgFlowService.buildAndSaveFlowGraphFull(
                result, 1L, serviceCode, sign, nextHop, incoming);

        assertTrue(graph.getIsContinue(),
                "后续跳中 @RequestParam 形参即使不在 incoming 里，并集策略应能追踪到 Sink");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 用例 4：后续跳方法体内 Servlet API 读取（request.getParameter）
    // ─────────────────────────────────────────────────────────────────────────

    @Test
    void testSecondHop_servletApiInBody_shouldBeTainted() {
        String serviceCode =
                "package com.example.service;\n" +
                "import javax.servlet.http.HttpServletRequest;\n" +
                "import com.example.dao.DataDao;\n" +
                "public class DataService {\n" +
                "    private DataDao dataDao;\n" +
                "    public void process(Long dataId, HttpServletRequest request) {\n" +
                "        String extra = request.getParameter(\"q\");\n" +
                "        dataDao.query(extra);\n" +
                "    }\n" +
                "}\n";
        CodeParser.ParseResult result = parser.parseSourceCode(serviceCode);
        // Long→java.lang.Long→Ljava/lang/Long;
        // HttpServletRequest→javax.servlet.http.HttpServletRequest→Ljavax/servlet/http/HttpServletRequest;
        String sign = "com.example.service.DataService.process(Ljava/lang/Long;Ljavax/servlet/http/HttpServletRequest;)V";
        String nextHop = "com.example.dao.DataDao.query(Ljava/lang/String;)V";

        // incoming 只有 {0}（dataId），extra 来自方法体内 request.getParameter
        Set<Integer> incoming = new HashSet<>();
        incoming.add(0);
        CPGGraph graph = cpgFlowService.buildAndSaveFlowGraphFull(
                result, 1L, serviceCode, sign, nextHop, incoming);

        assertTrue(graph.getIsContinue(),
                "方法体内 request.getParameter() 赋值变量应被 WebFrameworkTaintSourceCollector 收集为污点源，传播到 Sink");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 用例 5：incoming={1} 的形参传播到 Sink（精确索引传递）
    // ─────────────────────────────────────────────────────────────────────────

    @Test
    void testIncomingParamPropagation_correctArgIndex() {
        // 跳 2：Service — incoming={1}（sqlFragment 是第 2 形参），传给 executeRaw(sqlFragment)
        String serviceCode =
                "package com.example.service;\n" +
                "import com.example.dao.JdbcDao;\n" +
                "public class ReportService {\n" +
                "    private JdbcDao jdbcDao;\n" +
                "    public void execute(String reportName, String sqlFragment) {\n" +
                "        jdbcDao.executeRaw(sqlFragment);\n" +
                "    }\n" +
                "}\n";
        CodeParser.ParseResult result = parser.parseSourceCode(serviceCode);
        String sign = "com.example.service.ReportService.execute(Ljava/lang/String;Ljava/lang/String;)V";
        String nextHop = "com.example.dao.JdbcDao.executeRaw(Ljava/lang/String;)V";

        Set<Integer> incoming = new HashSet<>();
        incoming.add(1); // sqlFragment 是第 2 形参（index=1）
        CPGGraph graph = cpgFlowService.buildAndSaveFlowGraphFull(
                result, 1L, serviceCode, sign, nextHop, incoming);

        assertTrue(graph.getIsContinue(), "incoming={1} 的形参应能传播到 Sink");
        // H10 补测：executeRaw 只有一个参数（sqlFragment），正确的 taintedArgIndices 应为 {0}
        List<Integer> argIdx = graph.getTaintedArgIndices();
        assertFalse(argIdx.isEmpty(), "taintedArgIndices 不应为空");
        assertTrue(argIdx.contains(0), "executeRaw 的第 0 号参数（sqlFragment）应被标记为污染");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 用例 6：回归 — 单跳（首跳 incoming=null）不退化
    // ─────────────────────────────────────────────────────────────────────────

    @Test
    void testRegression_singleHop_incomingNull() {
        String controllerCode =
                "package com.example.controller;\n" +
                "import org.springframework.web.bind.annotation.*;\n" +
                "import com.example.dao.UserDao;\n" +
                "public class SimpleController {\n" +
                "    private UserDao userDao;\n" +
                "    public String get(@RequestParam String id) {\n" +
                "        return userDao.findById(id);\n" +
                "    }\n" +
                "}\n";
        CodeParser.ParseResult result = parser.parseSourceCode(controllerCode);
        String sign = "com.example.controller.SimpleController.get(Ljava/lang/String;)Ljava/lang/String;";
        String nextHop = "com.example.dao.UserDao.findById(Ljava/lang/String;)Ljava/lang/String;";

        // 首跳 incoming=null（等价于全参污点）
        CPGGraph graph = cpgFlowService.buildAndSaveFlowGraphFull(
                result, 1L, controllerCode, sign, nextHop, null);

        assertTrue(graph.getIsContinue(),
                "单跳回归：首跳 incoming=null，@RequestParam 形参应传播到 Sink");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 用例 7：readValue(request.getInputStream(), …) 实参内 Web 读取（H12）
    // ─────────────────────────────────────────────────────────────────────────

    @Test
    void testReadValueWithInputStreamInArg_shouldMarkDtoVariable() {
        String controllerCode =
                "package com.example.controller;\n" +
                "import com.fasterxml.jackson.databind.ObjectMapper;\n" +
                "import javax.servlet.http.HttpServletRequest;\n" +
                "import com.example.model.LoginDTO;\n" +
                "import com.example.dao.UserDao;\n" +
                "public class ApiController {\n" +
                "    private ObjectMapper objectMapper;\n" +
                "    private UserDao userDao;\n" +
                "    public void load(HttpServletRequest request) throws Exception {\n" +
                "        LoginDTO dto = objectMapper.readValue(request.getInputStream(), LoginDTO.class);\n" +
                "        userDao.save(dto);\n" +
                "    }\n" +
                "}\n";
        CodeParser.ParseResult result = parser.parseSourceCode(controllerCode);
        String sign = "com.example.controller.ApiController.load(Ljavax/servlet/http/HttpServletRequest;)V";
        String nextHop = "com.example.dao.UserDao.save(Lcom/example/model/LoginDTO;)V";

        CPGGraph hop = cpgFlowService.buildAndSaveFlowGraphFull(
                result, 1L, controllerCode, sign, nextHop, null);

        assertTrue(hop.getIsContinue(),
                "readValue 实参中的 getInputStream 应使 dto 成为污点源并传播到 save");
    }
}
