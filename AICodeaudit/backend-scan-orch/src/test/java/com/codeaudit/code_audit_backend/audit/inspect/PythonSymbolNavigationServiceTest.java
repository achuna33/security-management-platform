package com.codeaudit.code_audit_backend.audit.inspect;

import com.codeaudit.code_audit_backend.analysis.worker.PythonAnalysisWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.PythonSymbolAtResponse;
import com.codeaudit.code_audit_backend.neo4j.entity.Method;
import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Python「跳转到定义」：worker symbol-at 的 declLine 对引用是「外层定义行」而不是被引用符号的定义行，
 * 所以引用一律按名字重新定位（本文件声明 → 图内候选），定不了就带内说明，不按叶子名乱跳。
 */
class PythonSymbolNavigationServiceTest {

    private static final String ENTRY = "proj/app/services/order_service.py";

    private static final String SOURCE = String.join("\n",
            "import os",                                  // 1
            "import services.helpers as h",              // 2
            "from services import UserService",           // 3
            "",                                          // 4
            "class OrderService:",                       // 5
            "    def submit(self, raw):",                // 6
            "        helper(raw)",                       // 7
            "        self.validate(raw)",                // 8
            "        return UserService.query(raw)",     // 9
            "",                                          // 10
            "    def validate(self, raw):",              // 11
            "        return len(raw)",                   // 12
            "",                                          // 13
            "",                                          // 14
            "def helper(value):",                        // 15
            "    return h.normalize(value)",             // 16
            "",                                          // 17
            "def submit(value):",                        // 18
            "    return value",                          // 19
            "");

    private PythonAnalysisWorkerClient workerClient;
    private MethodRepository methodRepository;
    private PythonSymbolNavigationService service;

    @BeforeEach
    void setUp() {
        workerClient = mock(PythonAnalysisWorkerClient.class);
        methodRepository = mock(MethodRepository.class);
        service = new PythonSymbolNavigationService(workerClient, methodRepository);
    }

    /** 行内某个 token 首字符的 utf-8 字节偏移（行号 1 起；occurrence 从 1 起）。 */
    private static int offsetOf(String source, int line, String token) {
        return offsetOf(source, line, token, 1);
    }

    private static int offsetOf(String source, int line, String token, int occurrence) {
        String[] lines = source.split("\n", -1);
        int before = 0;
        for (int i = 0; i < line - 1; i++) {
            before += (lines[i] + "\n").getBytes(StandardCharsets.UTF_8).length;
        }
        int column = -1;
        int found = 0;
        int from = 0;
        while (found < occurrence) {
            column = lines[line - 1].indexOf(token, from);
            assertTrue(column >= 0, "第 " + line + " 行没有第 " + occurrence + " 个 " + token);
            found++;
            from = column + token.length();
        }
        return before + lines[line - 1].substring(0, column).getBytes(StandardCharsets.UTF_8).length;
    }

    private static PythonSymbolAtResponse symbol(String kind, String name, String base, int declLine) {
        PythonSymbolAtResponse response = new PythonSymbolAtResponse();
        response.setFound(true);
        response.setKind(kind);
        response.setName(name);
        response.setBase(base);
        response.setDeclLine(declLine);
        return response;
    }

    private static PythonSymbolAtResponse miss(String message) {
        PythonSymbolAtResponse response = new PythonSymbolAtResponse();
        response.setFound(false);
        response.setMessage(message);
        return response;
    }

    private static Method graphMethod(String qualifiedName, String file, int line) {
        Method method = new Method();
        method.setName(qualifiedName);
        method.setFile(file);
        method.setStartLine(line);
        method.setLanguage("python");
        method.setLogicalId("python:" + file + "#" + qualifiedName);
        return method;
    }

    private static List<Map<String, Object>> candidatesOf(Map<String, Object> body) {
        return (List<Map<String, Object>>) body.get("candidates");
    }

    // ------------------------------------------------------------------
    // 定义行点击：worker 的 declLine 就是定义行
    // ------------------------------------------------------------------

    // 以下 worker 返回值都是 python-analysis-worker symbol_at 的真实输出（见 tests/test_inspect.py）：
    // 偏移没落在 ast.Name 上时，worker 回的是「所在行最外层的定义」——方法里点 def 关键字 / 定义名 /
    // 属性段，回的都是外层类 OrderService（第 5 行），不是被点的那个方法。

    @Test
    void definitionKeywordClickJumpsToTheKeywordLineNotTheOuterClass() {
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(symbol("class", "OrderService", null, 5));

        Map<String, Object> body = service.resolve(52L, ENTRY, SOURCE, offsetOf(SOURCE, 6, "def"));
        assertEquals(Boolean.TRUE, body.get("found"));
        assertEquals(6, body.get("line"), "点 def 关键字 → 该 def 行，而不是 worker 给的外层类行 5");

        Map<String, Object> classKeyword = service.resolve(52L, ENTRY, SOURCE, offsetOf(SOURCE, 5, "class"));
        assertEquals(5, classKeyword.get("line"));
        verify(methodRepository, never()).findPythonMethodCandidatesByName(anyLong(), anyString());
    }

    @Test
    void definitionNameClickJumpsToItsOwnDefinition() {
        // def 行上的名字不是 ast.Name：worker 回外层类；门面按「本行是不是该名字的 def 头」识别
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(symbol("class", "OrderService", null, 5));

        Map<String, Object> body = service.resolve(52L, ENTRY, SOURCE, offsetOf(SOURCE, 11, "validate"));
        assertEquals(Boolean.TRUE, body.get("found"));
        assertEquals(11, body.get("line"));

        // 同名方法 / 函数并存（OrderService.submit 第 6 行、模块级 submit 第 18 行）：点第 6 行的定义名 → 第 6 行
        Map<String, Object> method = service.resolve(52L, ENTRY, SOURCE, offsetOf(SOURCE, 6, "submit"));
        assertEquals(6, method.get("line"));
    }

    @Test
    void parameterNameIsNotNavigable() {
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(symbol("class", "OrderService", null, 5));

        Map<String, Object> body = service.resolve(52L, ENTRY, SOURCE, offsetOf(SOURCE, 6, "raw"));

        assertEquals(Boolean.FALSE, body.get("found"));
        assertEquals("not-navigable", body.get("reason"));
        assertTrue(String.valueOf(body.get("message")).contains("形参"));
        verify(methodRepository, never()).findPythonMethodCandidatesByName(anyLong(), anyString());
    }

    @Test
    void importedModuleNameIsNotNavigable() {
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(miss("offset 处未命中标识符"));

        Map<String, Object> body = service.resolve(52L, ENTRY, SOURCE, offsetOf(SOURCE, 1, "os"));

        assertEquals(Boolean.FALSE, body.get("found"));
        assertEquals("not-navigable", body.get("reason"));
        assertTrue(String.valueOf(body.get("message")).contains("import"));
        verify(methodRepository, never()).findPythonMethodCandidatesByName(anyLong(), anyString());
    }

    @Test
    void whitespaceClickIsNotFoundNotNearestDefinition() {
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(symbol("class", "OrderService", null, 5));
        int blankLineStart = offsetOf(SOURCE, 10, "", 1); // 第 10 行是空行：该偏移落在换行符上

        Map<String, Object> body = service.resolve(52L, ENTRY, SOURCE, blankLineStart);

        assertEquals(Boolean.FALSE, body.get("found"));
        assertEquals("symbol-not-found", body.get("reason"));
    }

    @Test
    void nonDefinitionKeywordIsNotNavigable() {
        // return / import 等关键字：即使落在定义行上，也不跳到所在定义（不是用户点的那件事）
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(symbol("class", "OrderService", null, 5));

        Map<String, Object> body = service.resolve(52L, ENTRY, SOURCE, offsetOf(SOURCE, 12, "return"));

        assertEquals(Boolean.FALSE, body.get("found"));
        assertEquals("not-navigable", body.get("reason"));
    }

    // ------------------------------------------------------------------
    // 引用：按名字重新定位
    // ------------------------------------------------------------------

    @Test
    void referenceJumpsToTheDefinitionNotTheEnclosingLine() {
        // worker 对 Name 命中给的 base / declLine 是最外层定义（这里是类 OrderService 第 5 行）；helper 定义在第 15 行
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(symbol("reference", "helper", "OrderService", 5));

        Map<String, Object> body = service.resolve(52L, ENTRY, SOURCE, offsetOf(SOURCE, 7, "helper"));

        assertEquals(Boolean.TRUE, body.get("found"));
        assertEquals("helper", body.get("symbol"));
        assertEquals(15, body.get("line"), "必须跳到 helper 的定义行，而不是外层定义行 6");
        assertEquals("helper", body.get("qualifiedName"));
        verify(methodRepository, never()).findPythonMethodCandidatesByName(anyLong(), anyString());
    }

    @Test
    void selfMethodJumpsToTheMethodOfTheEnclosingClass() {
        // self.validate(raw)：属性段不是 Name 节点，worker 回最外层定义（类 OrderService）；所在类由此得出
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(symbol("class", "OrderService", null, 5));

        Map<String, Object> body = service.resolve(52L, ENTRY, SOURCE, offsetOf(SOURCE, 8, "validate"));

        assertEquals(Boolean.TRUE, body.get("found"));
        assertEquals(11, body.get("line"));
        assertEquals("OrderService.validate", body.get("qualifiedName"));
        verify(methodRepository, never()).findPythonMethodCandidatesByName(anyLong(), anyString());
    }

    @Test
    void syntaxErrorStillResolvesInFileDeclarations() {
        // 文件有语法错误时 worker 给 found=false；本文件声明是正则扫描，仍可定位
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(miss("Python 语法错误: invalid syntax (line 20)"));

        Map<String, Object> body = service.resolve(52L, ENTRY, SOURCE, offsetOf(SOURCE, 7, "helper"));

        assertEquals(Boolean.TRUE, body.get("found"));
        assertEquals(15, body.get("line"));
    }

    @Test
    void plainNameNotInFileResolvesThroughGraphUniqueCandidate() {
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(miss("offset 处未命中标识符"));
        List<Method> candidates = new ArrayList<Method>();
        candidates.add(graphMethod("fetch", "app/dao/client.py", 40));
        when(methodRepository.findPythonMethodCandidatesByName(eq(52L), eq("fetch")))
                .thenReturn(candidates);
        String source = SOURCE + "    return fetch(raw)\n";

        Map<String, Object> body = service.resolve(52L, ENTRY, source, offsetOf(source, 20, "fetch"));

        assertEquals(Boolean.TRUE, body.get("found"));
        assertEquals(Boolean.FALSE, body.get("sameFile"));
        assertEquals("app/dao/client.py", body.get("entryName"));
        assertEquals(40, body.get("line"));
        assertEquals("fetch", body.get("qualifiedName"));
    }

    @Test
    void selfCallInsideModuleLevelFunctionDoesNotGuessAClass() {
        // 顶层函数里出现 self.x()：外层定义是函数、没有所在类 → 不在本文件按类找，交给图内按名消歧
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(symbol("reference", "x", "helper", 5));
        String source = "def run(raw):\n    return 1\n\n\ndef helper(raw):\n    return self.x(raw)\n";
        when(methodRepository.findPythonMethodCandidatesByName(eq(52L), eq("x")))
                .thenReturn(new ArrayList<Method>());

        Map<String, Object> body = service.resolve(52L, ENTRY, source, offsetOf(source, 6, "x"));

        assertEquals(Boolean.FALSE, body.get("found"));
        assertEquals("not-found", body.get("reason"));
    }

    @Test
    void inheritedSelfMethodFallsBackToGraphByName() {
        // 当前类没定义 save：可能是父类方法，图内唯一 → 跳过去
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(symbol("class", "OrderService", null, 5));
        List<Method> candidates = new ArrayList<Method>();
        candidates.add(graphMethod("Base.save", "app/models/base.py", 88));
        when(methodRepository.findPythonMethodCandidatesByName(eq(52L), eq("save")))
                .thenReturn(candidates);
        String source = SOURCE.replace("self.validate(raw)", "self.save(raw)");

        Map<String, Object> body = service.resolve(52L, ENTRY, source, offsetOf(source, 8, "save"));

        assertEquals(Boolean.TRUE, body.get("found"));
        assertEquals("app/models/base.py", body.get("entryName"));
        assertEquals(88, body.get("line"));
    }

    @Test
    void ambiguousGraphCandidatesAreReportedNotGuessed() {
        when(workerClient.symbolAt(anyString(), anyString(), anyInt())).thenReturn(miss(null));
        List<Method> candidates = new ArrayList<Method>();
        candidates.add(graphMethod("A.handle", "app/a.py", 10));
        candidates.add(graphMethod("B.handle", "app/b.py", 20));
        when(methodRepository.findPythonMethodCandidatesByName(eq(52L), eq("handle")))
                .thenReturn(candidates);
        String source = SOURCE + "    return handle(raw)\n";

        Map<String, Object> body = service.resolve(52L, ENTRY, source, offsetOf(source, 20, "handle"));

        assertEquals(Boolean.FALSE, body.get("found"));
        assertEquals("ambiguous", body.get("reason"));
        List<Map<String, Object>> candidatesOut = candidatesOf(body);
        assertEquals(2, candidatesOut.size());
        assertEquals("handle", candidatesOut.get(0).get("name"));
        assertEquals("A", candidatesOut.get(0).get("owner"));
        assertEquals("app/a.py", candidatesOut.get(0).get("file"));
    }

    @Test
    void builtinWithoutProjectDefinitionReportsBuiltin() {
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(symbol("reference", "len", "OrderService", 5));
        when(methodRepository.findPythonMethodCandidatesByName(eq(52L), eq("len")))
                .thenReturn(new ArrayList<Method>());

        Map<String, Object> body = service.resolve(52L, ENTRY, SOURCE, offsetOf(SOURCE, 12, "len"));

        assertEquals(Boolean.FALSE, body.get("found"));
        assertEquals("not-found", body.get("reason"));
        assertTrue(String.valueOf(body.get("message")).contains("内建"));
    }

    @Test
    void unknownNameReportsNotFoundHonestly() {
        when(workerClient.symbolAt(anyString(), anyString(), anyInt())).thenReturn(miss(null));
        when(methodRepository.findPythonMethodCandidatesByName(eq(52L), eq("nope")))
                .thenReturn(new ArrayList<Method>());
        String source = SOURCE + "    return nope(raw)\n";

        Map<String, Object> body = service.resolve(52L, ENTRY, source, offsetOf(source, 20, "nope"));

        assertEquals(Boolean.FALSE, body.get("found"));
        assertEquals("not-found", body.get("reason"));
        assertTrue(String.valueOf(body.get("message")).contains("尚未完成 Python 扫描"));
    }

    @Test
    void graphFailureHasDistinctReasonFromWorkerFailure() {
        when(workerClient.symbolAt(anyString(), anyString(), anyInt())).thenReturn(miss(null));
        when(methodRepository.findPythonMethodCandidatesByName(anyLong(), anyString()))
                .thenThrow(new RuntimeException("Records with more than one value"));
        String source = SOURCE + "    return fetch(raw)\n";

        Map<String, Object> body = service.resolve(52L, ENTRY, source, offsetOf(source, 20, "fetch"));

        assertEquals(Boolean.FALSE, body.get("found"));
        assertEquals("graph-error", body.get("reason"));
    }

    @Test
    void workerFailureIsInBandNotException() {
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenThrow(new IllegalStateException("PYTHON Worker 未启用或 endpoint 为空"));

        Map<String, Object> body = service.resolve(52L, ENTRY, SOURCE, offsetOf(SOURCE, 7, "helper"));

        assertEquals(Boolean.FALSE, body.get("found"));
        assertEquals("worker-unavailable", body.get("reason"));
        verify(methodRepository, never()).findPythonMethodCandidatesByName(anyLong(), anyString());
    }

    // ------------------------------------------------------------------
    // 属性访问：只认静态可定的形态
    // ------------------------------------------------------------------

    @Test
    void importedClassMethodIsResolvedByQualifiedName() {
        // UserService 不在本文件：图内限定名唯一 → 跳
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(symbol("class", "OrderService", null, 5));
        List<Method> candidates = new ArrayList<Method>();
        candidates.add(graphMethod("UserService.query", "app/services/user_service.py", 31));
        candidates.add(graphMethod("OrderQuery.query", "app/services/order_query.py", 9));
        when(methodRepository.findPythonMethodCandidatesByName(eq(52L), eq("query")))
                .thenReturn(candidates);

        Map<String, Object> body = service.resolve(52L, ENTRY, SOURCE, offsetOf(SOURCE, 9, "query"));

        assertEquals(Boolean.TRUE, body.get("found"));
        assertEquals("app/services/user_service.py", body.get("entryName"));
        assertEquals(31, body.get("line"));
        assertEquals("UserService.query", body.get("qualifiedName"));
    }

    @Test
    void moduleAliasCallResolvesToTheModuleFile() {
        // import services.helpers as h → h.normalize
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(symbol("function", "helper", null, 15));
        List<Method> candidates = new ArrayList<Method>();
        candidates.add(graphMethod("normalize", "app/services/helpers.py", 22));
        candidates.add(graphMethod("Text.normalize", "app/text.py", 5));
        when(methodRepository.findPythonMethodCandidatesByName(eq(52L), eq("normalize")))
                .thenReturn(candidates);

        Map<String, Object> body = service.resolve(52L, ENTRY, SOURCE, offsetOf(SOURCE, 16, "normalize"));

        assertEquals(Boolean.TRUE, body.get("found"));
        assertEquals("app/services/helpers.py", body.get("entryName"));
        assertEquals(22, body.get("line"));
    }

    @Test
    void dottedModuleChainBindsToTopLevelPackage() {
        // import pkg（绑定顶层包）后 pkg.helpers.normalize(x)：模块路径 pkg.helpers
        when(workerClient.symbolAt(anyString(), anyString(), anyInt())).thenReturn(miss(null));
        List<Method> candidates = new ArrayList<Method>();
        candidates.add(graphMethod("normalize", "app/pkg/helpers.py", 12));
        when(methodRepository.findPythonMethodCandidatesByName(eq(52L), eq("normalize")))
                .thenReturn(candidates);
        String source = "import pkg\n\n\ndef run(value):\n    return pkg.helpers.normalize(value)\n";

        Map<String, Object> body = service.resolve(52L, ENTRY, source, offsetOf(source, 5, "normalize"));

        assertEquals(Boolean.TRUE, body.get("found"), String.valueOf(body));
        assertEquals("app/pkg/helpers.py", body.get("entryName"));
    }

    @Test
    void importListAliasesAreAllRecognised() {
        // import os, sys as system → system.exit()
        when(workerClient.symbolAt(anyString(), anyString(), anyInt())).thenReturn(miss(null));
        List<Method> candidates = new ArrayList<Method>();
        candidates.add(graphMethod("exit", "app/shim/sys.py", 3));
        when(methodRepository.findPythonMethodCandidatesByName(eq(52L), eq("exit")))
                .thenReturn(candidates);
        String source = "import os, sys as system\n\n\ndef run(code):\n    system.exit(code)\n";

        Map<String, Object> body = service.resolve(52L, ENTRY, source, offsetOf(source, 5, "exit"));

        assertEquals(Boolean.TRUE, body.get("found"));
        assertEquals("app/shim/sys.py", body.get("entryName"));
    }

    @Test
    void instanceAttributeIsNotNavigableInsteadOfGuessingByLeafName() {
        // svc.query(raw)：接收者类型静态定不了；即使图里只有一个同名方法也不跳（宁缺勿错）
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(symbol("class", "OrderService", null, 5));
        List<Method> candidates = new ArrayList<Method>();
        candidates.add(graphMethod("UserService.query", "app/services/user_service.py", 31));
        when(methodRepository.findPythonMethodCandidatesByName(eq(52L), eq("query")))
                .thenReturn(candidates);
        String source = SOURCE.replace("UserService.query(raw)", "svc.query(raw)");

        Map<String, Object> body = service.resolve(52L, ENTRY, source, offsetOf(source, 9, "query"));

        assertEquals(Boolean.FALSE, body.get("found"));
        assertEquals("not-navigable", body.get("reason"));
        assertTrue(String.valueOf(body.get("message")).contains("svc.query"));
    }

    @Test
    void routeSyntheticAndFileScopeNodesAreNotDefinitions() {
        when(workerClient.symbolAt(anyString(), anyString(), anyInt())).thenReturn(miss(null));
        List<Method> candidates = new ArrayList<Method>();
        Method route = graphMethod("GET /orders", "app/api.py", 0);
        route.setClassName(PythonSymbolNavigationService.ROUTE_NODE_CLASS);
        candidates.add(route);
        candidates.add(graphMethod("file-scope", "app/api.py", 1));
        when(methodRepository.findPythonMethodCandidatesByName(eq(52L), eq("orders")))
                .thenReturn(candidates);
        String source = SOURCE + "    return orders(raw)\n";

        Map<String, Object> body = service.resolve(52L, ENTRY, source, offsetOf(source, 20, "orders"));

        assertEquals(Boolean.FALSE, body.get("found"));
        assertEquals("not-found", body.get("reason"));
    }

    @Test
    void ambiguousInFileDefinitionsListLineCandidates() {
        when(workerClient.symbolAt(anyString(), anyString(), anyInt())).thenReturn(miss(null));
        String source = String.join("\n",
                "class A:",
                "    def save(self):",
                "        return 1",
                "",
                "class B:",
                "    def save(self):",
                "        return 2",
                "",
                "x = save()",
                "");

        Map<String, Object> body = service.resolve(52L, ENTRY, source, offsetOf(source, 9, "save"));

        assertEquals(Boolean.FALSE, body.get("found"));
        assertEquals("ambiguous", body.get("reason"));
        List<Map<String, Object>> candidatesOut = candidatesOf(body);
        assertEquals(2, candidatesOut.size());
        assertEquals(2, candidatesOut.get(0).get("line"));
        assertEquals("B", candidatesOut.get(1).get("owner"));
        verify(methodRepository, never()).findPythonMethodCandidatesByName(anyLong(), anyString());
    }

    // ------------------------------------------------------------------
    // 偏移与标识符
    // ------------------------------------------------------------------

    @Test
    void multibyteTextBeforeTheClickDoesNotShiftTheIdentifier() {
        // 中文注释 / 字符串在同一行前面：字节偏移 ≠ 字符下标，必须按 utf-8 换算
        String source = "def run(raw):\n"
                + "    s = \"订单编号\"  # 中文注释 😀\n"
                + "    return helper(s)\n";
        when(workerClient.symbolAt(anyString(), anyString(), anyInt())).thenReturn(miss(null));
        when(methodRepository.findPythonMethodCandidatesByName(eq(52L), eq("helper")))
                .thenReturn(new ArrayList<Method>());

        service.resolve(52L, ENTRY, source, offsetOf(source, 3, "helper"));

        verify(workerClient).symbolAt(eq(ENTRY), eq(source), eq(offsetOf(source, 3, "helper")));
        assertEquals("helper", PythonSymbolNavigationService.identifierAt(source, offsetOf(source, 3, "helper")).name);
    }

    @Test
    void identifierAtReadsDottedChainsAndRejectsNonIdentifiers() {
        String text = "    return a.b . c(1)  # tail\n    x = 1_000\n    y = svc.query()";
        int atC = text.indexOf(" c(") + 1;
        PythonSymbolNavigationService.Identifier c = PythonSymbolNavigationService.identifierAt(text, atC);
        assertEquals("c", c.name);
        assertEquals("b", c.receiver());
        assertEquals("a.b", c.dotted());

        PythonSymbolNavigationService.Identifier query = PythonSymbolNavigationService.identifierAt(text,
                text.indexOf("query"));
        assertEquals("query", query.name);
        assertEquals("svc", query.receiver());

        // 光标紧贴标识符末尾（点在最后一个字符右半边）仍算命中
        assertEquals("query", PythonSymbolNavigationService.identifierAt(text,
                text.indexOf("query") + "query".length()).name);
        // 数字字面量、空白、注释文字
        assertNull(PythonSymbolNavigationService.identifierAt(text, text.indexOf("1_000")).name);
        assertNull(PythonSymbolNavigationService.identifierAt(text, 0).name);
        // 偏移落在标识符中间
        assertEquals("return", PythonSymbolNavigationService.identifierAt(text, 5).name);
    }

    @Test
    void utf8OffsetToCharIndexHandlesSurrogatePairs() {
        String text = "ab😀c";
        assertEquals(0, PythonSymbolNavigationService.charIndexOfUtf8Offset(text, 0));
        assertEquals(2, PythonSymbolNavigationService.charIndexOfUtf8Offset(text, 2));
        assertEquals(2, PythonSymbolNavigationService.charIndexOfUtf8Offset(text, 3), "落在 😀 中间取起点");
        assertEquals(4, PythonSymbolNavigationService.charIndexOfUtf8Offset(text, 6));
        assertEquals(5, PythonSymbolNavigationService.charIndexOfUtf8Offset(text, 99));
    }

    @Test
    void blankEntryOrSourceIsBadRequest() {
        assertEquals("bad-request", service.resolve(52L, " ", SOURCE, 0).get("reason"));
        assertEquals("bad-request", service.resolve(52L, ENTRY, "  ", 0).get("reason"));
        assertFalse(((Map<String, Object>) service.resolve(52L, ENTRY, " ", 0)).containsKey("line"));
    }
}
