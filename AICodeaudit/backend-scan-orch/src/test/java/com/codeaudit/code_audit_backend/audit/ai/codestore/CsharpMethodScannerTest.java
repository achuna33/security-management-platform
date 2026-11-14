package com.codeaudit.code_audit_backend.audit.ai.codestore;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 2026-11-14 sitecms 车次：C# 方法成员扫描器切片测试（补码失败根因修复配套）。
 * 语料形态取自 SSCMS 7.4.0 控制器（partial 类/特性/泛型 Task 返回/构造器/跨行签名）。
 */
class CsharpMethodScannerTest {

    private static final String SITECMS_SHAPED = "using System.Threading.Tasks;\n"
            + "\n"
            + "namespace SSCMS.Web.Controllers.Admin\n"
            + "{\n"
            + "    [Authorize(Roles = \"Administrator\")]\n"
            + "    [Route(\"api/admin\")]\n"
            + "    public partial class SitesTablesController\n"
            + "    {\n"
            + "        private readonly IDatabaseManager _databaseManager;\n"
            + "\n"
            + "        public SitesTablesController(IDatabaseManager databaseManager)\n"
            + "        {\n"
            + "            _databaseManager = databaseManager;\n"
            + "        }\n"
            + "\n"
            + "        [HttpPost, Route(\"settings/sitesTables/{tableName}/actions/removeCache\")]\n"
            + "        public async Task<ActionResult<GetColumnsResult>> RemoveCache(string tableName)\n"
            + "        {\n"
            + "            var sql = $\"SELECT COUNT(*) FROM {tableName}\"; // 字符串内花括号不计数\n"
            + "            /* 块注释 { } 也不计数 */\n"
            + "            return await _databaseManager.GetCount(tableName);\n"
            + "        }\n"
            + "\n"
            + "        public string Computed => \"x\"; // 表达式体属性：无括号不切片\n"
            + "\n"
            + "        public void Empty()\n"
            + "        {\n"
            + "        }\n"
            + "\n"
            + "        private int localFuncHost()\n"
            + "        {\n"
            + "            int inner(int v) { return v + 1; } // 局部函数：方法体层不切片\n"
            + "            return inner(1);\n"
            + "        }\n"
            + "    }\n"
            + "}\n";

    @Test
    void scan_findsControllerMethodsAndCtor() {
        List<CsharpMethodScanner.MethodView> views = CsharpMethodScanner.scan(SITECMS_SHAPED);
        Map<String, CsharpMethodScanner.MethodView> byName = views.stream()
                .collect(Collectors.toMap(v -> v.methodName, v -> v, (a, b) -> a));

        // 构造器 + 三个块体方法；表达式体属性与局部函数不出现
        assertTrue(byName.containsKey("SitesTablesController"), "构造器应切片: " + byName.keySet());
        assertTrue(byName.containsKey("RemoveCache"), "async Task<T> 泛型返回方法应切片: " + byName.keySet());
        assertTrue(byName.containsKey("Empty"), byName.keySet().toString());
        assertTrue(byName.containsKey("localFuncHost"), byName.keySet().toString());
        assertFalse(byName.containsKey("Computed"), "表达式体属性不应切片");
        assertFalse(byName.containsKey("inner"), "局部函数不应切片");
        assertFalse(byName.containsKey("GetCount"), "调用语句不应切片");

        for (CsharpMethodScanner.MethodView v : views) {
            assertEquals("SitesTablesController", v.className, "类名取直接包含类型");
        }
    }

    @Test
    void scan_removeCacheSpansDeclarationThroughCloseBrace() {
        List<CsharpMethodScanner.MethodView> views = CsharpMethodScanner.scan(SITECMS_SHAPED);
        CsharpMethodScanner.MethodView removeCache = views.stream()
                .filter(v -> "RemoveCache".equals(v.methodName))
                .findFirst().orElseThrow(() -> new AssertionError("RemoveCache 未切片"));
        String[] lines = SITECMS_SHAPED.split("\n", -1);
        String sliced = String.join("\n", java.util.Arrays.copyOfRange(lines,
                removeCache.startLine - 1, removeCache.endLine));
        assertTrue(sliced.contains("public async Task<ActionResult<GetColumnsResult>> RemoveCache"),
                "切片应从声明行开始");
        assertTrue(sliced.contains("SELECT COUNT(*) FROM"),
                "切片应含方法体（跨行体闭合正确，字符串内花括号未破坏深度）");
        assertTrue(removeCache.endLine >= removeCache.startLine + 3);
    }

    @Test
    void scan_nestedClassUsesInnermostTypeName() {
        String src = "public class Outer\n{\n"
                + "    public void A() { }\n"
                + "    public class Inner\n    {\n"
                + "        public void B() { }\n"
                + "    }\n"
                + "}\n";
        List<CsharpMethodScanner.MethodView> views = CsharpMethodScanner.scan(src);
        Map<String, CsharpMethodScanner.MethodView> byName = views.stream()
                .collect(Collectors.toMap(v -> v.methodName, v -> v));
        assertEquals("Outer", byName.get("A").className);
        assertEquals("Inner", byName.get("B").className, "嵌套类取内层类型名（同 worker FrameLogicalId）");
    }

    @Test
    void scan_multiLineSignatureAndControlFlowExcluded() {
        String src = "public class Svc\n{\n"
                + "    public int Multi(\n"
                + "        int a,\n"
                + "        int b)\n"
                + "    {\n"
                + "        if (a > b)\n"
                + "        {\n"
                + "            return a;\n"
                + "        }\n"
                + "        return b;\n"
                + "    }\n"
                + "\n"
                + "    public void WithGeneric<T>(T item) where T : class\n"
                + "    {\n"
                + "    }\n"
                + "}\n";
        List<CsharpMethodScanner.MethodView> views = CsharpMethodScanner.scan(src);
        Map<String, CsharpMethodScanner.MethodView> byName = views.stream()
                .collect(Collectors.toMap(v -> v.methodName, v -> v));
        assertTrue(byName.containsKey("Multi"), "跨行签名应切片: " + byName.keySet());
        assertTrue(byName.containsKey("WithGeneric"), "泛型方法应切片: " + byName.keySet());
        assertFalse(byName.containsKey("if"), "控制流不应切片");
        assertFalse(byName.containsKey("where"), "约束子句不应切片");
    }
}
