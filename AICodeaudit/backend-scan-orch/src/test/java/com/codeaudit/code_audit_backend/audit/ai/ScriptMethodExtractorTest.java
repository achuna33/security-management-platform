package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScriptMethodExtractorTest {

    // ── PHP ──────────────────────────────────────────────────────────────────

    @Test
    void php_extractsWholeMethodBeyondTheOldFortyLineWindow() {
        StringBuilder source = new StringBuilder("<?php\n");
        source.append("class OrderController {\n");
        source.append("    public function show($id) {\n");          // line 3
        for (int i = 0; i < 120; i++) {
            source.append("        $step").append(i).append(" = $id;\n");
        }
        source.append("    }\n");
        source.append("    public function other() { return 1; }\n");
        source.append("}\n");

        ScriptMethodExtractor.Block block = ScriptMethodExtractor.extractPhp(source.toString(), "show", 100);

        assertNotNull(block);
        // sink 行在第 100 行：窗口口径会丢掉方法签名，语法边界口径从签名取到收尾花括号
        assertTrue(block.getText().startsWith("    public function show($id) {"));
        assertTrue(block.getText().contains("$step119 = $id;"));
        assertTrue(block.getText().trim().endsWith("}"));
        assertFalse(block.getText().contains("other"));
        assertEquals(3, block.getStartLine());
        assertEquals(124, block.getEndLine());
        assertTrue(block.isComplete());
        assertFalse(block.isSignatureOnly());
    }

    @Test
    void php_usesLineHintToPickTheMethodWhoseBodyContainsTheSinkLine() {
        String source = "<?php\n"
                + "class Alpha {\n"
                + "    public function render() {\n"
                + "        return 'alpha';\n"     // line 4
                + "    }\n"
                + "}\n"
                + "class Beta {\n"
                + "    public function render() {\n"
                + "        echo $_GET['x'];\n"   // line 9
                + "    }\n"
                + "}\n";

        ScriptMethodExtractor.Block block = ScriptMethodExtractor.extractPhp(source, "RENDER", 9);

        assertNotNull(block, "PHP 方法名大小写不敏感");
        assertTrue(block.getText().contains("echo $_GET['x'];"));
        assertFalse(block.getText().contains("return 'alpha';"));
        assertEquals(8, block.getStartLine());

        // 没有行号提示：退回第一个声明
        ScriptMethodExtractor.Block first = ScriptMethodExtractor.extractPhp(source, "render", null);
        assertTrue(first.getText().contains("return 'alpha';"));
    }

    @Test
    void php_bracesInStringsCommentsAndHeredocAreNotBoundaries() {
        String source = "<?php\n"
                + "function build($a) {\n"
                + "    $x = \"select { from t where a = \" . $a;\n"
                + "    $y = 'unbalanced }';\n"
                + "    // } comment brace\n"
                + "    /* } */ $z = 1; # }\n"
                + "    $sql = <<<SQL\n"
                + "select {col} from t where a = $a\n"
                + "SQL;\n"
                + "    #[SensitiveParameter]\n"
                + "    return $x;\n"
                + "}\n"
                + "function after() { return 2; }\n";

        ScriptMethodExtractor.Block block = ScriptMethodExtractor.extractPhp(source, "build", null);

        assertNotNull(block);
        assertTrue(block.isComplete());
        assertTrue(block.getText().contains("return $x;"));
        assertFalse(block.getText().contains("function after"));
    }

    @Test
    void php_includesAttributesAndReportsSignatureOnlyDeclarations() {
        String source = "<?php\n"
                + "class UserController {\n"
                + "    #[Route('/users', methods: ['GET'])]\n"
                + "    public function index() { return 1; }\n"
                + "}\n"
                + "interface Repository {\n"
                + "    public function find($id);\n"
                + "}\n";

        ScriptMethodExtractor.Block index = ScriptMethodExtractor.extractPhp(source, "index", null);
        assertNotNull(index);
        assertTrue(index.getText().startsWith("    #[Route('/users', methods: ['GET'])]\n    public function index()"));
        assertEquals(3, index.getStartLine());
        assertTrue(index.isComplete());

        ScriptMethodExtractor.Block find = ScriptMethodExtractor.extractPhp(source, "find", null);
        assertNotNull(find);
        assertTrue(find.isSignatureOnly());
        assertEquals("    public function find($id);", find.getText());
    }

    @Test
    void php_ignoresFunctionKeywordsOutsidePhpTagsAndNamelessClosures() {
        String source = "<!doctype html>\n"
                + "<script>\n"
                + "function validate(form) { return true; }\n"
                + "</script>\n"
                + "<?php\n"
                + "$fn = function ($x) { return $x; };\n"
                + "function real($x) { return $x; }\n";

        assertNull(ScriptMethodExtractor.extractPhp(source, "validate", null));
        assertNull(ScriptMethodExtractor.extractPhp(source, "fn", null));
        assertNull(ScriptMethodExtractor.extractPhp(source, "missing", null));
        ScriptMethodExtractor.Block real = ScriptMethodExtractor.extractPhp(source, "real", null);
        assertNotNull(real);
        assertEquals("function real($x) { return $x; }", real.getText());
    }

    @Test
    void php_reportsUnterminatedBodyAsIncomplete() {
        ScriptMethodExtractor.Block block = ScriptMethodExtractor.extractPhp(
                "<?php\nfunction loop($a) {\n    return $a;\n", "loop", null);
        assertNotNull(block);
        assertFalse(block.isComplete());
    }

    @Test
    void php_lineHintOutsideEverySameNameDeclarationReturnsNullInsteadOfTheFirstOne() {
        String source = "<?php\n"
                + "function first($a) {\n"          // line 2
                + "    return $a;\n"
                + "}\n"
                + "$handler = function () { return 1; };\n"
                + "echo $_GET['x'];\n"              // line 7：顶层代码，不在任何具名函数体内
                + "first(1);\n";

        // sink 在顶层代码 / 闭包里：不能把 first() 当成帧代码，交回调用方按窗口取码
        assertNull(ScriptMethodExtractor.extractPhp(source, "first", 7));
        assertNull(ScriptMethodExtractor.extractPhp(source, "first", 1));
        // 行号在 first() 体内：正常命中
        assertNotNull(ScriptMethodExtractor.extractPhp(source, "first", 3));
        // 没有行号提示：仍退回第一个声明
        assertNotNull(ScriptMethodExtractor.extractPhp(source, "first", null));
    }

    @Test
    void php_includesAdjacentDocCommentInBlockStart() {
        String source = "<?php\n"
                + "class UserController {\n"
                + "    /**\n"                                    // line 3
                + "     * 查询用户。\n"
                + "     *\n"
                + "     * @param int $id\n"
                + "     */\n"
                + "    #[Route('/users/{id}')]\n"               // line 7
                + "    public function show($id) {\n"             // line 8
                + "        return $id;\n"
                + "    }\n"
                + "}\n";

        ScriptMethodExtractor.Block block = ScriptMethodExtractor.extractPhp(source, "show", null);
        assertNotNull(block);
        assertEquals(3, block.getStartLine());
        assertTrue(block.getText().startsWith("    /**\n     * 查询用户。"));
        assertTrue(block.getText().contains("#[Route('/users/{id}')]"));
        // 行号提示落在文档注释行：也算块内
        assertEquals(3, ScriptMethodExtractor.extractPhp(source, "show", 4).getStartLine());
    }

    @Test
    void php_typeExtractionCoversClassInterfaceAndNestedBraces() {
        String source = "<?php\n"
                + "namespace App;\n"
                + "\n"
                + "/** 用户仓储。 */\n"                            // line 4
                + "#[Repository]\n"                                  // line 5
                + "final class UserRepository implements UserRepositoryInterface {\n"   // line 6
                + "    public function find($id) {\n"
                + "        $sql = \"select {a} from users where id = $id\";\n"
                + "        return db()->query($sql);\n"
                + "    }\n"
                + "}\n"
                + "interface UserRepositoryInterface {\n"      // line 12
                + "    public function find($id);\n"
                + "}\n"
                + "$x = new class { public function run() {} };\n";

        ScriptMethodExtractor.Block type = ScriptMethodExtractor.extractPhpType(source, "userrepository", null);
        assertNotNull(type, "类型名大小写不敏感");
        assertEquals(4, type.getStartLine());
        assertEquals(11, type.getEndLine());
        assertTrue(type.getText().startsWith("/** 用户仓储。 */"));
        assertTrue(type.getText().contains("from users where id = $id"));
        assertTrue(type.getText().trim().endsWith("}"));
        assertFalse(type.getText().contains("interface UserRepositoryInterface"));

        ScriptMethodExtractor.Block iface = ScriptMethodExtractor.extractPhpType(source, "UserRepositoryInterface", null);
        assertEquals(12, iface.getStartLine());
        assertEquals(14, iface.getEndLine());

        // 行号落在类体内 → 命中（块从上方的文档注释起）；落在类外 → null
        assertEquals(4, ScriptMethodExtractor.extractPhpType(source, "UserRepository", 8).getStartLine());
        assertNull(ScriptMethodExtractor.extractPhpType(source, "UserRepository", 13));
        assertNull(ScriptMethodExtractor.extractPhpType(source, "Missing", null));
    }

    // ── Python ───────────────────────────────────────────────────────────────

    @Test
    void python_extractsDefByIndentationAndKeepsDecorators() {
        String source = "import os\n"
                + "\n"
                + "@app.route('/ping')\n"          // line 3
                + "def ping(name):\n"               // line 4
                + "    cmd = 'ping ' + name\n"
                + "    os.popen(cmd)\n"
                + "\n"
                + "def other():\n"
                + "    return 1\n";

        ScriptMethodExtractor.Block block = ScriptMethodExtractor.extractPython(source, "ping", 6);

        assertNotNull(block);
        assertEquals("@app.route('/ping')", block.getText().split("\n")[0]);
        assertTrue(block.getText().contains("os.popen(cmd)"));
        assertFalse(block.getText().contains("def other"));
        assertEquals(3, block.getStartLine());
        assertEquals(6, block.getEndLine());
        assertTrue(block.isComplete());
    }

    @Test
    void python_resolvesSameNameMethodsByClassChain() {
        String source = "class UserService:\n"
                + "    def get(self, uid):\n"        // line 2
                + "        return db.session.query(User).get(uid)\n"
                + "\n"
                + "class OrderService:\n"
                + "    def get(self, oid):\n"        // line 6
                + "        text = 'select * from orders where id = ' + str(oid)\n"
                + "        return db.execute(text)\n";

        ScriptMethodExtractor.Block user = ScriptMethodExtractor.extractPython(source, "UserService.get", null);
        ScriptMethodExtractor.Block order = ScriptMethodExtractor.extractPython(source, "OrderService.get", null);

        assertNotNull(user);
        assertNotNull(order);
        assertTrue(user.getText().contains("query(User).get(uid)"));
        assertFalse(user.getText().contains("db.execute(text)"));
        assertTrue(order.getText().contains("db.execute(text)"));
        assertFalse(order.getText().contains("query(User)"));
        assertEquals(6, order.getStartLine());
    }

    @Test
    void python_multiLineSignatureAndTopLevelTripleQuotedStringStayInsideBody() {
        String source = "def search(\n"
                + "        session,\n"
                + "        keyword,\n"
                + "):\n"
                + "    sql = \"\"\"\n"
                + "select *\n"
                + "from items\n"
                + "where name like {pattern}\n"
                + "\"\"\"\n"
                + "    return session.execute(sql.format(pattern=keyword))\n"
                + "\n"
                + "def next_fn():\n"
                + "    pass\n";

        ScriptMethodExtractor.Block block = ScriptMethodExtractor.extractPython(source, "search", null);

        assertNotNull(block);
        assertTrue(block.isComplete());
        assertTrue(block.getText().startsWith("def search("));
        assertTrue(block.getText().contains("return session.execute("));
        assertFalse(block.getText().contains("def next_fn"));
    }

    @Test
    void python_nestedClassesAsyncDefsAndOneLiners() {
        String source = "class Outer:\n"
                + "    class Inner:\n"
                + "        def m(self):\n"
                + "            return 1\n"
                + "\n"
                + "    def m(self):\n"
                + "        return 2\n"
                + "\n"
                + "async def fetch(url): return get(url)\n"
                + "\n"
                + "def m():\n"
                + "    return 3\n";

        assertTrue(ScriptMethodExtractor.extractPython(source, "Outer.Inner.m", null).getText().contains("return 1"));
        assertTrue(ScriptMethodExtractor.extractPython(source, "Outer.m", null).getText().contains("return 2"));
        assertTrue(ScriptMethodExtractor.extractPython(source, "m", null).getText().contains("return 3"));

        ScriptMethodExtractor.Block oneLiner = ScriptMethodExtractor.extractPython(source, "fetch", null);
        assertNotNull(oneLiner);
        assertEquals("async def fetch(url): return get(url)", oneLiner.getText());
        assertTrue(oneLiner.isComplete());
    }

    @Test
    void python_returnsNullForUnknownOrFileScopeNames() {
        String source = "def known():\n    pass\n";
        assertNull(ScriptMethodExtractor.extractPython(source, "unknown", null));
        assertNull(ScriptMethodExtractor.extractPython(source, "file-scope", null));
        assertNull(ScriptMethodExtractor.extractPython(source, "known.m", null));
        assertNull(ScriptMethodExtractor.extractPython(null, "known", null));
    }

    @Test
    void python_classExtractionUsesIndentationAndQualifiedNesting() {
        String source = "import os\n"
                + "\n"
                + "\n"
                + "@register()\n"                              // line 4
                + "class UserService:\n"                       // line 5
                + "    model = User\n"
                + "\n"
                + "    def get(self, uid):\n"
                + "        return uid\n"
                + "\n"
                + "    class Inner:\n"                          // line 11
                + "        def get(self):\n"
                + "            return 'inner'\n"
                + "\n"
                + "\n"
                + "class OrderService:\n"                      // line 16
                + "    def get(self, oid):\n"
                + "        return oid\n";

        ScriptMethodExtractor.Block service = ScriptMethodExtractor.extractPythonClass(source, "UserService", null);
        assertNotNull(service);
        assertEquals(4, service.getStartLine());
        // 体到最后一行有内容的缩进行（13）为止，尾随空行不计
        assertEquals(13, service.getEndLine());
        assertTrue(service.getText().startsWith("@register()\nclass UserService:"));
        assertTrue(service.getText().contains("return 'inner'"));
        assertFalse(service.getText().contains("class OrderService"));

        assertEquals(16, ScriptMethodExtractor.extractPythonClass(source, "OrderService", null).getStartLine());
        assertEquals(11, ScriptMethodExtractor.extractPythonClass(source, "UserService.Inner", null).getStartLine());
        assertEquals(11, ScriptMethodExtractor.extractPythonClass(source, "Inner", null).getStartLine());
        assertEquals(4, ScriptMethodExtractor.extractPythonClass(source, "UserService", 13).getStartLine());
        assertNull(ScriptMethodExtractor.extractPythonClass(source, "UserService", 17));
        assertNull(ScriptMethodExtractor.extractPythonClass(source, "Missing", null));
    }

    @Test
    void python_indentCountsTabsAsEightColumns() {
        assertEquals(0, ScriptMethodExtractor.indentOf("def f():"));
        assertEquals(4, ScriptMethodExtractor.indentOf("    return 1"));
        assertEquals(8, ScriptMethodExtractor.indentOf("\treturn 1"));
        assertEquals(16, ScriptMethodExtractor.indentOf("\t\treturn 1"));
    }

    @Test
    void python_lineHintOutranksModuleLevelPreferenceAndRefusesToGuessOutsideBlocks() {
        String source = "class OrderService:\n"
                + "    def get(self, oid):\n"        // line 2
                + "        return 'order:' + str(oid)\n"
                + "\n"
                + "def get(pk):\n"                   // line 5
                + "    return pk\n"
                + "\n"
                + "run(get, 1)\n"                    // line 8：模块级代码
                + "get(2)\n";

        // 裸名字 + 行号落在同名方法体里：取那个方法，而不是模块级同名函数
        ScriptMethodExtractor.Block method = ScriptMethodExtractor.extractPython(source, "get", 3);
        assertNotNull(method);
        assertEquals(2, method.getStartLine());
        assertTrue(method.getText().contains("'order:'"));
        // 裸名字 + 行号落在模块级函数体里
        assertEquals(5, ScriptMethodExtractor.extractPython(source, "get", 6).getStartLine());
        // 行号不在任何同名定义里：不猜，交回调用方按窗口取码
        assertNull(ScriptMethodExtractor.extractPython(source, "get", 8));
        assertNull(ScriptMethodExtractor.extractPython(source, "get", 1));
        // 没有行号：模块级优先
        assertEquals(5, ScriptMethodExtractor.extractPython(source, "get", null).getStartLine());
    }
}
