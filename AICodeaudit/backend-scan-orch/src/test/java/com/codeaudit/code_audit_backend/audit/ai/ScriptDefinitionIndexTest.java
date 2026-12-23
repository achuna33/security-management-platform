package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScriptDefinitionIndexTest {

    private static final String PHP_SERVICE = "<?php\n"
            + "namespace App\\Services;\n"
            + "\n"
            + "use App\\Contracts\\Repository;\n"
            + "\n"
            + "class UserService implements Repository {\n"        // line 6
            + "    public function getUser($id) {\n"               // line 7
            + "        return db()->query('select * from users where id = ' . $id);\n"
            + "    }\n"
            + "}\n"
            + "function helper($v) { return $v; }\n";               // line 11：类已结束，顶层函数
    private static final String PHP_HELPERS = "<?php\n"
            + "function getUser($id) {\n"                          // line 2
            + "    return (int) $id;\n"
            + "}\n";

    private static ScriptDefinitionIndex phpIndex() {
        List<String[]> entries = new ArrayList<>();
        entries.add(new String[] {"app/Services/UserService.php", ".php", String.valueOf(PHP_SERVICE.length())});
        entries.add(new String[] {"app/helpers.php", ".php", String.valueOf(PHP_HELPERS.length())});
        return ScriptDefinitionIndex.build(entries, (entry, size) ->
                entry.endsWith("UserService.php") ? PHP_SERVICE : PHP_HELPERS);
    }

    @Test
    void php_prefersTopLevelFunctionWhenNoClassHintAndNarrowsByClassOrFile() {
        ScriptDefinitionIndex index = phpIndex();

        // 方法名大小写不敏感；没有类名提示时同名的方法与顶层函数并存 → 顶层函数优先
        List<ScriptDefinitionIndex.Def> topLevel = index.phpFunctions("GETUSER", null, null);
        assertEquals(1, topLevel.size());
        assertEquals("app/helpers.php", topLevel.get(0).getEntry());
        assertEquals(2, topLevel.get(0).getLine());
        assertNull(topLevel.get(0).getOwner());

        // 类名提示收窄到方法，并带上 namespace 限定名
        List<ScriptDefinitionIndex.Def> method = index.phpFunctions("getUser", null, "userservice");
        assertEquals(1, method.size());
        assertEquals("UserService", method.get(0).getOwner());
        assertEquals("App\\Services\\UserService::getUser", method.get(0).getLabel());
        assertEquals(7, method.get(0).getLine());

        // 文件提示收窄
        assertEquals(7, index.phpFunctions("getUser", "app/Services/UserService.php", null).get(0).getLine());
        assertEquals(2, index.phpFunctions("getUser", "helpers.php", null).get(0).getLine());

        // 类已结束后声明的顶层函数不属于它
        assertNull(index.phpFunctions("helper", null, null).get(0).getOwner());
    }

    @Test
    void php_recordsTypeDeclarationsAndReportsAbsence() {
        ScriptDefinitionIndex index = phpIndex();

        List<ScriptDefinitionIndex.Def> types = index.phpTypes("UserService", null);
        assertEquals(1, types.size());
        assertEquals("App\\Services\\UserService", types.get(0).getLabel());
        assertEquals(6, types.get(0).getLine());
        assertEquals(1, index.phpTypes("USERservice", "app/Services/UserService.php").size());
        assertTrue(index.phpTypes("UserService", "app/Other.php").isEmpty());

        assertTrue(index.phpFunctions("missing", null, null).isEmpty());
        assertTrue(index.phpFunctions(null, null, null).isEmpty());
        assertTrue(index.phpTypes(null, null).isEmpty());
    }

    private static final String PY_VIEWS = "import os\n"
            + "\n"
            + "\n"
            + "def detail(request, pk):\n"                      // line 4
            + "    return render(pk)\n"
            + "\n"
            + "\n"
            + "class OrderService:\n"                            // line 8
            + "    def get(self, oid):\n"                        // line 9
            + "        return 'order:' + str(oid)\n"
            + "\n"
            + "    class Inner:\n"
            + "        def get(self):\n"                        // line 13
            + "            return 'inner'\n"
            + "\n"
            + "\n"
            + "class UserService:\n"                             // line 17
            + "    def get(self, uid):\n"                        // line 18
            + "        return 'user:' + str(uid)\n";
    private static final String PY_SERVICE = "def get(pk):\n    return pk\n";

    private static ScriptDefinitionIndex pythonIndex() {
        List<String[]> entries = new ArrayList<>();
        entries.add(new String[] {"users/views.py", ".py", null});
        entries.add(new String[] {"orders/service.py", ".py", null});
        return ScriptDefinitionIndex.build(entries, (entry, size) ->
                entry.equals("users/views.py") ? PY_VIEWS : PY_SERVICE);
    }

    @Test
    void python_resolvesQualifiedNamesAndPrefersModuleLevelForBareNames() {
        ScriptDefinitionIndex index = pythonIndex();

        assertEquals(4, index.pythonDefs("detail", null).get(0).getLine());
        assertEquals("users/views.py", index.pythonDefs("detail", "views.py").get(0).getEntry());

        List<ScriptDefinitionIndex.Def> user = index.pythonDefs("UserService.get", null);
        assertEquals(1, user.size());
        assertEquals("UserService.get", user.get(0).getLabel());
        assertEquals("UserService", user.get(0).getOwner());
        assertEquals(18, user.get(0).getLine());
        assertEquals(9, index.pythonDefs("OrderService.get", null).get(0).getLine());
        assertEquals(13, index.pythonDefs("OrderService.Inner.get", null).get(0).getLine());

        // 裸名字：模块级函数优先于各处的同名方法
        List<ScriptDefinitionIndex.Def> bare = index.pythonDefs("get", null);
        assertEquals(1, bare.size());
        assertEquals("orders/service.py", bare.get(0).getEntry());
        assertNull(bare.get(0).getOwner());

        // 文件提示下没有模块级函数 → 该文件里的同名方法全部返回
        List<ScriptDefinitionIndex.Def> views = index.pythonDefs("get", "users/views.py");
        assertEquals(3, views.size());

        assertTrue(index.pythonDefs("missing", null).isEmpty());
        assertTrue(index.pythonDefs("UserService.missing", null).isEmpty());
        assertTrue(index.pythonDefs("  ", null).isEmpty());
    }

    @Test
    void go_separatesPackageLevelFunctionsFromMethodsByReceiver() {
        String source = "package svc\n"
                + "\n"
                + "func (s *Store) Get(k string) string { return s.m[k] }\n"   // line 3
                + "\n"
                + "func Get(k, def string) string { return def }\n"            // line 5
                + "\n"
                + "func (*Store) Put(k string) {}\n"                            // line 7
                + "\n"
                + "func (s *Store[T]) Load() T { var z T; return z }\n";       // line 9
        List<String[]> entries = Arrays.<String[]>asList(new String[] {"internal/svc/store.go", ".go", null});
        ScriptDefinitionIndex index = ScriptDefinitionIndex.build(entries, (entry, size) -> source);

        List<ScriptDefinitionIndex.Def> functions = index.goFunctions("Get", null);
        assertEquals(1, functions.size());
        assertNull(functions.get(0).getOwner());
        assertEquals("Get", functions.get(0).getLabel());
        assertEquals(5, functions.get(0).getLine());

        List<ScriptDefinitionIndex.Def> methods = index.goFunctions("Get", "Store");
        assertEquals(1, methods.size());
        assertEquals("Store", methods.get(0).getOwner());
        assertEquals("Store.Get", methods.get(0).getLabel());
        assertEquals(3, methods.get(0).getLine());
        assertEquals(1, index.goFunctions("Get", "(*Store)").size());

        assertEquals(1, index.goFunctions("Put", "Store").size());
        assertEquals(1, index.goFunctions("Load", "Store").size());

        assertTrue(index.goFunctions("Get", "Other").isEmpty());
        assertTrue(index.goFunctions("Missing", null).isEmpty());
    }

    @Test
    void go_narrowsSameNameFunctionsByPackagePathButNeverToNothing() {
        List<String[]> entries = Arrays.<String[]>asList(
                new String[] {"internal/loader/loader.go", ".go", null},
                new String[] {"internal/util/util.go", ".go", null},
                new String[] {"cmd/tool/main.go", ".go", null});
        ScriptDefinitionIndex index = ScriptDefinitionIndex.build(entries, (entry, size) -> {
            if (entry.endsWith("main.go")) {
                return "package main\n\nfunc main() { Load(\"x\") }\n";
            }
            return "package p\n\nfunc Load(p string) error { return nil }\n";
        });

        // 同名包级函数分布在两个包：不带包提示时全部返回，由调用方列候选
        assertEquals(2, index.goFunctions("Load", null).size());
        // 包路径提示：目录以包路径结尾即收窄
        List<ScriptDefinitionIndex.Def> util = index.goFunctions("Load", null, "demo/internal/util");
        assertEquals(1, util.size());
        assertEquals("internal/util/util.go", util.get(0).getEntry());
        // 只给包路径尾段也能收窄
        assertEquals("internal/loader/loader.go",
                index.goFunctions("Load", null, "loader").get(0).getEntry());
        // 包提示对不上任何条目：不收窄成空，退回收窄前的全部命中
        assertEquals(2, index.goFunctions("Load", null, "no/such/pkg").size());
        // 方法带包提示：唯一命中不受影响
        assertEquals(1, index.goFunctions("main", null, "cmd/tool").size());
    }

    @Test
    void build_skipsOversizedFilesAndIgnoresOtherExtensions() {
        List<String[]> entries = Arrays.<String[]>asList(
                new String[] {"a/huge.php", ".php",
                        String.valueOf(ScriptDefinitionIndex.MAX_INDEXED_FILE_BYTES + 1)},
                new String[] {"a/Node.java", ".java", "10"},
                new String[] {"a/empty.php", ".php", null});
        List<String> read = new ArrayList<>();
        ScriptDefinitionIndex index = ScriptDefinitionIndex.build(entries, (entry, size) -> {
            read.add(entry);
            return "";
        });

        // 超限文件与其它扩展名不读；未知大小的文件照常读
        assertEquals(Arrays.asList("a/empty.php"), read);
        assertEquals(0, index.getIndexedFiles());
        // 超大文件被跳过 → 检索面不完整，没找到不能当不存在
        assertTrue(index.isTruncated());

        // 没有超限文件时检索面完整
        assertFalse(phpIndex().isTruncated());
    }

    @Test
    void build_marksTruncatedWhenTheFileCountCapIsReached() {
        List<String[]> entries = new ArrayList<>();
        for (int i = 0; i <= ScriptDefinitionIndex.MAX_INDEXED_FILES; i++) {
            entries.add(new String[] {"pkg/f" + i + ".py", ".py", "1"});
        }
        ScriptDefinitionIndex index = ScriptDefinitionIndex.build(entries, (entry, size) -> "x = 1\n");

        assertTrue(index.isTruncated());
        assertEquals(ScriptDefinitionIndex.MAX_INDEXED_FILES, index.getIndexedFiles());
    }

    @Test
    void cache_roundTripsByKeyAndIgnoresNulls() {
        String key = ScriptDefinitionIndex.cacheKey("/tmp/a.zip", 123L, 456L);
        ScriptDefinitionIndex index = phpIndex();

        assertNull(ScriptDefinitionIndex.peekCache(key));
        ScriptDefinitionIndex.cache(key, index);
        assertSame(index, ScriptDefinitionIndex.peekCache(key));

        ScriptDefinitionIndex.cache(null, index);
        assertNull(ScriptDefinitionIndex.peekCache(null));
        assertNull(ScriptDefinitionIndex.peekCache("/tmp/a.zip|1|2"));
    }

    // ── 单文件声明扫描（内容库方法块导入用；与定义索引共用同一套扫描） ──────────────

    @Test
    void phpDeclarations_reportNameLineOwningClassAndNamespace() {
        String php = "<?php\n"                                               // 1
                + "namespace App\\Services;\n"                               // 2
                + "\n"                                                        // 3
                + "class OrderService {\n"                                   // 4
                + "    public function total($id) { return $id; }\n"          // 5
                + "    private function helper() { return 1; }\n"            // 6
                + "}\n"                                                       // 7
                + "function get_user_by_id($id) { return $id; }\n"            // 8
                + "function outer() {\n"                                     // 9
                + "    function inner() { return 1; }\n"                      // 10
                + "}\n"                                                       // 11
                + "interface Empty {}\n"                                      // 12：单行空类型，没有类体
                + "if (true) {\n"                                             // 13
                + "    function cond_helper() { return 2; }\n"                // 14：条件块里的一层嵌套，不属于 Empty
                + "}\n"                                                       // 15
                + "class Allman\n"                                            // 16：大括号另起一行
                + "{\n"                                                       // 17
                + "    public function all() { return 3; }\n"                 // 18
                + "}\n"                                                       // 19
                + "function after_allman() { return 4; }\n"                    // 20
                + "$closure = function () { return 5; };\n"                   // 21：闭包没有名字
                + "?>\n"                                                      // 22
                + "<script>\n"                                                // 23
                + "function notPhp() {}\n"                                   // 24
                + "</script>\n";                                              // 25

        List<ScriptDefinitionIndex.Decl> decls = ScriptDefinitionIndex.phpDeclarations(php);

        assertEquals(Arrays.asList(
                "total:5:OrderService:App\\Services",
                "helper:6:OrderService:App\\Services",
                "get_user_by_id:8:null:App\\Services",
                "outer:9:null:App\\Services",
                "inner:10:null:App\\Services",
                "cond_helper:14:null:App\\Services",
                "all:18:Allman:App\\Services",
                "after_allman:20:null:App\\Services"), render(decls));
        // 类体结束后回到顶层的函数、嵌套在函数 / 条件块里的函数都不属于任何类（只看花括号深度会误判成
        // 「上一个类的方法」）；闭包没有名字；PHP 之外的 function 关键字不是定义
        assertTrue(ScriptDefinitionIndex.phpDeclarations(null).isEmpty());
        assertTrue(ScriptDefinitionIndex.phpDeclarations("<?php\n$x = 1;\n").isEmpty());
    }

    @Test
    void pythonDeclarations_reportQualifiedNameAndLine() {
        String py = "import os\n"                    // 1
                + "\n"                               // 2
                + "\n"                               // 3
                + "class UserService:\n"             // 4
                + "    def query(self, uid):\n"      // 5
                + "        def wrap(v):\n"           // 6
                + "            return v\n"           // 7
                + "        return wrap(uid)\n"       // 8
                + "\n"                               // 9
                + "    class Inner:\n"               // 10
                + "        def run(self):\n"         // 11
                + "            return 1\n"           // 12
                + "\n"                               // 13
                + "def load_user(uid):\n"           // 14
                + "    return uid\n";                // 15

        List<ScriptDefinitionIndex.Decl> decls = ScriptDefinitionIndex.pythonDeclarations(py);

        assertEquals(Arrays.asList(
                "query:5:UserService:",
                "wrap:6:UserService:",
                "run:11:UserService.Inner:",
                "load_user:14:null:"), render(decls));
        // 限定名 = 类链 + 名字，是按限定名取码的形态
        assertEquals("UserService.Inner.run", decls.get(2).qualifiedName());
        assertEquals("load_user", decls.get(3).qualifiedName());
        assertTrue(ScriptDefinitionIndex.pythonDeclarations(null).isEmpty());
    }

    private static List<String> render(List<ScriptDefinitionIndex.Decl> decls) {
        List<String> out = new ArrayList<>();
        for (ScriptDefinitionIndex.Decl decl : decls) {
            out.add(decl.getName() + ":" + decl.getLine() + ":" + decl.getOwner() + ":" + decl.getNamespace());
        }
        return out;
    }
}
