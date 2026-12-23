package com.codeaudit.code_audit_backend.audit.ai.supplement;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.lang.MethodHintResolvers;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 链外按名查定义（PHP / Python / Go）：模型用函数名点名一个不在链上的被调方时，此前只能落到
 * 「未找到」。这里覆盖 hint 的各种退化写法、同名消歧、位置修正，以及「找不到」口径的唯一性——
 * 只有索引完整检索过才允许说「不存在」。
 */
class DefinitionLookupServiceTest {

    @TempDir
    Path tempDir;

    private static final String USER_SERVICE_PHP = "<?php\n"
            + "namespace App\\Services;\n"
            + "\n"
            + "class UserService {\n"
            + "    protected $db;\n"
            + "\n"
            + "    public function getUser($id) {\n"          // line 7
            + "        $sql = \"select * from users where id = \" . $id;\n"
            + "        return $this->db->query($sql);\n"
            + "    }\n"
            + "\n"
            + "    public static function paginate($page) {\n"   // line 12
            + "        return (int) $page;\n"
            + "    }\n"
            + "}\n";
    private static final String HELPERS_PHP = "<?php\n"
            + "function get_user_by_id($id) {\n"              // line 2
            + "    global $conn;\n"
            + "    return mysqli_query($conn, \"select * from users where id = \" . $id);\n"
            + "}\n";
    private static final String ORDER_PHP = "<?php\n"
            + "namespace App\\Models;\n"
            + "class Order {\n"
            + "    public function getUser($id) { return $id; }\n"   // line 4
            + "}\n";
    private static final String VIEWS_PY = "import os\n"
            + "\n"
            + "\n"
            + "def detail(request, pk):\n"                    // line 4
            + "    return render(pk)\n"
            + "\n"
            + "\n"
            + "class OrderService:\n"                          // line 8
            + "    def get(self, oid):\n"                      // line 9
            + "        return \"order:\" + str(oid)\n"
            + "\n"
            + "\n"
            + "class UserService:\n"                           // line 13
            + "    def get(self, uid):\n"                      // line 14
            + "        return \"user:\" + str(uid)\n"
            + "\n"
            + "    def query(self, uid):\n"                   // line 17
            + "        text = \"select * from users where id = \" + str(uid)\n"
            + "        return db.execute(text)\n";
    private static final String TASKS_PY = "def get(pk):\n    return pk\n";
    private static final String SERVICE_GO = "package service\n"
            + "\n"
            + "func Query(sql string) string { return sql }\n"   // line 3
            + "\n"
            + "func (s *Store) Get(k string) string { return s.m[k] }\n"   // line 5
            + "\n"
            + "func (s *Store) Put(k string) {}\n";              // line 7
    private static final String REPO_GO = "package repo\n"
            + "\n"
            + "func Query(sql string) string { return sql + \"x\" }\n";

    private Path archive() throws Exception {
        Path artifact = tempDir.resolve("multi-lang.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            put(output, "app/Services/UserService.php", USER_SERVICE_PHP);
            put(output, "app/helpers.php", HELPERS_PHP);
            put(output, "app/models/Order.php", ORDER_PHP);
            put(output, "users/views.py", VIEWS_PY);
            put(output, "orders/tasks.py", TASKS_PY);
            put(output, "internal/service/service.go", SERVICE_GO);
            put(output, "internal/repo/repo.go", REPO_GO);
        }
        return artifact;
    }

    private static void put(ZipOutputStream output, String name, String content) throws Exception {
        output.putNextEntry(new ZipEntry(name));
        output.write(content.getBytes(StandardCharsets.UTF_8));
        output.closeEntry();
    }

    private ProjectArchiveSession open() throws Exception {
        Path artifact = archive();
        return ProjectArchiveSession.open(tempDir.toString(), artifact.getFileName().toString(), null);
    }

    // ── PHP ──────────────────────────────────────────────────────────────────

    @Test
    void php_bareFunctionNameOffChainIsFoundWithWholeBody() throws Exception {
        try (ProjectArchiveSession session = open()) {
            DefinitionLookupService.Outcome outcome = DefinitionLookupService.lookup(
                    session, "php", "get_user_by_id", new HashSet<String>());

            assertEquals(DefinitionLookupService.Status.FOUND, outcome.getStatus());
            assertTrue(outcome.getChunk().contains("function get_user_by_id($id)"));
            assertTrue(outcome.getChunk().contains("mysqli_query($conn"));
            assertTrue(outcome.getChunk().contains("```php\n"));
            assertTrue(outcome.getChunk().contains("@ app/helpers.php:2"));
            assertTrue(outcome.getLocation().endsWith("app/helpers.php:2"));
        }
    }

    @Test
    void php_classQualifiedAndCallFormHintsResolveToTheMethod() throws Exception {
        try (ProjectArchiveSession session = open()) {
            DefinitionLookupService.Outcome qualified = DefinitionLookupService.lookup(
                    session, "php", "UserService::getUser", null);
            assertEquals(DefinitionLookupService.Status.FOUND, qualified.getStatus());
            assertTrue(qualified.getChunk().contains("from users where id = \" . $id"));
            assertTrue(qualified.getChunk().contains("App\\Services\\UserService::getUser @ app/Services/UserService.php:7"));

            // $this->x() 调用形态：去掉调用者，只按方法名查
            DefinitionLookupService.Outcome arrow = DefinitionLookupService.lookup(
                    session, "php", "$this->paginate($page)", null);
            assertEquals(DefinitionLookupService.Status.FOUND, arrow.getStatus());
            assertTrue(arrow.getChunk().contains("public static function paginate($page)"));

            // 逻辑签名带行号：整段方法（签名 + 体 + 收尾），不带同类里的其它方法
            DefinitionLookupService.Outcome logical = DefinitionLookupService.lookup(
                    session, "php", "php:app/Services/UserService.php#paginate#12", null);
            assertEquals(DefinitionLookupService.Status.FOUND, logical.getStatus());
            assertTrue(logical.getChunk().contains("public static function paginate($page) {"));
            assertTrue(logical.getChunk().contains("return (int) $page;"));
            assertTrue(logical.getChunk().trim().endsWith("}\n```"));
            assertFalse(logical.getChunk().contains("function getUser"));
        }
    }

    @Test
    void php_sameNameInSeveralClassesIsNeverGuessed() throws Exception {
        try (ProjectArchiveSession session = open()) {
            // 点名的类里没有这个方法：同名方法在别的类里 → 列候选，不悄悄换成别的类
            DefinitionLookupService.Outcome elsewhere = DefinitionLookupService.lookup(
                    session, "php", "MissingService::getUser", null);
            assertEquals(DefinitionLookupService.Status.CANDIDATES, elsewhere.getStatus());
            assertTrue(elsewhere.getChunk().startsWith("【候选定义】"));
            assertTrue(elsewhere.getChunk().contains("App\\Services\\UserService::getUser @ app/Services/UserService.php:7"));
            assertTrue(elsewhere.getChunk().contains("App\\Models\\Order::getUser @ app/models/Order.php:4"));

            // 裸方法名、没有顶层同名函数：两处同名 → 列候选
            DefinitionLookupService.Outcome bare = DefinitionLookupService.lookup(
                    session, "php", "getUser()", null);
            assertEquals(DefinitionLookupService.Status.CANDIDATES, bare.getStatus());
            assertTrue(bare.getChunk().contains("App\\Models\\Order::getUser"));
        }
    }

    @Test
    void php_namespacedClassNameReturnsWholeTypeBlock() throws Exception {
        try (ProjectArchiveSession session = open()) {
            DefinitionLookupService.Outcome outcome = DefinitionLookupService.lookup(
                    session, "php", "App\\Services\\UserService", null);

            assertEquals(DefinitionLookupService.Status.FOUND, outcome.getStatus());
            assertTrue(outcome.getChunk().startsWith("### 补充类型定义: "));
            assertTrue(outcome.getChunk().contains("class UserService {"));
            assertTrue(outcome.getChunk().contains("public function getUser($id)"));
            assertTrue(outcome.getChunk().contains("public static function paginate($page)"));
            assertFalse(outcome.getChunk().contains("class Order"));

            // 不带命名空间的大写裸名：函数查不到时按类型查
            DefinitionLookupService.Outcome simple = DefinitionLookupService.lookup(
                    session, "php", "UserService", null);
            assertEquals(DefinitionLookupService.Status.FOUND, simple.getStatus());
            assertTrue(simple.getChunk().contains("class UserService {"));
        }
    }

    @Test
    void php_wrongFileHintIsCorrectedToTheRealLocation() throws Exception {
        try (ProjectArchiveSession session = open()) {
            // 文件提示写错、文件名推出的类名也不存在：按名字落到真实位置，并在块头给出位置修正
            DefinitionLookupService.Outcome outcome = DefinitionLookupService.lookup(
                    session, "php", "php:app/Wrong.php#get_user_by_id#5", null);

            assertEquals(DefinitionLookupService.Status.FOUND, outcome.getStatus());
            assertTrue(outcome.getChunk().contains("php:app/Wrong.php#get_user_by_id#5 → get_user_by_id @ app/helpers.php:2"));
        }
    }

    // ── Python ───────────────────────────────────────────────────────────────

    @Test
    void python_qualifiedBareAndCallFormNamesResolve() throws Exception {
        try (ProjectArchiveSession session = open()) {
            DefinitionLookupService.Outcome qualified = DefinitionLookupService.lookup(
                    session, "python", "python:users/views.py#OrderService.get", null);
            assertEquals(DefinitionLookupService.Status.FOUND, qualified.getStatus());
            assertTrue(qualified.getChunk().contains("def get(self, oid):"));
            assertTrue(qualified.getChunk().contains("\"order:\" + str(oid)"));
            assertFalse(qualified.getChunk().contains("\"user:\""));
            assertTrue(qualified.getChunk().contains("```python\n"));

            // Class.method（无前缀）与 self.x() 调用形态
            DefinitionLookupService.Outcome dotted = DefinitionLookupService.lookup(
                    session, "python", "UserService.query", null);
            assertEquals(DefinitionLookupService.Status.FOUND, dotted.getStatus());
            assertTrue(dotted.getChunk().contains("db.execute(text)"));

            DefinitionLookupService.Outcome selfCall = DefinitionLookupService.lookup(
                    session, "python", "self.get(uid)", null);
            assertEquals(DefinitionLookupService.Status.FOUND, selfCall.getStatus());
            // 裸 get：模块级函数优先于各处的同名方法
            assertTrue(selfCall.getChunk().contains("def get(pk):"));
        }
    }

    @Test
    void python_classNameReturnsWholeClassAndAmbiguousMethodsListCandidates() throws Exception {
        try (ProjectArchiveSession session = open()) {
            DefinitionLookupService.Outcome type = DefinitionLookupService.lookup(
                    session, "python", "UserService", null);
            assertEquals(DefinitionLookupService.Status.FOUND, type.getStatus());
            assertTrue(type.getChunk().contains("class UserService:"));
            assertTrue(type.getChunk().contains("def query(self, uid):"));
            assertFalse(type.getChunk().contains("class OrderService"));

            // 文件提示下有两个同名方法、没有模块级函数 → 列候选
            DefinitionLookupService.Outcome ambiguous = DefinitionLookupService.lookup(
                    session, "python", "python:users/views.py#get", null);
            assertEquals(DefinitionLookupService.Status.CANDIDATES, ambiguous.getStatus());
            assertTrue(ambiguous.getChunk().contains("OrderService.get @ users/views.py:9"));
            assertTrue(ambiguous.getChunk().contains("UserService.get @ users/views.py:14"));
        }
    }

    // ── Go ───────────────────────────────────────────────────────────────────

    @Test
    void go_signatureFormsResolveAndPackageHintNarrows() throws Exception {
        try (ProjectArchiveSession session = open()) {
            DefinitionLookupService.Outcome logical = DefinitionLookupService.lookup(
                    session, "go", "internal/service.Query func(string) string", null);
            assertEquals(DefinitionLookupService.Status.FOUND, logical.getStatus());
            assertTrue(logical.getChunk().contains("func Query(sql string) string { return sql }"));
            assertFalse(logical.getChunk().contains("return sql + \"x\""));
            assertTrue(logical.getChunk().contains("```go\n"));

            // 接收者消歧：方法与包级函数同名
            DefinitionLookupService.Outcome method = DefinitionLookupService.lookup(
                    session, "go", "Store.Get", null);
            assertEquals(DefinitionLookupService.Status.FOUND, method.getStatus());
            assertTrue(method.getChunk().contains("func (s *Store) Get(k string) string"));

            // 裸 Go 签名：func (s *Store) Put(k string)
            DefinitionLookupService.Outcome bareSignature = DefinitionLookupService.lookup(
                    session, "go", "func (s *Store) Put(k string)", null);
            assertEquals(DefinitionLookupService.Status.FOUND, bareSignature.getStatus());
            assertTrue(bareSignature.getChunk().contains("func (s *Store) Put(k string) {}"));
        }
    }

    @Test
    void go_sameNameInSeveralPackagesListsCandidates() throws Exception {
        try (ProjectArchiveSession session = open()) {
            DefinitionLookupService.Outcome outcome = DefinitionLookupService.lookup(
                    session, "go", "Query", null);

            assertEquals(DefinitionLookupService.Status.CANDIDATES, outcome.getStatus());
            assertTrue(outcome.getChunk().contains("Query @ internal/service/service.go:3"));
            assertTrue(outcome.getChunk().contains("Query @ internal/repo/repo.go:3"));
        }
    }

    // ── 前缀优先、去重、「找不到」口径 ─────────────────────────────────────────

    @Test
    void hintPrefixOutranksContextLanguageInMixedLanguageArchives() throws Exception {
        try (ProjectArchiveSession session = open()) {
            // PHP 项目里夹带的 Python 脚本：按 hint 前缀查 Python 定义，而不是拿整串当 PHP 函数名
            DefinitionLookupService.Outcome outcome = DefinitionLookupService.lookup(
                    session, "php", "python:users/views.py#OrderService.get", null);
            assertEquals(DefinitionLookupService.Status.FOUND, outcome.getStatus());
            assertTrue(outcome.getChunk().contains("\"order:\" + str(oid)"));
        }
    }

    @Test
    void sameDefinitionRequestedAgainIsAlreadySent() throws Exception {
        try (ProjectArchiveSession session = open()) {
            Set<String> supplemented = new HashSet<>();
            DefinitionLookupService.Outcome first = DefinitionLookupService.lookup(
                    session, "php", "get_user_by_id", supplemented);
            DefinitionLookupService.Outcome second = DefinitionLookupService.lookup(
                    session, "php", "get_user_by_id", supplemented);

            assertEquals(DefinitionLookupService.Status.FOUND, first.getStatus());
            assertEquals(DefinitionLookupService.Status.ALREADY_SENT, second.getStatus());
            // 去重命中仍带块：轮次沉默会被模型读成「不存在」
            assertEquals(first.getChunk(), second.getChunk());
            assertTrue(supplemented.contains(first.getDedupeKey()));
        }
    }

    @Test
    void absentDefinitionMayBeStatedOnlyWhenTheIndexIsComplete() throws Exception {
        try (ProjectArchiveSession session = open()) {
            DefinitionLookupService.Outcome absent = DefinitionLookupService.lookup(
                    session, "php", "no_such_function_anywhere", null);
            assertEquals(DefinitionLookupService.Status.ABSENT, absent.getStatus());
            assertTrue(absent.isDefinitelyAbsent());
            assertNull(absent.getChunk());

            String notice = DefinitionLookupService.notFoundNotice("no_such_function_anywhere", absent, "");
            assertTrue(notice.contains("无法提供请求方法: no_such_function_anywhere"));
            assertTrue(notice.contains("已按名字检索归档内全部 PHP 源码的函数 / 方法 / 类"));
            assertTrue(notice.contains("可作为排除性证据使用"));
            assertTrue(notice.contains("闭包、魔术方法、运行时生成、嵌套压缩包与外部服务不在检索面内"));

            // Go / Python 各自说明检索面
            DefinitionLookupService.Outcome goAbsent = DefinitionLookupService.lookup(
                    session, "go", "Missing", null);
            assertEquals(DefinitionLookupService.Status.ABSENT, goAbsent.getStatus());
            assertTrue(DefinitionLookupService.notFoundNotice("Missing", goAbsent, "")
                    .contains("全部 Go 源码的函数 / 方法定义"));
            DefinitionLookupService.Outcome pyAbsent = DefinitionLookupService.lookup(
                    session, "python", "missing_fn", null);
            assertTrue(DefinitionLookupService.notFoundNotice("missing_fn", pyAbsent, "")
                    .contains("全部 Python 源码的函数 / 方法定义"));
            // 相近类名候选照旧附加
            assertTrue(DefinitionLookupService.notFoundNotice("missing_fn", pyAbsent, "【相近类名候选】X")
                    .endsWith("【相近类名候选】X"));
        }
    }

    @Test
    void unavailableIndexIsNeverReportedAsAbsent() {
        DefinitionLookupService.Outcome outcome = DefinitionLookupService.lookup(
                null, "php", "get_user_by_id", null);
        assertEquals(DefinitionLookupService.Status.NOT_SEARCHED, outcome.getStatus());
        assertFalse(outcome.isDefinitelyAbsent());

        String notice = DefinitionLookupService.notFoundNotice("get_user_by_id", outcome, "");
        assertTrue(notice.contains("检索面不完整"));
        assertTrue(notice.contains("不能据此认定不存在"));
        assertFalse(notice.contains("排除性证据"));
    }

    @Test
    void javaAndOtherNonScriptHintsAreNotApplicable() throws Exception {
        try (ProjectArchiveSession session = open()) {
            DefinitionLookupService.Outcome java = DefinitionLookupService.lookup(
                    session, "java", "com.example.Foo.bar()V", null);
            assertEquals(DefinitionLookupService.Status.NOT_APPLICABLE, java.getStatus());
            assertFalse(java.isApplicable());
            // 不适用时不接管「找不到」文案：调用方沿用各自原有口径
            assertNull(DefinitionLookupService.notFoundNotice("com.example.Foo.bar()V", java, ""));
            assertNull(DefinitionLookupService.notFoundNotice("x", null, ""));

            // 闭包不是具名定义：不拿 {closure:N} 去查，更不会据此说「不存在」
            DefinitionLookupService.Outcome closure = DefinitionLookupService.lookup(
                    session, "php", "php:app/helpers.php#{closure:5}#5", null);
            assertEquals(DefinitionLookupService.Status.NOT_APPLICABLE, closure.getStatus());
        }
    }

    // ── 花括号判定 ───────────────────────────────────────────────────────────

    @Test
    void declarationOnlyCheckIsLanguageAware() {
        String pythonBody = "def get(pk):\n    return pk\n";
        // Python 按缩进定界：没有花括号也是实现
        assertFalse(DefinitionLookupService.isDeclarationOnly(pythonBody, "python", "orders/tasks.py#get"));
        assertFalse(DefinitionLookupService.isDeclarationOnly(pythonBody, null, "python:orders/tasks.py#get"));
        // 花括号语言：无 { 即声明
        assertTrue(DefinitionLookupService.isDeclarationOnly("public function find($id);", "php", "find"));
        assertTrue(DefinitionLookupService.isDeclarationOnly("void bar();", "java", "com.x.Foo.bar()V"));
        assertFalse(DefinitionLookupService.isDeclarationOnly("void bar() { danger(); }", "java", "com.x.Foo.bar()V"));
        assertFalse(DefinitionLookupService.isDeclarationOnly(null, "java", "x"));
    }

    @Test
    void definitionRef_normalizesDegenerateHintForms() {
        MethodHintResolvers.DefinitionRef ref = MethodHintResolvers.definitionRef("go", "func (s *Store) Get(k string) string");
        assertNotNull(ref);
        assertEquals("Store", ref.owner);
        assertEquals("Get", ref.name);

        ref = MethodHintResolvers.definitionRef("go", "internal/service.Query func(sql string) string");
        assertEquals("internal/service", ref.pkg);
        assertEquals("Query", ref.name);

        ref = MethodHintResolvers.definitionRef("php", "\\App\\Services\\UserService::getUser($id)");
        assertEquals("UserService", ref.owner);
        assertEquals("getUser", ref.name);

        ref = MethodHintResolvers.definitionRef("php", "App\\Services\\UserService");
        assertEquals(MethodHintResolvers.DefinitionRef.Kind.TYPE, ref.kind);
        assertEquals("UserService", ref.name);

        ref = MethodHintResolvers.definitionRef("php", "UserService.getUser");
        assertEquals("UserService", ref.owner);
        assertEquals("getUser", ref.name);

        // self::x 只说明「当前类」，不当作类名限定
        ref = MethodHintResolvers.definitionRef("php", "self::paginate()");
        assertNull(ref.owner);
        assertEquals("paginate", ref.name);

        // Go 逻辑签名里的参数表不会被当成退化写法截断
        ref = MethodHintResolvers.definitionRef(null, "go:internal/service#Query func(string) string");
        assertEquals("Query", ref.name);
        assertEquals("internal/service", ref.pkg);

        // 不带前缀的 python 逻辑形态：文件与名字按 # 拆开
        ref = MethodHintResolvers.definitionRef("python", "users/views.py#OrderService.get");
        assertEquals("users/views.py", ref.file);
        assertEquals("OrderService.get", ref.name);

        // worker 的类限定 logicalId 形态 php:file#Class::method：拆成文件 + 类 + 方法
        //（此前整串当方法名，按名查定义必然落空，被报成「不存在」）
        ref = MethodHintResolvers.definitionRef("php", "php:app/Services/UserService.php#UserService::getUser");
        assertEquals("app/Services/UserService.php", ref.file);
        assertEquals("UserService", ref.owner);
        assertEquals("getUser", ref.name);
        assertTrue(ref.isQualified());

        // 类提示只认显式写出的类：按文件名推出的类不算（同文件里的顶层函数不该被它滤掉）
        ref = MethodHintResolvers.definitionRef("php", "php:app/Services/UserService.php#getUser");
        assertEquals("app/Services/UserService.php", ref.file);
        assertNull(ref.owner);
        assertEquals("getUser", ref.name);

        assertNull(MethodHintResolvers.definitionRef("python", "python:app/views.py#file-scope"));
        assertNull(MethodHintResolvers.definitionRef("java", "com.example.Foo.bar()V"));
        assertNull(MethodHintResolvers.definitionRef("php", "app/helpers.php"));
        assertNull(MethodHintResolvers.definitionRef("php", "   "));
    }

    @Test
    void php_workerClassQualifiedLogicalIdResolvesThatClassAndIsNeverReportedAbsent() throws Exception {
        try (ProjectArchiveSession session = open()) {
            DefinitionLookupService.Outcome outcome = DefinitionLookupService.lookup(
                    session, "php", "php:app/Services/UserService.php#UserService::getUser", null);
            assertEquals(DefinitionLookupService.Status.FOUND, outcome.getStatus());
            assertTrue(outcome.getChunk().contains("from users where id = \" . $id"));
            assertTrue(outcome.getChunk().contains("App\\Services\\UserService::getUser @ app/Services/UserService.php:7"));

            // 文件与类都点名、该类里却没有这个方法：不悄悄换成同文件里别的同名定义，也不下「不存在」结论
            DefinitionLookupService.Outcome wrongClass = DefinitionLookupService.lookup(
                    session, "php", "php:app/Services/UserService.php#Order::getUser", null);
            assertEquals(DefinitionLookupService.Status.CANDIDATES, wrongClass.getStatus());
            assertTrue(wrongClass.getChunk().startsWith("【候选定义】"));

            // 大小写不敏感（PHP 标识符语义）
            DefinitionLookupService.Outcome lowerCase = DefinitionLookupService.lookup(
                    session, "php", "php:app/Services/UserService.php#userservice::GETUSER", null);
            assertEquals(DefinitionLookupService.Status.FOUND, lowerCase.getStatus());
        }
    }
}
