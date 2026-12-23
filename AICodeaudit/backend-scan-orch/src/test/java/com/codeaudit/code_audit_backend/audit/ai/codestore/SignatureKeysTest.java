package com.codeaudit.code_audit_backend.audit.ai.codestore;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Go 签名键契约矩阵(docs/supplement-code-store-design.md §4.4):
 * goIndexKeys 与 goLookupKeys 形态镜像,任意合法 hint 至少命中一条导入键。
 */
class SignatureKeysTest {

    @Test
    void indexKeys_methodWithReceiver() {
        List<String> keys = SignatureKeys.goIndexKeys(
                "github.com/x/y/internal/service", "UserService", "Query");
        assertEquals("go:github.com/x/y/internal/service#UserService.Query", keys.get(0));
        assertEquals("go:service#UserService.Query", keys.get(1));
        assertEquals("UserService.Query", keys.get(2));
        assertEquals("Query", keys.get(3));
        assertEquals(4, keys.size());
    }

    @Test
    void indexKeys_packageLevelFunction() {
        List<String> keys = SignatureKeys.goIndexKeys("github.com/x/y/util", "", "DoWork");
        assertEquals("go:github.com/x/y/util#DoWork", keys.get(0));
        assertEquals("go:util#DoWork", keys.get(1));
        // 裸名也入库,供裸名点名命中;同名歧义由查询层聚合候选拒猜
        assertEquals("DoWork", keys.get(2));
        assertEquals(3, keys.size());
    }

    @Test
    void lookupKeys_fullLogicalIdWithSignature() {
        List<String> keys = SignatureKeys.goLookupKeys(
                "go:github.com/x/y/internal/service#UserService.Query func(string) (*Rows, error)");
        assertEquals("go:github.com/x/y/internal/service#UserService.Query", keys.get(0));
        assertTrue(keys.contains("go:service#UserService.Query"));
        assertTrue(keys.contains("UserService.Query"));
        assertTrue(keys.contains("Query"));
    }

    @Test
    void lookupKeys_stripsLineSuffix() {
        List<String> keys = SignatureKeys.goLookupKeys("go:github.com/x/y#Svc.Handle@L42");
        assertEquals("go:github.com/x/y#Svc.Handle", keys.get(0));
    }

    @Test
    void lookupKeys_pointerReceiverNormalizedForm() {
        // GoMethodHintResolver 会把 (*T).M 归一为 T.M;查询侧收到归一形态
        List<String> keys = SignatureKeys.goLookupKeys("go:github.com/x/y#T.M");
        assertEquals("go:github.com/x/y#T.M", keys.get(0));
        assertTrue(keys.contains("T.M"));
        assertTrue(keys.contains("M"));
    }

    @Test
    void lookupKeys_shortDottedForm() {
        List<String> keys = SignatureKeys.goLookupKeys("pkg.UserService.Query");
        assertTrue(keys.contains("pkg.UserService.Query"));
        assertTrue(keys.contains("UserService.Query"));
        assertTrue(keys.contains("Query"));
    }

    @Test
    void roundTrip_everyIndexKeyReachableByCorrespondingLookup() {
        String pkg = "github.com/org/proj/internal/db";
        for (String hint : new String[] {
                "go:" + pkg + "#Repo.Save func(int) error",
                "go:db#Repo.Save",
                "Repo.Save",
                "Save",
        }) {
            List<String> lookup = SignatureKeys.goLookupKeys(hint);
            List<String> index = SignatureKeys.goIndexKeys(pkg, "Repo", "Save");
            boolean hit = false;
            for (String key : lookup) {
                if (index.contains(key)) {
                    hit = true;
                    break;
                }
            }
            assertTrue(hit, "hint 未命中导入键: " + hint + " lookup=" + lookup);
        }
    }

    @Test
    void sha256Hex_stableLowerCase() {
        String hash = SignatureKeys.sha256Hex("go:test#A.B");
        assertNotNull(hash);
        assertEquals(64, hash.length());
        assertEquals(hash, SignatureKeys.sha256Hex("go:test#A.B"));
        assertEquals(hash.toLowerCase(), hash);
    }

    @Test
    void languageOfEntry_matrix() {
        assertEquals("java", SignatureKeys.languageOfEntry("src/A.java"));
        assertEquals("java", SignatureKeys.languageOfEntry("lib/Boot.class"));
        assertEquals("go", SignatureKeys.languageOfEntry("svc/handler.go"));
        assertEquals("csharp", SignatureKeys.languageOfEntry("src/SSCMS.Web/Controllers/HomeController.cs"));
        assertEquals("php", SignatureKeys.languageOfEntry("app/index.php"));
        assertEquals("javascript", SignatureKeys.languageOfEntry("app/main.mjs"));
        assertEquals("other", SignatureKeys.languageOfEntry("config/app.xml"));
        assertFalse("other".equals(SignatureKeys.languageOfEntry("a.JAVA")));
    }

    // ───────────── 2026-11-14 sitecms 车次：C# 键族（index/lookup 形态镜像） ─────────────

    @Test
    void csharpIndexKeys_canonicalAlignsWithWorkerLogicalId() {
        List<String> keys = SignatureKeys.csharpIndexKeys(
                "src/SSCMS.Web/Controllers/Admin/Cms/Channels/ChannelsController.Update.cs",
                "ChannelsController", "Update");
        // canonical 与 C# worker logicalId（csharp:<路径>#<Type>.<Method>）权威形态一致
        assertEquals("csharp:src/SSCMS.Web/Controllers/Admin/Cms/Channels/ChannelsController.Update.cs"
                + "#ChannelsController.Update", keys.get(0));
        assertEquals("csharp:ChannelsController.Update", keys.get(1));
        assertEquals("ChannelsController.Update", keys.get(2));
        assertEquals("Update", keys.get(3));
        assertEquals(4, keys.size());
    }

    @Test
    void csharpLookupKeys_fullFrameSignatureHitsCanonical() {
        List<String> keys = SignatureKeys.csharpLookupKeys(
                "csharp:src/A/B.cs#SitesTablesController.RemoveCache");
        assertEquals("csharp:src/A/B.cs#SitesTablesController.RemoveCache", keys.get(0));
        assertTrue(keys.contains("csharp:SitesTablesController.RemoveCache"));
        assertTrue(keys.contains("SitesTablesController.RemoveCache"));
        assertTrue(keys.contains("RemoveCache"));
    }

    @Test
    void csharpLookupKeys_stripsParamsAndLineSuffix() {
        List<String> keys = SignatureKeys.csharpLookupKeys(
                "csharp:src/A/B.cs#ChannelsController.Update(string, UpdateRequest)@L23");
        assertEquals("csharp:src/A/B.cs#ChannelsController.Update", keys.get(0),
                "参数段与 @L 行号后缀应剥离");
        assertTrue(keys.contains("ChannelsController.Update"));
    }

    @Test
    void csharpLookupKeys_bareTypeMethodForm() {
        List<String> keys = SignatureKeys.csharpLookupKeys("ChannelsController.Update");
        assertTrue(keys.contains("ChannelsController.Update"));
        assertTrue(keys.contains("Update"));
        // 命名空间形态 Ns.Type.Method → Type.Method 兜底
        List<String> nsForm = SignatureKeys.csharpLookupKeys("SSCMS.Web.ChannelsController.Update");
        assertTrue(nsForm.contains("ChannelsController.Update"));
    }

    @Test
    void csharpIndexLookupMirror_anyWorkerFormHitsIndex() {
        // 镜像断言：worker 帧签名原样、参数+行号形态、裸 Type.Method 形态
        // 三种 hint 至少命中 import 键集的一条
        List<String> index = SignatureKeys.csharpIndexKeys("src/X/Y.cs", "FooController", "Bar");
        assertTrue(overlap(index, SignatureKeys.csharpLookupKeys("csharp:src/X/Y.cs#FooController.Bar")));
        assertTrue(overlap(index, SignatureKeys.csharpLookupKeys("csharp:src/X/Y.cs#FooController.Bar(int)@L7")));
        assertTrue(overlap(index, SignatureKeys.csharpLookupKeys("FooController.Bar")));
    }

    // ── PHP / Python 键族 ─────────────────────────────────────────────────────

    @Test
    void phpIndexKeys_canonicalAlignsWithWorkerLogicalId() {
        List<String> keys = SignatureKeys.phpIndexKeys(
                "app/Http/Controllers/UserController.php", "UserController", "show", 20);
        // canonical 与 PHP worker logicalId（php:<路径>#<方法名>）权威形态一致
        assertEquals("php:app/Http/Controllers/UserController.php#show", keys.get(0));
        assertTrue(keys.contains("php:app/Http/Controllers/UserController.php#show#20"));
        // worker 的类限定量态 php:<路径>#<类>::<方法名>
        assertTrue(keys.contains("php:app/Http/Controllers/UserController.php#UserController::show"));
        assertTrue(keys.contains("php:app/Http/Controllers/UserController.php#UserController::show#20"));
        assertEquals(4, keys.size());
        // 顶层函数没有类限定量态
        List<String> function = SignatureKeys.phpIndexKeys("app/helpers.php", null, "get_user_by_id", 5);
        assertEquals(java.util.Arrays.asList("php:app/helpers.php#get_user_by_id",
                "php:app/helpers.php#get_user_by_id#5"), function);
        assertTrue(SignatureKeys.phpIndexKeys("", "Foo", "bar", 1).isEmpty());
    }

    @Test
    void phpLookupKeys_workerFormsLineSegmentAndUnprefixedPath() {
        // worker 的两种 logicalId 形态原样命中
        assertEquals(java.util.Collections.singletonList("php:app/Services/Order.php#total"),
                SignatureKeys.phpLookupKeys("php:app/Services/Order.php#total"));
        assertEquals(java.util.Collections.singletonList("php:app/Services/Order.php#Order::total"),
                SignatureKeys.phpLookupKeys("php:app/Services/Order.php#Order::total"));
        // 带行号段：行键在前，无行键兜底；@L 后缀同样剥离
        assertEquals(java.util.Arrays.asList("php:app/Services/Order.php#total#31",
                "php:app/Services/Order.php#total"),
                SignatureKeys.phpLookupKeys("php:app/Services/Order.php#total#31"));
        assertEquals(java.util.Collections.singletonList("php:app/Services/Order.php#total"),
                SignatureKeys.phpLookupKeys("php:app/Services/Order.php#total@L31"));
        // 无前缀的 file.php#method 形态
        assertEquals(java.util.Collections.singletonList("php:app/helpers.php#get_user_by_id"),
                SignatureKeys.phpLookupKeys("app/helpers.php#get_user_by_id"));
        // 裸名、纯文件路径不是方法块键（走帧解析 / 归档回退）
        assertTrue(SignatureKeys.phpLookupKeys("total").isEmpty());
        assertTrue(SignatureKeys.phpLookupKeys("Order::total").isEmpty());
        assertTrue(SignatureKeys.phpLookupKeys("app/Services/Order.php").isEmpty());
    }

    @Test
    void pythonIndexKeys_canonicalAlignsWithWorkerLogicalId() {
        List<String> keys = SignatureKeys.pythonIndexKeys("users/views.py", "UserService.query");
        // canonical 与 Python worker logicalId（python:<路径>#<限定名>）一致；末段名为 variant
        assertEquals(java.util.Arrays.asList("python:users/views.py#UserService.query",
                "python:users/views.py#query"), keys);
        assertEquals(java.util.Collections.singletonList("python:app/helpers.py#load_user"),
                SignatureKeys.pythonIndexKeys("app/helpers.py", "load_user"));
    }

    @Test
    void pythonLookupKeys_workerFormsAndLineSuffixes() {
        assertEquals(java.util.Arrays.asList("python:users/views.py#UserService.query",
                "python:users/views.py#query"),
                SignatureKeys.pythonLookupKeys("python:users/views.py#UserService.query"));
        // 行号段 / @L 后缀剥离（Python logicalId 不带行号，但 hint 可带）
        assertEquals(java.util.Arrays.asList("python:users/views.py#UserService.query",
                "python:users/views.py#query"),
                SignatureKeys.pythonLookupKeys("python:users/views.py#UserService.query#44"));
        assertEquals(java.util.Arrays.asList("python:users/views.py#UserService.query",
                "python:users/views.py#query"),
                SignatureKeys.pythonLookupKeys("python:users/views.py#UserService.query@L44"));
        assertEquals(java.util.Collections.singletonList("python:app/helpers.py#load_user"),
                SignatureKeys.pythonLookupKeys("app/helpers.py#load_user"));
        assertTrue(SignatureKeys.pythonLookupKeys("UserService.query").isEmpty());
        assertTrue(SignatureKeys.pythonLookupKeys("users/views.py").isEmpty());
    }

    @Test
    void scriptIndexLookupMirror_workerFormsHitImportedKeys() {
        // 镜像断言：worker 的每种 logicalId 形态至少命中该声明导入键集的一条
        List<String> phpMethod = SignatureKeys.phpIndexKeys("a/b.php", "Foo", "bar", 10);
        assertTrue(overlap(phpMethod, SignatureKeys.phpLookupKeys("php:a/b.php#Foo::bar")));
        assertTrue(overlap(phpMethod, SignatureKeys.phpLookupKeys("php:a/b.php#bar")));
        List<String> pyMethod = SignatureKeys.pythonIndexKeys("a/b.py", "Foo.bar");
        assertTrue(overlap(pyMethod, SignatureKeys.pythonLookupKeys("python:a/b.py#Foo.bar")));
        assertTrue(overlap(pyMethod, SignatureKeys.pythonLookupKeys("python:a/b.py#bar")));
        // 不同声明的键集互不相交（同名方法在两个类里：类限定形态不会串到另一个类）
        List<String> other = SignatureKeys.phpIndexKeys("a/b.php", "Baz", "bar", 40);
        assertTrue(!overlap(java.util.Collections.singletonList("php:a/b.php#Foo::bar"), other));
    }

    private static boolean overlap(List<String> a, List<String> b) {
        return a.stream().anyMatch(b::contains);
    }
}
