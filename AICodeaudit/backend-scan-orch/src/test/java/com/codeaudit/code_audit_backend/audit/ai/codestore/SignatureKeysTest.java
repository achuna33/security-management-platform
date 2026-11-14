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

    private static boolean overlap(List<String> a, List<String> b) {
        return a.stream().anyMatch(b::contains);
    }
}
