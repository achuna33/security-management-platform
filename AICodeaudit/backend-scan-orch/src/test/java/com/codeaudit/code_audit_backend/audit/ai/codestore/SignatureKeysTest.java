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
        assertEquals("php", SignatureKeys.languageOfEntry("app/index.php"));
        assertEquals("javascript", SignatureKeys.languageOfEntry("app/main.mjs"));
        assertEquals("other", SignatureKeys.languageOfEntry("config/app.xml"));
        assertFalse("other".equals(SignatureKeys.languageOfEntry("a.JAVA")));
    }
}
