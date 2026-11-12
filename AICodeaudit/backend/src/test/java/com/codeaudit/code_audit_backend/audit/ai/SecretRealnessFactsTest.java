package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-222：秘密真实度事实——纯静态计算+渲染回归（字符串语料直测，
 * 镜像 ConfigHardcodedCredentialDetectorTest 风格）。
 */
class SecretRealnessFactsTest {

    // ── 值形态 ──

    @Test
    void 已知密钥形态_判真实() {
        assertEquals("KNOWN_KEY_SHAPE", SecretRealnessFacts.valueMorphology("AKIAIOSFODNN7QUICKFX"));
        assertEquals("KNOWN_KEY_SHAPE", SecretRealnessFacts.valueMorphology("-----BEGIN RSA PRIVATE KEY-----"));
        assertEquals("KNOWN_KEY_SHAPE", SecretRealnessFacts.valueMorphology("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"));
        assertEquals("KNOWN_KEY_SHAPE", SecretRealnessFacts.valueMorphology("c3VwZXJzZWNyZXRrZXlmb3Jwcm9k"));
    }

    @Test
    void 占位与引用形态_判占位或可覆盖() {
        assertEquals("PLACEHOLDER", SecretRealnessFacts.valueMorphology("example-password-2026"));
        assertEquals("PLACEHOLDER", SecretRealnessFacts.valueMorphology("ChangeMe123!"));
        assertEquals("PLACEHOLDER", SecretRealnessFacts.valueMorphology("your_api_key_here"));
        assertEquals("OVERRIDABLE_DEFAULT", SecretRealnessFacts.valueMorphology("${DB_PASSWORD}"));
        assertEquals("OVERRIDABLE_DEFAULT", SecretRealnessFacts.valueMorphology("${DB_PASSWORD:fallback}"));
        assertEquals("OVERRIDABLE_DEFAULT", SecretRealnessFacts.valueMorphology("ENC(aabbccdd)"));
    }

    @Test
    void 非秘密形态_判非秘密() {
        assertEquals("NON_SECRET_SHAPE", SecretRealnessFacts.valueMorphology("true"));
        assertEquals("NON_SECRET_SHAPE", SecretRealnessFacts.valueMorphology("123456"));
        assertEquals("NON_SECRET_SHAPE", SecretRealnessFacts.valueMorphology("short"));
        assertEquals("NON_SECRET_SHAPE", SecretRealnessFacts.valueMorphology("用户密码错误提示"));
        assertEquals("NON_SECRET_SHAPE", SecretRealnessFacts.valueMorphology("/etc/geoserver/security/users.xml"));
        assertEquals("NON_SECRET_SHAPE", SecretRealnessFacts.valueMorphology("TOP_SECRET_PATH_LABEL"));
    }

    @Test
    void 普通字面量_报长度与熵但不裁决() {
        assertEquals("LITERAL", SecretRealnessFacts.valueMorphology("prod-db-password-2026"));
        assertTrue(SecretRealnessFacts.shannonEntropy("aaaaaaaaaaaaaaaa") < 1.0);
        assertTrue(SecretRealnessFacts.shannonEntropy("aB9xQ2mK7pR4sT6v") > 3.5);
    }

    // ── 键名语义 ──

    @Test
    void 键名语义_公开标识与秘密命名() {
        assertEquals("PUBLIC_IDENTIFIER", SecretRealnessFacts.keySemantics("client_id"));
        assertEquals("PUBLIC_IDENTIFIER", SecretRealnessFacts.keySemantics("OAUTH_ISSUER_URL"));
        assertEquals("PUBLIC_IDENTIFIER", SecretRealnessFacts.keySemantics("publicKey"));
        assertEquals("SECRET_NAMED", SecretRealnessFacts.keySemantics("datasource.password"));
        assertEquals("SECRET_NAMED", SecretRealnessFacts.keySemantics("api_key"));
        assertEquals("SECRET_NAMED", SecretRealnessFacts.keySemantics("DbPassword"));
        assertEquals("UNKNOWN", SecretRealnessFacts.keySemantics("welcomeMessage"));
        assertEquals("UNKNOWN", SecretRealnessFacts.keySemantics(null));
    }

    // ── 行提取（properties / yaml / Go / Java）──

    @Test
    void properties行_提取键值() {
        assertEquals("spring.datasource.password", SecretRealnessFacts.extractKey(
                "spring.datasource.password=Prod#Secret#2026"));
        assertEquals("Prod#Secret#2026", SecretRealnessFacts.extractValue(
                "spring.datasource.password=Prod#Secret#2026"));
    }

    @Test
    void yaml行_提取键值并去引号() {
        assertEquals("password", SecretRealnessFacts.extractKey("  password: \"prod-pwd-2026\""));
        assertEquals("prod-pwd-2026", SecretRealnessFacts.extractValue("  password: \"prod-pwd-2026\""));
    }

    @Test
    void go行_提取变量赋值() {
        assertEquals("dbPassword", SecretRealnessFacts.extractKey("dbPassword := \"prod-db-password-2026\""));
        assertEquals("prod-db-password-2026", SecretRealnessFacts.extractValue(
                "dbPassword := \"prod-db-password-2026\""));
        assertEquals("ApiToken", SecretRealnessFacts.extractKey("ApiToken: \"tok-abcdef123456\""));
    }

    @Test
    void java行_提取常量赋值() {
        assertEquals("SECRET_KEY", SecretRealnessFacts.extractKey(
                "private static final String SECRET_KEY = \"c2VjcmV0LWtleS1mb3ItcHJvZA==\";"));
        assertEquals("c2VjcmV0LWtleS1mb3ItcHJvZA==", SecretRealnessFacts.extractValue(
                "private static final String SECRET_KEY = \"c2VjcmV0LWtleS1mb3ItcHJvZA==\";"));
    }

    // ── 综合形态（负向事实优先）──

    @Test
    void 综合形态_测试路径优先否定() {
        assertEquals(SecretRealnessFacts.Shape.PLACEHOLDER_OR_TEST, SecretRealnessFacts.compositeShape(
                "src/test/java/com/example/FooTest.java", null, "AKIA1234567890ABCDEF"));
    }

    @Test
    void 综合形态_占位值与公开标识() {
        assertEquals(SecretRealnessFacts.Shape.PLACEHOLDER_OR_TEST, SecretRealnessFacts.compositeShape(
                "src/main/resources/application.yml", "password", "changeme123"));
        assertEquals(SecretRealnessFacts.Shape.PUBLIC_OR_NON_SECRET, SecretRealnessFacts.compositeShape(
                "src/main/resources/application.yml", "client_id", "geoserver-oauth-client"));
        assertEquals(SecretRealnessFacts.Shape.PUBLIC_OR_NON_SECRET, SecretRealnessFacts.compositeShape(
                "src/main/resources/application.properties", "welcome", "12345678901"));
    }

    @Test
    void 综合形态_高熵长值与已知密钥判真实() {
        assertEquals(SecretRealnessFacts.Shape.REAL_LOOKING, SecretRealnessFacts.compositeShape(
                "src/main/resources/db.properties", "password", "xK9mQ2pR7sT4vB6nJ3f"));
        assertEquals(SecretRealnessFacts.Shape.REAL_LOOKING, SecretRealnessFacts.compositeShape(
                "src/main/java/Foo.java", "apiKey", "AKIA1234567890ABCDEF"));
        assertEquals(SecretRealnessFacts.Shape.UNKNOWN, SecretRealnessFacts.compositeShape(
                "src/main/resources/app.properties", "flag", null));
    }

    // ── 渲染段 ──

    @Test
    void 渲染段_包含事实与不裁决口径() {
        String facts = SecretRealnessFacts.forFinding(
                "src/main/resources/application.properties", "application.properties",
                3, "spring.datasource.password=xK9mQ2pR7sT4vB6nJ3f");
        assertNotNull(facts);
        assertTrue(facts.contains("秘密真实度"));
        assertTrue(facts.contains("事实不裁决"));
        assertTrue(facts.contains("键名: spring.datasource.password"));
        assertTrue(facts.contains("SECRET_NAMED"));
        assertTrue(facts.contains("香农熵"));
        assertTrue(facts.contains("综合形态: REAL_LOOKING"));
        assertTrue(facts.contains("仍须完成 credential_usage"));
    }

    @Test
    void 渲染段_测试路径与未知值() {
        String facts = SecretRealnessFacts.forFinding(
                "src/test/java/com/example/MockAuthTest.java", "MockAuthTest.java",
                12, "private static final String PASSWORD = \"test-password-123\";");
        assertNotNull(facts);
        assertTrue(facts.contains("TEST_SOURCE"));
        assertTrue(facts.contains("PLACEHOLDER_OR_TEST"));

        // 行不可得（codeLine=null）：仍渲染路径级事实，值形态 UNKNOWN
        String pathOnly = SecretRealnessFacts.forFinding(
                "src/test/java/com/example/MockAuthTest.java", "MockAuthTest.java", -1, null);
        assertNotNull(pathOnly);
        assertTrue(pathOnly.contains("TEST_SOURCE"));
        assertTrue(pathOnly.contains("UNKNOWN"));
    }

    @Test
    void 渲染段_全空输入返回null() {
        assertNull(SecretRealnessFacts.forFinding(null, null, 0, null));
        assertNull(SecretRealnessFacts.forFinding("  ", null, 0, " "));
        assertFalse(SecretRealnessFacts.valueMorphology(null).equals("LITERAL"));
    }
}
