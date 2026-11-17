package com.codeaudit.code_audit_backend.audit.ai.rag;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RagTextTokenizerTest {

    @Test
    void splitsCamelCase() {
        assertEquals(Arrays.asList("get", "user", "by", "id"), RagTextTokenizer.tokenize("getUserById"));
    }

    @Test
    void splitsUpperAcronymBoundary() {
        assertEquals(Arrays.asList("http", "server"), RagTextTokenizer.tokenize("HTTPServer"));
        assertEquals(Arrays.asList("parse", "jwt", "token"), RagTextTokenizer.tokenize("parseJWTToken"));
    }

    @Test
    void splitsSnakeAndKebab() {
        assertEquals(Arrays.asList("user", "id"), RagTextTokenizer.tokenize("user_id"));
        assertEquals(Arrays.asList("auth", "check"), RagTextTokenizer.tokenize("auth-check"));
    }

    @Test
    void digitsStayAttached() {
        assertEquals(Arrays.asList("sha256", "md5"), RagTextTokenizer.tokenize("sha256 md5"));
    }

    @Test
    void cjkRunsBecomeBigrams() {
        // 「鉴权在哪里做的」= 鉴/权/在/哪/里/做/的 7 字连续段 → 6 个 bigram
        List<String> tokens = RagTextTokenizer.tokenize("鉴权在哪里做的");
        assertEquals(Arrays.asList("鉴权", "权在", "在哪", "哪里", "里做", "做的"), tokens);
    }

    @Test
    void cjkSingleCharDropped() {
        assertTrue(RagTextTokenizer.tokenize("权").isEmpty());
    }

    @Test
    void mixedCjkAndAsciiSeparate() {
        Set<String> tokens = RagTextTokenizer.uniqueTokens("越权访问 OrderController");
        assertTrue(tokens.contains("越权"));
        assertTrue(tokens.contains("权访"));
        assertTrue(tokens.contains("order"));
        assertTrue(tokens.contains("controller"));
        assertFalse(tokens.contains("越权访问"));
    }

    @Test
    void shortTokensDropped() {
        assertTrue(RagTextTokenizer.tokenize("a b x").isEmpty());
    }

    @Test
    void synonymExpansionAddsEnglishTokens() {
        String query = "鉴权在哪里做的 拦截器";
        Set<String> tokens = RagTextTokenizer.uniqueTokens(query);
        Set<String> extras = SecurityTermSynonyms.expand(query, tokens);
        assertTrue(extras.contains("auth"));
        assertTrue(extras.contains("interceptor"));
    }

    @Test
    void synonymExpansionReturnsOnlyNewTokens() {
        String query = "查询订单 query";
        Set<String> tokens = RagTextTokenizer.uniqueTokens(query);
        Set<String> extras = SecurityTermSynonyms.expand(query, tokens);
        // "query" 已在原 token 集中，扩展不得重复返回；中文原词不进扩展集
        assertFalse(extras.contains("query"));
        assertFalse(extras.contains("查询"));
    }

    @Test
    void synonymExpansionOnEnglishOnlyQueryIsEmpty() {
        String query = "interceptor registration";
        Set<String> tokens = RagTextTokenizer.uniqueTokens(query);
        assertTrue(SecurityTermSynonyms.expand(query, tokens).isEmpty());
    }
}
