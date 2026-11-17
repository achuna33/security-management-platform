package com.codeaudit.code_audit_backend.audit.knowledge;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class KnowledgeContentGuardTest {

    @Test
    void descriptiveContentPasses() {
        assertFalse(KnowledgeContentGuard.containsEvaluativeLanguage(
                "鉴权发生在 AuthInterceptor（INTERCEPTOR 层），覆盖 /api/**，排除 /public/**"));
        assertFalse(KnowledgeContentGuard.containsEvaluativeLanguage(
                "订单金额由 orderPricingDao 于服务端查询"));
    }

    @Test
    void evaluativeContentRejected() {
        assertTrue(KnowledgeContentGuard.containsEvaluativeLanguage("该项目鉴权薄弱"));
        assertTrue(KnowledgeContentGuard.containsEvaluativeLanguage("此处疑似存在越权漏洞"));
        assertTrue(KnowledgeContentGuard.containsEvaluativeLanguage("鉴权体系完备"));
        assertTrue(KnowledgeContentGuard.containsEvaluativeLanguage("存在风险"));
        assertTrue(KnowledgeContentGuard.containsEvaluativeLanguage("建议增加属主校验"));
    }

    @Test
    void evidenceValidation() {
        assertTrue(KnowledgeContentGuard.hasValidEvidence(
                "[{\"file\":\"src/AuthInterceptor.java\",\"line\":57,\"quote\":\"addPathPatterns\"}]"));
        // 空数组 / 缺 file / 非法 JSON 均无效
        assertFalse(KnowledgeContentGuard.hasValidEvidence("[]"));
        assertFalse(KnowledgeContentGuard.hasValidEvidence(
                "[{\"line\":57}]"));
        assertFalse(KnowledgeContentGuard.hasValidEvidence("not-json"));
        assertFalse(KnowledgeContentGuard.hasValidEvidence(null));
        assertFalse(KnowledgeContentGuard.hasValidEvidence(""));
    }
}
