package com.codeaudit.code_audit_backend.audit.patrol.coverage;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertTrue;

/** 工作流 C：确定性知识种子的正文构建（纯函数）。 */
class AuthzCoverageSeedContentTest {

    @Test
    void seedContentIncludesCountsAndRegistrations() {
        String content = AuthzCoverageFactsService.seedContent(
                2,
                Arrays.asList(
                        "INTERCEPTOR include=[/api/**] exclude=[/public/**] 源 config/WebConfig.java:57",
                        "WEB_FILTER include=[/*] exclude=[] 源 config/AuthFilter.java:31"),
                42, 100);
        assertTrue(content.contains("鉴权控制注册 2 条"));
        assertTrue(content.contains("事实覆盖入口文件 42/100"));
        assertTrue(content.contains("INTERCEPTOR include=[/api/**]"));
        assertTrue(content.contains("源 config/WebConfig.java:57"));
    }

    @Test
    void seedContentAppendsTotalWhenTruncated() {
        String content = AuthzCoverageFactsService.seedContent(
                7, Collections.singletonList("INTERCEPTOR include=[/api/**] 源 a.java:1"), 5, 9);
        assertTrue(content.contains("等共 7 条"));
    }

    @Test
    void seedContentPassesKnowledgeGuard() {
        // 种子正文必须能通过评价性用语守门（否则 record 会拒收自己的确定性种子）
        String content = AuthzCoverageFactsService.seedContent(
                1, Collections.singletonList("INTERCEPTOR include=[/api/**] exclude=[/public/**] 源 a.java:1"), 3, 4);
        assertTrue(!com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeContentGuard
                .containsEvaluativeLanguage(content));
    }
}
