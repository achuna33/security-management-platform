package com.codeaudit.code_audit_backend.audit.patrol;

import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 深审候选口径单测——回流筛选（verdicts/categories 配置解析）决定哪些巡检行进入
 * 第二段；口径与基准结论绑定：confirmed/review × 权限类（AUTH_BYPASS/JWT_AUTH_BYPASS/IDOR）。
 */
class DeepAuditCandidateFilterTest {

    private EntryPatrolDeepAuditService serviceWith(String categories, String verdicts) {
        EntryPatrolDeepAuditService service = new EntryPatrolDeepAuditService(
                null, null, null, null, null, null);
        ReflectionTestUtils.setField(service, "categoriesConfig", categories);
        ReflectionTestUtils.setField(service, "verdictsConfig", verdicts);
        return service;
    }

    @Test
    void defaultRefluxScopeIsAuthzCategoriesAndSuspiciousVerdicts() {
        EntryPatrolDeepAuditService service = serviceWith(
                "AUTH_BYPASS,JWT_AUTH_BYPASS,IDOR", "confirmed,review");
        assertEquals(Arrays.asList("AUTH_BYPASS", "JWT_AUTH_BYPASS", "IDOR"),
                service.configuredCategories());
        assertEquals(Arrays.asList("confirmed", "review"), service.configuredVerdicts());
    }

    @Test
    void configParsingToleratesWhitespaceAndEmptySegments() {
        EntryPatrolDeepAuditService service = serviceWith(
                " AUTH_BYPASS , ,JWT_AUTH_BYPASS ,", "review , confirmed ,");
        List<String> categories = service.configuredCategories();
        assertEquals(2, categories.size());
        assertTrue(categories.contains("AUTH_BYPASS"));
        assertTrue(categories.contains("JWT_AUTH_BYPASS"));
        assertEquals(Arrays.asList("review", "confirmed"), service.configuredVerdicts());
    }

    @Test
    void blankConfigYieldsEmptyScopeNotWildcard() {
        EntryPatrolDeepAuditService service = serviceWith(null, "");
        assertTrue(service.configuredCategories().isEmpty(), "空配置必须是空口径而非全量（宁缺勿滥）");
        assertTrue(service.configuredVerdicts().isEmpty());
    }
}
