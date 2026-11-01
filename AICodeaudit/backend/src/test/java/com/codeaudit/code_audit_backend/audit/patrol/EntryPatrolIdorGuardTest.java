package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.EntryPatrolAnswerParser;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/**
 * IDOR 守门语义修正回归（第6轮突破）：IDOR 要求 ownership_binding=否（属主绑定缺失），
 * 不再要求 authz_present=否（鉴权不存在）——已登录用户越权访问他人数据 = 鉴权存在 + 属主缺失。
 */
class EntryPatrolIdorGuardTest {

    private static EntryPatrolAnswerParser.Parsed parse(String json) {
        return EntryPatrolAnswerParser.parse(json);
    }

    @Test
    void idorWithAuthzPresentAndOwnershipMissingPassesGuard() {
        // Agent 正确输出：鉴权存在(authz=是) + 属主绑定缺失(ownership=否) → 应通过守门
        EntryPatrolAnswerParser.Parsed parsed = parse(
                "{\"verdict\":\"存在漏洞\",\"vuln_category\":\"IDOR\","
                + "\"authz_present\":\"是\",\"ownership_binding\":\"否\","
                + "\"risk_evidence\":\"Controller→Service→Repository 全链无属主校验，已登录用户可枚举他人资源\"}");
        assertNull(EntryPatrolOrchestrator.evidenceGuard(parsed),
                "IDOR + authz=是 + ownership=否 应通过（第6轮修正后的语义）");
    }

    @Test
    void idorWithOwnershipPresentIsBlocked() {
        // 属主校验存在 → 不应确认为 IDOR
        EntryPatrolAnswerParser.Parsed parsed = parse(
                "{\"verdict\":\"存在漏洞\",\"vuln_category\":\"IDOR\","
                + "\"authz_present\":\"是\",\"ownership_binding\":\"是\","
                + "\"risk_evidence\":\"风险论证文本长度足够超过三十个字符的测试用例\"}");
        assertNotNull(EntryPatrolOrchestrator.evidenceGuard(parsed),
                "IDOR + ownership=是 应被拦截（属主校验存在不是 IDOR）");
    }

    @Test
    void authzBypassStillRequiresAuthzAbsent() {
        // AUTH_BYPASS 保持原逻辑：要求 authz_present=否
        EntryPatrolAnswerParser.Parsed parsed = parse(
                "{\"verdict\":\"存在漏洞\",\"vuln_category\":\"AUTH_BYPASS\","
                + "\"authz_present\":\"是\",\"authz_evidence\":{\"layers\":[\"FILTER\"]},"
                + "\"risk_evidence\":\"鉴权存在但存在绕过路径的风险论证文本\"}");
        assertNotNull(EntryPatrolOrchestrator.evidenceGuard(parsed),
                "AUTH_BYPASS + authz=是 仍应被拦截（保持原有守门纪律）");
    }
}
