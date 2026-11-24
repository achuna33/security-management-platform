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

    // ---- TODO-230 / W6：守门字段拆分——身份来源与对象绑定是两个事实 ----

    /**
     * 背景（I13 类）：模型把「身份是否由服务端会话派生」填进了 ownership_binding，
     * 而论证本身已充分说明对象归属未逐对象校验——正确的 IDOR 论证被守门降为复核。
     * 新增 object_binding（对象归属是否逐对象与当前主体校验），IDOR 守门改判该字段；
     * 老答案没有该字段时回退 ownership_binding（向后兼容）。
     */
    @Test
    void objectBindingSplitsIdentitySourceFromObjectOwnership() {
        EntryPatrolAnswerParser.Parsed split = parse(
                "{\"verdict\":\"存在漏洞\",\"vuln_category\":\"IDOR\","
                + "\"authz_present\":\"是\",\"ownership_binding\":\"是\","
                + "\"object_binding\":\"owner_missing\","
                + "\"risk_evidence\":\"好友可见分支调用 existsAnyRelation（任意方向任意关系类型命中即为真），"
                + "已登录用户可读取无有效好友关系的他人动态\"}");
        assertEquals("owner_missing", split.getObjectBinding());
        assertNull(EntryPatrolOrchestrator.evidenceGuard(split),
                "身份由服务端派生（ownership=是）但对象归属未逐对象校验——IDOR 论证应通过守门");

        EntryPatrolAnswerParser.Parsed checked = parse(
                "{\"verdict\":\"存在漏洞\",\"vuln_category\":\"IDOR\","
                + "\"authz_present\":\"是\",\"ownership_binding\":\"否\","
                + "\"object_binding\":\"owner_checked\","
                + "\"risk_evidence\":\"订单详情在服务层按当前登录人比对属主后才返回，风险论证文本长度足够\"}");
        assertEquals("owner_checked", checked.getObjectBinding());
        assertNotNull(EntryPatrolOrchestrator.evidenceGuard(checked),
                "对象归属已逐对象校验 → 即便 ownership=否 也不得确认为 IDOR");

        EntryPatrolAnswerParser.Parsed notApplicable = parse(
                "{\"verdict\":\"存在漏洞\",\"vuln_category\":\"IDOR\",\"object_binding\":\"not_applicable\"}");
        assertEquals("not_applicable", notApplicable.getObjectBinding());

        EntryPatrolAnswerParser.Parsed legacy = parse(
                "{\"verdict\":\"存在漏洞\",\"vuln_category\":\"IDOR\",\"ownership_binding\":\"否\"}");
        assertEquals("", legacy.getObjectBinding(), "老答案无该字段——守门回退 ownership_binding");
    }
}
