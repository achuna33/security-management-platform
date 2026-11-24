package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-191 PR-C：巡检答案解析器（控制存在性 schema）与编排器证据护栏单测。
 * 解析纪律对齐 AiAuditAnswerParser：前缀硬化（否定优先）、三值归一、JSON 围栏宽容、
 * 失败不猜测。护栏：鉴权族类目强制「控制缺失 + 层级证据」，非鉴权族强制实质信号。
 */
class EntryPatrolAnswerParserTest {

    @Test
    void parsesFullSchemaJson() {
        String answer = "{\"verdict\":\"存在漏洞\",\"vuln_category\":\"AUTH_BYPASS\",\"authz_present\":\"否\","
                + "\"authz_evidence\":{\"layers\":[\"NOT_FOUND\"],\"detail\":\"已检索 SecurityConfig/拦截器/web.xml，均未命中\"},"
                + "\"ownership_binding\":\"未知\",\"client_trust_violation\":\"是\","
                + "\"risk_evidence\":\"入口 /admin/console 无任何鉴权：方法体无校验，类无 @PreAuthorize，"
                + "检索拦截器/过滤器/安全配置零命中，匿名可达管理控制台\","
                + "\"fix_suggestions\":\"加 @PreAuthorize 或拦截器统一保护 /admin/**\"}";
        EntryPatrolAnswerParser.Parsed parsed = EntryPatrolAnswerParser.parse(answer);
        assertFalse(parsed.isParseFailed());
        assertEquals("存在漏洞", parsed.getVerdict());
        assertEquals("AUTH_BYPASS", parsed.getCategory());
        assertEquals("否", parsed.getAuthzPresent());
        assertEquals(Arrays.asList("NOT_FOUND"), parsed.getLayers());
        assertEquals("是", parsed.getClientTrustViolation());
    }

    @Test
    void tolerantOfMarkdownFenceAndNarrative() {
        String answer = "结论如下：\n```json\n{\"verdict\":\"不是漏洞\",\"vuln_category\":\"AUTH_BYPASS\","
                + "\"authz_present\":\"是\",\"authz_evidence\":{\"layers\":[\"METHOD_ANNOTATION\"],\"detail\":\"@PreAuthorize\"}}\n```";
        EntryPatrolAnswerParser.Parsed parsed = EntryPatrolAnswerParser.parse(answer);
        assertFalse(parsed.isParseFailed());
        assertEquals("不是漏洞", parsed.getVerdict());
        assertEquals("是", parsed.getAuthzPresent());
        assertEquals(Arrays.asList("METHOD_ANNOTATION"), parsed.getLayers());
    }

    @Test
    void verdictPrefixHardeningDoesNotAbsorbNegation() {
        assertEquals("不是漏洞", EntryPatrolAnswerParser.parse(
                "{\"verdict\":\"不是漏洞\"}").getVerdict());
        assertEquals("需要人工复核", EntryPatrolAnswerParser.parse(
                "{\"verdict\":\"需人工复核\"}").getVerdict());
        assertEquals("存在漏洞", EntryPatrolAnswerParser.parse(
                "{\"verdict\":\"漏洞\"}").getVerdict());
        assertEquals("存在漏洞", EntryPatrolAnswerParser.parse(
                "{\"verdict\":\"存在漏洞\"}").getVerdict());
        // 无法解析的终局 → parseFailed（不猜测）
        assertTrue(EntryPatrolAnswerParser.parse("{\"verdict\":\"也许吧\"}").isParseFailed());
        assertTrue(EntryPatrolAnswerParser.parse("完全没有 JSON").isParseFailed());
        assertTrue(EntryPatrolAnswerParser.parse((String) null).isParseFailed());
    }

    @Test
    void triValuesAndCategoryNormalize() {
        EntryPatrolAnswerParser.Parsed parsed = EntryPatrolAnswerParser.parse(
                "{\"verdict\":\"需要人工复核\",\"vuln_category\":\"水平越权\",\"authz_present\":\"yes\","
                        + "\"ownership_binding\":\"无\",\"client_trust_violation\":\"TRUE\"}");
        assertEquals("IDOR", parsed.getCategory());
        assertEquals("是", parsed.getAuthzPresent());
        assertEquals("否", parsed.getOwnershipBinding());
        assertEquals("是", parsed.getClientTrustViolation());

        assertEquals("JWT_AUTH_BYPASS", EntryPatrolAnswerParser.parse(
                "{\"verdict\":\"需要人工复核\",\"vuln_category\":\"JWT 鉴权绕过\"}").getCategory());
        assertEquals("WEAK_PASSWORD", EntryPatrolAnswerParser.parse(
                "{\"verdict\":\"需要人工复核\",\"vuln_category\":\"明文密码比较\"}").getCategory());
    }

    // ── PR-H1 §9.2：缺陷构成与证据引用（复合缺陷结构化；旧标量 schema 兼容回退） ──

    @Test
    void parsesDefectComponentsAndEvidenceRefs() {
        String answer = "{\"verdict\":\"存在漏洞\",\"vuln_category\":\"AUTH_BYPASS\",\"authz_present\":\"否\","
                + "\"authz_evidence\":{\"layers\":[\"FILTER\"],\"detail\":\"仅头存在性\"},"
                + "\"ownership_binding\":\"未知\",\"client_trust_violation\":\"是\","
                + "\"risk_evidence\":\"双缺陷叠加构成认证绕过\","
                + "\"defect_components\":["
                + "{\"title\":\"缺失 return 穿透\",\"code_ref\":\"middleware/echoauth.go:11\",\"why\":\"空令牌分支未中断执行流\"},"
                + "{\"title\":\"仅头存在性\",\"code_ref\":\"middleware/echoauth.go:10\",\"why\":\"任意非空头即伪造认证\"}],"
                + "\"evidence_refs\":["
                + "{\"kind\":\"code_ref\",\"ref\":\"middleware/echoauth.go:10\",\"quote\":\"Header.Get(\\\"X-Auth-Token\\\") == \\\"\\\"\",\"note\":\"存在性检查\"},"
                + "{\"kind\":\"contrast_ref\",\"ref\":\"middleware/netauth_strict.go\",\"quote\":\"hmac.Valid\",\"note\":\"对照组签名校验\"},"
                + "{\"kind\":\"检索式\",\"ref\":\"SecurityConfig|jwt\",\"quote\":\"0 命中\",\"note\":\"无统一配置\"}],"
                + "\"fix_suggestions\":\"验签后放行\"}";
        EntryPatrolAnswerParser.Parsed parsed = EntryPatrolAnswerParser.parse(answer);
        assertFalse(parsed.isParseFailed());
        assertEquals(2, parsed.getComponents().size());
        assertEquals("缺失 return 穿透", parsed.getComponents().get(0).getTitle());
        assertEquals("middleware/echoauth.go:11", parsed.getComponents().get(0).getCodeRef());
        assertEquals(3, parsed.getEvidenceRefs().size());
        assertEquals("code_ref", parsed.getEvidenceRefs().get(0).getKind());
        assertEquals("contrast_ref", parsed.getEvidenceRefs().get(1).getKind());
        // 未知类型归一 code_ref（不猜测、不丢弃）
        assertEquals("code_ref", parsed.getEvidenceRefs().get(2).getKind());
    }

    @Test
    void legacyScalarSchemaParsesWithEmptyComponentsAndRefs() {
        // 旧答案（无 defect_components/evidence_refs 字段）——空列表回退，不 parseFailed
        EntryPatrolAnswerParser.Parsed parsed = EntryPatrolAnswerParser.parse(
                "{\"verdict\":\"不是漏洞\",\"vuln_category\":\"AUTH_BYPASS\","
                        + "\"authz_evidence\":{\"layers\":[\"INTERCEPTOR\"],\"detail\":\"拦截器覆盖\"}}");
        assertFalse(parsed.isParseFailed());
        assertTrue(parsed.getComponents().isEmpty());
        assertTrue(parsed.getEvidenceRefs().isEmpty());
    }

    @Test
    void malformedComponentsArrayIsTolerated() {
        // 数组内非对象项宽容跳过；title/code_ref/why 全空项跳过
        EntryPatrolAnswerParser.Parsed parsed = EntryPatrolAnswerParser.parse(
                "{\"verdict\":\"需要人工复核\",\"defect_components\":[\"字符串项\",null,{}],"
                        + "\"evidence_refs\":[]}");
        assertFalse(parsed.isParseFailed());
        assertTrue(parsed.getComponents().isEmpty());
    }

    /**
     * TODO-228 / W4-1：截断 JSON 的有限修复——输出被截在字符串中间时补齐引号与花括号，
     * 能解析则标记 truncated（场景侧据此转复核，不得据此确认）；修复不成立或无 JSON 仍判解析失败。
     */
    @Test
    void truncatedJsonIsRepairedAndFlagged() {
        String truncated = "```json\n{\"verdict\":\"存在漏洞\",\"vuln_category\":\"IDOR\","
                + "\"authz_present\":\"是\",\"authz_evidence\":{\"layers\":[\"INTERCEPTOR\"],"
                + "\"detail\":\"登录拦截器覆盖\"},\"ownership_binding\":\"否\","
                + "\"client_trust_violation\":\"否\",\"risk_evidence\":\"订单详情按 id 直取，未比对属主";

        EntryPatrolAnswerParser.Parsed parsed = EntryPatrolAnswerParser.parse(truncated);

        assertFalse(parsed.isParseFailed());
        assertTrue(parsed.isTruncated(), "修复成功的结论必须带截断标记");
        assertEquals("存在漏洞", parsed.getVerdict());
        assertEquals("IDOR", parsed.getCategory());
        assertEquals("否", parsed.getOwnershipBinding());
    }

    @Test
    void repairDoesNotInventAConclusionFromUnrepairableText() {
        assertTrue(EntryPatrolAnswerParser.parse("没有 JSON 的叙述体").isParseFailed());
        assertTrue(EntryPatrolAnswerParser.parse("{ 这不是 JSON").isParseFailed(), "补齐后仍不合法——不猜测");
        EntryPatrolAnswerParser.Parsed danglingKey = EntryPatrolAnswerParser.parse(
                "{\"verdict\":\"存在漏洞\",\"risk_evidence\":");
        assertFalse(danglingKey.isParseFailed());
        assertTrue(danglingKey.isTruncated(), "截断在键值对之间：剥掉悬空键后可解析，但同样带截断标记");
        EntryPatrolAnswerParser.Parsed whole = EntryPatrolAnswerParser.parse("{\"verdict\":\"不是漏洞\"}");
        assertFalse(whole.isParseFailed());
        assertFalse(whole.isTruncated(), "完整 JSON 不带截断标记");
    }
}
