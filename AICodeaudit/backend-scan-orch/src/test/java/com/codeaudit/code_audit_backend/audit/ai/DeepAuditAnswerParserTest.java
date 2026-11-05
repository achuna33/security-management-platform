package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 深审答案解析器单测——verdict 前缀硬化（「不可绕过」不得被「绕过」吸收）、
 * trigger_params/bypass_path 结构解析、围栏宽容、坏输入不猜测。
 */
class DeepAuditAnswerParserTest {

    private static final String FULL_JSON = "{"
            + "\"verdict\":\"BYPASS_CONFIRMED\","
            + "\"root_cause\":\"isShareingToken 对库中不存在的 shareToken 落空到末尾 return true，非 /jmreport/view 路径一律放行\","
            + "\"trigger_params\":[{\"name\":\"jmLink\",\"source\":\"query\",\"construction\":\"base64(任意不存在token||任意linkId)\"},"
            + "{\"name\":\"previousPage\",\"source\":\"query\",\"construction\":\"任意非空值\"}],"
            + "\"bypass_path\":[{\"code_ref\":\"org/jeecg/modules/jmreport/config/firewall/interceptor/JimuReportTokenInterceptor.java:100\",\"behavior\":\"previousPage 参数触发 isShareingToken 分支\"},"
            + "{\"code_ref\":\"org/jeecg/modules/jmreport/desreport/service/a/f.java:110\",\"behavior\":\"token 查无记录落空到末尾 return true 放行\"}],"
            + "\"poc_request\":\"GET /jeecg-boot/jmreport/save?previousPage=xxx&jmLink=YWFhfHxiYmI= HTTP/1.1\","
            + "\"evidence_refs\":[{\"kind\":\"code_ref\",\"ref\":\"a/f.java:97-110\",\"quote\":\"return true;\",\"note\":\"落空放行\"}],"
            + "\"fix_suggestions\":\"token 查无记录一律拒绝（fail-closed）\"}";

    @Test
    void parsesFullSchema() {
        DeepAuditAnswerParser.Parsed parsed = DeepAuditAnswerParser.parse(FULL_JSON);
        assertFalse(parsed.isParseFailed());
        assertEquals(DeepAuditAnswerParser.VERDICT_BYPASS_CONFIRMED, parsed.getVerdict());
        assertEquals(2, parsed.getTriggerParams().size());
        assertEquals("jmLink", parsed.getTriggerParams().get(0).getName());
        assertEquals("query", parsed.getTriggerParams().get(0).getSource());
        assertEquals(2, parsed.getBypassPath().size());
        assertTrue(parsed.getPocRequest().contains("jmLink=YWFhfHxiYmI="));
        assertEquals(1, parsed.getEvidenceRefs().size());
    }

    @Test
    void verdictHardeningAbsorbsChineseVariants() {
        assertEquals(DeepAuditAnswerParser.VERDICT_NOT_BYPASSABLE,
                DeepAuditAnswerParser.parse("{\"verdict\":\"不可绕过\"}").getVerdict());
        assertEquals(DeepAuditAnswerParser.VERDICT_NOT_BYPASSABLE,
                DeepAuditAnswerParser.parse("{\"verdict\":\"无法绕过\"}").getVerdict());
        assertEquals(DeepAuditAnswerParser.VERDICT_NEEDS_REVIEW,
                DeepAuditAnswerParser.parse("{\"verdict\":\"需要人工复核\"}").getVerdict());
        assertEquals(DeepAuditAnswerParser.VERDICT_BYPASS_CONFIRMED,
                DeepAuditAnswerParser.parse("{\"verdict\":\"确认绕过\"}").getVerdict());
        // 前缀硬化：BYPASS_CONFIRMED 不得吞掉 BYPASS 前缀的否定形
        assertEquals(DeepAuditAnswerParser.VERDICT_NOT_BYPASSABLE,
                DeepAuditAnswerParser.parse("{\"verdict\":\"NOT_BYPASSABLE\"}").getVerdict());
    }

    @Test
    void toleratesFencedJsonAndNarrative() {
        String fenced = "结论如下：\n```json\n" + FULL_JSON + "\n```\n以上。";
        DeepAuditAnswerParser.Parsed parsed = DeepAuditAnswerParser.parse(fenced);
        assertFalse(parsed.isParseFailed());
        assertEquals(DeepAuditAnswerParser.VERDICT_BYPASS_CONFIRMED, parsed.getVerdict());
    }

    @Test
    void unparseableInputStaysUnresolved() {
        assertTrue(DeepAuditAnswerParser.parse(null).isParseFailed());
        assertTrue(DeepAuditAnswerParser.parse("").isParseFailed());
        assertTrue(DeepAuditAnswerParser.parse("没有 JSON 的叙事回答").isParseFailed());
        assertTrue(DeepAuditAnswerParser.parse("{\"root_cause\":\"缺 verdict\"}").isParseFailed());
        // 未知 verdict 词面不猜测
        assertTrue(DeepAuditAnswerParser.parse("{\"verdict\":\"也许吧\"}").isParseFailed());
    }

    @Test
    void paramSourceNormalization() {
        DeepAuditAnswerParser.Parsed parsed = DeepAuditAnswerParser.parse(
                "{\"verdict\":\"NEEDS_REVIEW\",\"trigger_params\":["
                        + "{\"name\":\"shareToken\",\"source\":\"Query Param\"},"
                        + "{\"name\":\"X-Auth\",\"source\":\"请求头\"}]}");
        assertFalse(parsed.isParseFailed());
        assertEquals("query", parsed.getTriggerParams().get(0).getSource());
        // 未归一词面保留原文（不丢失信息）
        assertEquals("请求头", parsed.getTriggerParams().get(1).getSource());
    }

    @Test
    void nullablePocAndEmptyArrays() {
        DeepAuditAnswerParser.Parsed parsed = DeepAuditAnswerParser.parse(
                "{\"verdict\":\"NOT_BYPASSABLE\",\"root_cause\":\"所有落空分支均默认拒绝\","
                        + "\"poc_request\":null}");
        assertFalse(parsed.isParseFailed());
        assertTrue(parsed.getTriggerParams().isEmpty());
        assertTrue(parsed.getBypassPath().isEmpty());
        assertTrue(parsed.getPocRequest().isEmpty());
    }

    @Test
    void zeroCredentialNormalization() {
        // boolean / 字符串 true / 是 / 1 均归一为 true；缺省与任意其他值按 false（不猜测）
        assertTrue(DeepAuditAnswerParser.parse(
                "{\"verdict\":\"NEEDS_REVIEW\",\"zero_credential\":true}").isZeroCredential());
        assertTrue(DeepAuditAnswerParser.parse(
                "{\"verdict\":\"NEEDS_REVIEW\",\"zero_credential\":\"true\"}").isZeroCredential());
        assertTrue(DeepAuditAnswerParser.parse(
                "{\"verdict\":\"NEEDS_REVIEW\",\"zero_credential\":\"是\"}").isZeroCredential());
        assertTrue(DeepAuditAnswerParser.parse(
                "{\"verdict\":\"NEEDS_REVIEW\",\"zero_credential\":1}").isZeroCredential());
        assertFalse(DeepAuditAnswerParser.parse(
                "{\"verdict\":\"NEEDS_REVIEW\"}").isZeroCredential());
        assertFalse(DeepAuditAnswerParser.parse(
                "{\"verdict\":\"NEEDS_REVIEW\",\"zero_credential\":\"可能\"}").isZeroCredential());
        assertFalse(DeepAuditAnswerParser.parse(FULL_JSON).isZeroCredential());
    }
}
