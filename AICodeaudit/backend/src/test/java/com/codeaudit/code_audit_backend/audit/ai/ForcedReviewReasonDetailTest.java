package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * AVUL-SAST-00015174 契约整改回归：MODEL_UNCERTAIN_NOT_TERMINAL 细分归因
 * （补码链路失败 vs 已取码复审仍中间态），旧三参签名行为保持不变。
 */
class ForcedReviewReasonDetailTest {

    private static final String UNCERTAIN_WITH_METHODS = "{\"is_vulnerable\":\"还不确定～\","
            + "\"status\":\"processing\",\"need_more_information\":true,"
            + "\"requested_methods\":[\"com.example.vuln.service.FileUploadService"
            + ".validateFile(Lorg/springframework/web/multipart/MultipartFile;)V\"]}";

    @Test
    void 旧三参签名_行为不变() {
        assertEquals("MODEL_UNCERTAIN_NOT_TERMINAL",
                HitDefectAuditOrchestrator.forcedReviewReason(null, "还不确定～", false));
        assertEquals("CONCLUSION_UNPARSEABLE",
                HitDefectAuditOrchestrator.forcedReviewReason(null, null, false));
        assertNull(HitDefectAuditOrchestrator.forcedReviewReason(null, "存在漏洞！", false));
    }

    @Test
    void 模型点名方法且未取到码_SUPPLEMENT_UNRESOLVED带首个签名() {
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(UNCERTAIN_WITH_METHODS);
        assertEquals("MODEL_UNCERTAIN_NOT_TERMINAL;SUPPLEMENT_UNRESOLVED["
                        + "com.example.vuln.service.FileUploadService.validateFile"
                        + "(Lorg/springframework/web/multipart/MultipartFile;)V]",
                HitDefectAuditOrchestrator.forcedReviewReason(
                        null, "还不确定～", false, parsed, null));
    }

    @Test
    void lastResort已取码复审仍中间态_SUPPLEMENT_EXHAUSTED() {
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(UNCERTAIN_WITH_METHODS);
        assertEquals("MODEL_UNCERTAIN_NOT_TERMINAL;SUPPLEMENT_EXHAUSTED",
                HitDefectAuditOrchestrator.forcedReviewReason(
                        null, "还不确定～", false, parsed,
                        NativeAgentOutcome.SUPPLEMENT_OUTCOME_EXHAUSTED));
    }

    @Test
    void 未点名方法_维持原值不带后缀() {
        AiAuditAnswerParser.ParsedAiAnswer parsed =
                AiAuditAnswerParser.parse("{\"is_vulnerable\":\"还不确定～\",\"status\":\"processing\"}");
        assertEquals("MODEL_UNCERTAIN_NOT_TERMINAL",
                HitDefectAuditOrchestrator.forcedReviewReason(
                        null, "还不确定～", false, parsed, null));
    }
    // TODO-121 S5c：review_reason_code 分桶口径锁定
    @org.junit.jupiter.api.Test
    void reviewReasonCode_buckets() {
        org.junit.jupiter.api.Assertions.assertEquals("SUPPLEMENT_UNRESOLVED",
                HitDefectAuditOrchestrator.reviewReasonCode(
                        "MODEL_UNCERTAIN_NOT_TERMINAL;SUPPLEMENT_UNRESOLVED[com.foo.Bar]"));
        org.junit.jupiter.api.Assertions.assertEquals("SUPPLEMENT_EXHAUSTED",
                HitDefectAuditOrchestrator.reviewReasonCode(
                        "MODEL_UNCERTAIN_NOT_TERMINAL;SUPPLEMENT_EXHAUSTED"));
        org.junit.jupiter.api.Assertions.assertEquals("MODEL_UNCERTAIN",
                HitDefectAuditOrchestrator.reviewReasonCode("MODEL_UNCERTAIN_NOT_TERMINAL"));
        org.junit.jupiter.api.Assertions.assertEquals("CONCLUSION_UNPARSEABLE",
                HitDefectAuditOrchestrator.reviewReasonCode("CONCLUSION_UNPARSEABLE"));
        org.junit.jupiter.api.Assertions.assertEquals("EVIDENCE_GAP",
                HitDefectAuditOrchestrator.reviewReasonCode("EVIDENCE_INCOMPLETE;RELATED_METHOD_UNRESOLVED"));
        // PoC 一致性守门（批次 #156 路径 7937 整改）：分桶码 POC_MISSING
        org.junit.jupiter.api.Assertions.assertEquals("POC_MISSING",
                HitDefectAuditOrchestrator.reviewReasonCode("CONFIRMED_WITHOUT_POC"));
    }

    // PoC 一致性守门（2026-11 · 批次 #156 路径 7937 整改）：确认终局无可复现利用步骤 → 降级复核
    @Test
    void 确认终局缺PoC_守门降级CONFIRMED_WITHOUT_POC() {
        String markdownNoPoc = "## 污点三条件裁决\n\n三条件全部成立。\n\n## 终局结论\n\n"
                + "**is_vulnerable = 存在漏洞！**\n\n"
                + "- 漏洞类型：HmacSHA1 弱哈希（CWE-327）。\n\n"
                + "## 修复建议\n\n1. 升级为 HmacSHA256。";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(markdownNoPoc);
        org.junit.jupiter.api.Assertions.assertTrue(parsed.hasDefinitiveConclusion());
        org.junit.jupiter.api.Assertions.assertTrue(parsed.isConfirmedWithoutExploitation());
        assertEquals("CONFIRMED_WITHOUT_POC",
                HitDefectAuditOrchestrator.forcedReviewReason(
                        null, parsed.isVulnerable, false, parsed, null));
    }

    @Test
    void 确认终局带PoC_守门不降级() {
        String markdownWithPoc = "## 终局结论\n\n结论：存在漏洞！\n\n"
                + "利用方式：1) GET /files?path=../../etc/passwd 2) 响应含 root:! 即成功\n\n"
                + "## 修复建议\n\n1. 路径白名单。";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(markdownWithPoc);
        org.junit.jupiter.api.Assertions.assertFalse(parsed.isConfirmedWithoutExploitation());
        assertNull(HitDefectAuditOrchestrator.forcedReviewReason(
                null, parsed.isVulnerable, false, parsed, null));
    }

    @Test
    void 旧三参签名_确认终局不带parsed_不触发PoC守门() {
        // 三参签名无 parsed（历史调用方）：PoC 守门只在带 parsed 的口径下生效，行为不变
        assertNull(HitDefectAuditOrchestrator.forcedReviewReason(null, "存在漏洞！", false));
    }

}
