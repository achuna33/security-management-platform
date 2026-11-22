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
        // PoC-入口路由一致性守门（AVUL-SAST-00022004 整改）：分桶码 POC_ROUTE_MISMATCH
        org.junit.jupiter.api.Assertions.assertEquals("POC_ROUTE_MISMATCH",
                HitDefectAuditOrchestrator.reviewReasonCode("CONFIRMED_WITH_POC_ROUTE_MISMATCH"));
    }

    // ── PoC-入口路由一致性守门（AVUL-SAST-00022004 整改）──
    // 00022004 真实形态：代码入口 @PostMapping("/api/resource/file/avatar")，
    // poc_http_request 却打幻觉接口 POST /api/resource/file/upload + scene 参数。

    /** 00022004 的确认终局 JSON：PoC 非空但打幻觉路由。 */
    private static final String AVUL_00022004_ANSWER =
            "{\"is_vulnerable\":\"存在漏洞！\",\"status\":\"success\","
                    + "\"taint_source_ok\":\"是\",\"reaches_sink_ok\":\"是\",\"no_effective_sanitizer_ok\":\"是\","
                    + "\"taint_source_evidence\":\"入口参数\",\"reaches_sink_evidence\":\"文件写入\","
                    + "\"sanitizer_evidence\":\"无净化\",\"propagation_path\":\"a→b\",\"core_risk_file\":\"F.java\","
                    + "\"exploitation_steps\":\"1) 上传恶意文件名经 save 落盘\","
                    + "\"poc_http_request\":\"POST /api/resource/file/upload HTTP/1.1\\nHost: {{host}}\\n"
                    + "Content-Type: multipart/form-data; boundary=----X\\n\\n------X\\n"
                    + "Content-Disposition: form-data; name=\\\"scene\\\"\\n\\n../../../tmp/pwn\\n------X--\","
                    + "\"fix_suggestions\":\"文件名白名单\"}";

    private static CallChainAuditContext avatarRouteContext() {
        return CallChainAuditContext.builder()
                .entryRoutes(java.util.Collections.singletonList(new PocRouteConsistency.RouteFact(
                        "POST", "/api/resource/file/avatar",
                        "src/main/java/com/acme/resource/FileStorageController.java", "avatar")))
                .build();
    }

    @Test
    void 确认终局PoC打幻觉路由_守门降级POC_ROUTE_MISMATCH() {
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(AVUL_00022004_ANSWER);
        org.junit.jupiter.api.Assertions.assertTrue(parsed.hasDefinitiveConclusion());
        org.junit.jupiter.api.Assertions.assertTrue(parsed.pocHttpRequest.contains("/api/resource/file/upload"));
        assertEquals("CONFIRMED_WITH_POC_ROUTE_MISMATCH",
                HitDefectAuditOrchestrator.forcedReviewReason(
                        avatarRouteContext(), parsed.isVulnerable, false, parsed, null));
    }

    @Test
    void 确认终局PoC打真实路由_路由守门不降级() {
        String fixed = AVUL_00022004_ANSWER.replace("/api/resource/file/upload", "/api/resource/file/avatar");
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(fixed);
        assertNull(HitDefectAuditOrchestrator.forcedReviewReason(
                avatarRouteContext(), parsed.isVulnerable, false, parsed, null));
    }

    @Test
    void 权威路由事实缺失_路由守门不裁决() {
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(AVUL_00022004_ANSWER);
        assertNull(HitDefectAuditOrchestrator.forcedReviewReason(
                CallChainAuditContext.builder().build(), parsed.isVulnerable, false, parsed, null),
                "入口清单无匹配入口（非 HTTP/清单缺失）时行为不变");
    }

    @Test
    void 非确认结论_PoC打幻觉路由_不受路由守门约束() {
        String negative = AVUL_00022004_ANSWER.replace("存在漏洞！", "不是漏洞！");
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(negative);
        assertNull(HitDefectAuditOrchestrator.forcedReviewReason(
                avatarRouteContext(), parsed.isVulnerable, false, parsed, null));
    }

    // ── 参数级守门（AVUL-SAST-00022004 整改·参数也要符合代码内容）──

    /** V2 完备参数事实的入口上下文：avatar(@RequestParam MultipartFile file) → 参数集 {file}。 */
    private static CallChainAuditContext avatarParamFactsContext() {
        return CallChainAuditContext.builder()
                .entryRoutes(java.util.Collections.singletonList(new PocRouteConsistency.RouteFact(
                        "POST", "/api/resource/file/avatar",
                        "src/main/java/com/acme/resource/FileStorageController.java", "avatar",
                        new java.util.LinkedHashSet<String>(java.util.Collections.singletonList("file")), true)))
                .build();
    }

    /** 路径正确但参数用幻觉字段的报文（scene）。 */
    private static final String RIGHT_PATH_WRONG_PARAM_ANSWER =
            "{\"is_vulnerable\":\"存在漏洞！\",\"status\":\"success\","
                    + "\"taint_source_ok\":\"是\",\"reaches_sink_ok\":\"是\",\"no_effective_sanitizer_ok\":\"是\","
                    + "\"taint_source_evidence\":\"入口参数\",\"reaches_sink_evidence\":\"文件写入\","
                    + "\"sanitizer_evidence\":\"无净化\",\"propagation_path\":\"a→b\",\"core_risk_file\":\"F.java\","
                    + "\"exploitation_steps\":\"1) 上传恶意文件名经 save 落盘\","
                    + "\"poc_http_request\":\"POST /api/resource/file/avatar HTTP/1.1\\nHost: {{host}}\\n"
                    + "Content-Type: multipart/form-data; boundary=----X\\n\\n------X\\n"
                    + "Content-Disposition: form-data; name=\\\"scene\\\"\\n\\n../../../tmp/pwn\\n------X--\","
                    + "\"fix_suggestions\":\"文件名白名单\"}";

    @Test
    void 确认终局PoC路径对但参数不相交_守门降级POC_PARAM_MISMATCH() {
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(RIGHT_PATH_WRONG_PARAM_ANSWER);
        org.junit.jupiter.api.Assertions.assertTrue(parsed.pocHttpRequest.contains("name=\"scene\""),
                "样本应携带幻觉参数 scene（JSON 解码后）");
        org.junit.jupiter.api.Assertions.assertEquals("POC_PARAM_MISMATCH",
                HitDefectAuditOrchestrator.reviewReasonCode("CONFIRMED_WITH_POC_PARAM_MISMATCH"));
        assertEquals("CONFIRMED_WITH_POC_PARAM_MISMATCH",
                HitDefectAuditOrchestrator.forcedReviewReason(
                        avatarParamFactsContext(), parsed.isVulnerable, false, parsed, null));
    }

    @Test
    void 确认终局PoC路径参数都对_参数守门不降级() {
        String fixed = RIGHT_PATH_WRONG_PARAM_ANSWER
                .replace("name=\\\"scene\\\"", "name=\\\"file\\\"; filename=\\\"../../tmp/pwn\\\"");
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(fixed);
        assertNull(HitDefectAuditOrchestrator.forcedReviewReason(
                avatarParamFactsContext(), parsed.isVulnerable, false, parsed, null));
    }

    @Test
    void 参数事实不完备_参数守门不裁决() {
        // V1 路由事实（无参数集）：路径对、参数错也不降级——防旧清单别名形参被误拦
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(RIGHT_PATH_WRONG_PARAM_ANSWER);
        assertNull(HitDefectAuditOrchestrator.forcedReviewReason(
                avatarRouteContext(), parsed.isVulnerable, false, parsed, null));
    }

    @Test
    void 一号多路径_入口并集_打任一真实入口不降级() {
        // P0 纠偏：两条路径两个入口（avatar + export），ctx.entryRoutes 为并集——
        // POC 打路径 2 的 export 入口（不是首帧的 avatar）不得被误判路由不符
        String exportPoc = "POST /api/resource/file/export HTTP/1.1\\nHost: {{host}}\\n\\n{}";
        String answer = "{\"is_vulnerable\":\"存在漏洞！\",\"status\":\"success\","
                + "\"exploitation_steps\":\"1) 导出接口参数注入\","
                + "\"poc_http_request\":\"" + exportPoc + "\","
                + "\"fix_suggestions\":\"f\"}";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        CallChainAuditContext unionContext = CallChainAuditContext.builder()
                .entryRoutes(java.util.Arrays.asList(
                        new PocRouteConsistency.RouteFact("POST", "/api/resource/file/avatar",
                                "src/AvatarController.java", "avatar"),
                        new PocRouteConsistency.RouteFact("POST", "/api/resource/file/export",
                                "src/ExportController.java", "export")))
                .build();
        assertNull(HitDefectAuditOrchestrator.forcedReviewReason(
                unionContext, parsed.isVulnerable, false, parsed, null),
                "多入口并集口径：打非首帧入口的真实路由不应降级");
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
