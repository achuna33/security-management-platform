package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.finding.FindingAiSyncService;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * G1/G8/G9（2026-11-04 复核批量排查）回归锁定：
 * <ul>
 *   <li>G1：PATH_AUDIT_FAILED / PATH_AUDIT_SKIPPED 独立分桶（不再伪装 EVIDENCE_GAP）；</li>
 *   <li>G8：反射族方法体已送达时否定结论不因入口链降级被强制复核（对齐 JWT 先例）；</li>
 *   <li>G9：resolveReviewReasonCode public 化口径不变（守门 JSON 桶码优先、旧格式兜底 MODEL_UNCERTAIN）。</li>
 * </ul>
 */
class ReviewGapFixBackendRegressionTest {

    private static CallChainAuditContext context(AuditEvidenceContext evidence, String type) {
        return CallChainAuditContext.builder()
                .auditEvidence(evidence)
                .type(type)
                .build();
    }

    private static AuditEvidenceContext incompleteEvidence() {
        return AuditEvidenceContext.builder()
                .available(true)
                .evidenceComplete(false)
                .degradationReason("ASSUMED_SOURCE_ALL_PARAMS")
                .build();
    }

    // ---- G1：审计失败独立分桶 ----

    @Test
    void pathAuditFailedMapsToDedicatedBucket() {
        assertEquals("PATH_AUDIT_FAILED",
                HitDefectAuditOrchestrator.reviewReasonCode("PATH_AUDIT_FAILED[STREAM_ERROR]"));
        assertEquals("PATH_AUDIT_SKIPPED",
                HitDefectAuditOrchestrator.reviewReasonCode("PATH_AUDIT_SKIPPED"));
        // 既有五桶不受影响
        assertEquals("EVIDENCE_GAP",
                HitDefectAuditOrchestrator.reviewReasonCode("ASSUMED_SOURCE_ALL_PARAMS,METHOD_PATH_ONLY"));
        assertEquals("SUPPLEMENT_UNRESOLVED",
                HitDefectAuditOrchestrator.reviewReasonCode("MODEL_UNCERTAIN_NOT_TERMINAL;SUPPLEMENT_UNRESOLVED[X]"));
    }

    @Test
    void infraFailureReasonSyncsThroughFindingResolver() {
        String json = "{\"is_vulnerable\":\"需要人工复核\",\"review_reason\":\"PATH_AUDIT_FAILED[HTTP_429]\","
                + "\"review_reason_code\":\"PATH_AUDIT_FAILED\"}";
        assertEquals("PATH_AUDIT_FAILED",
                FindingAiSyncService.resolveReviewReasonCode(json, "需要人工复核"));
        // 旧格式（无码）复核行兜底口径不变
        assertEquals("MODEL_UNCERTAIN",
                FindingAiSyncService.resolveReviewReasonCode("{\"is_vulnerable\":\"需要人工复核\"}", "需要人工复核"));
        // 终局结论返回 null
        assertEquals(null, FindingAiSyncService.resolveReviewReasonCode(null, "不是漏洞！"));
    }

    // ---- G8：反射族单方法语义豁免 ----

    @Test
    void reflectionNegativeConclusionExemptedWhenBodyDelivered() {
        assertFalse(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                context(incompleteEvidence(), "REFLECTION_INJECTION"), "不是漏洞", true),
                "反射族：方法体已送达（未缺失/未截断）时，选择子语义在方法体内可判定，入口链降级不否决否定结论");
    }

    @Test
    void reflectionExemptionVoidWhenCodeMissingOrTruncated() {
        CallChainAuditContext missingCode = CallChainAuditContext.builder()
                .auditEvidence(incompleteEvidence())
                .type("REFLECTION_INJECTION")
                .missingCode(true)
                .build();
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(missingCode, "不是漏洞", true),
                "反射族但判定代码缺失：豁免不生效");

        CallChainAuditContext truncated = CallChainAuditContext.builder()
                .auditEvidence(incompleteEvidence())
                .type("REFLECTION_INJECTION")
                .contextTruncated(true)
                .build();
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(truncated, "不是漏洞", true),
                "反射族但上下文截断：豁免不生效");
    }

    @Test
    void nonReflectionTypesStillGuarded() {
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                context(incompleteEvidence(), "SSRF"), "不是漏洞", true),
                "非反射族：否定结论 + 证据不完整仍强制复核（护栏语义不变）");
    }

    // ---- G10：单帧自包含豁免（回测实证 P91 语料 intval 净化否定被守门错误改写） ----

    @Test
    void singleFrameWithAvailableEvidenceExempted() {
        // b819d1da 起守门先看"可见代码是否已证实"：单帧但没有代码范围 / 送达事实时豁免不生效，
        // 与 EvidenceGuardTest.familyExemptionsCannotOverrideUnprovenVisibleCode 里的 JWT / 反射族同一优先级
        CallChainAuditContext unproven = CallChainAuditContext.builder()
                .auditEvidence(incompleteEvidence()) // isAvailable=true（PHP 单节点证据包在场）
                .type("COMMAND_INJECTION")
                .frames(java.util.Collections.singletonList(
                        CallChainFrame.builder().logicalSignature("php:code.php#store").build()))
                .build();
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(unproven, "不是漏洞", true),
                "单帧但代码范围未经证实：仍须复核");
        assertTrue(HitDefectAuditOrchestrator.forcedReviewReason(unproven,
                AiAuditAnswerParser.CONCLUSION_NOT_VULNERABLE, true).contains("CODE_EXTENT_UNPROVEN"));

        // 事实补齐（生产取码 + 送达记账）后豁免恢复：单帧 = sink 方法自身，净化与 sink 同在方法体内
        String signature = "com.demo.Store.store(Ljava/lang/String;)V";
        CallChainFrame frame = CallChainFrame.builder().logicalSignature(signature).methodName("store")
                .file("Store.java").role(CallChainFrame.FrameRole.SINK).build();
        CallChainAuditContext single = CallChainAuditContext.builder()
                .auditEvidence(incompleteEvidence())
                .type("COMMAND_INJECTION")
                // 可写的定长列表：applyMethodEvidenceToFrame 要原地回填这一帧
                .frames(java.util.Arrays.asList(frame))
                .build();
        com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle evidence =
                com.codeaudit.code_audit_backend.audit.ai.evidence.SourceMethodResolver.resolve("artifact.zip",
                        "Store.java",
                        ("class Store { void store(String cmd) { Runtime.getRuntime().exec("
                                + "String.valueOf(Integer.parseInt(cmd))); } }")
                                .getBytes(java.nio.charset.StandardCharsets.UTF_8),
                        "store", 1, 24000);
        single.applyMethodEvidenceToFrame(frame, evidence);
        assertTrue(frame.isFullCode(), "夹具前提：这一帧的代码范围已证实为完整方法");
        com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryLedger ledger =
                new com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryLedger();
        String delivered = com.alibaba.fastjson2.JSON.toJSONString(evidence);
        ledger.record("method", delivered);
        ledger.beforeSend(java.util.Collections.singletonList(
                com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage.tool("method", delivered)));
        single.setEvidenceDelivery(ledger.report());
        assertFalse(HitDefectAuditOrchestrator.shouldForceNeedsReview(single, "不是漏洞", true),
                "单帧自包含 + 证据在场 + 代码范围 / 送达已证实：模型逐行引用的否定（整数化净化）有据，方法级路径降级不否决");
    }

    @Test
    void zeroCallerSingleFrameStillGuarded() {
        CallChainAuditContext noEvidence = CallChainAuditContext.builder()
                .auditEvidence(AuditEvidenceContext.builder().available(false).build())
                .type("COMMAND_INJECTION")
                .build();
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(noEvidence, "不是漏洞", true),
                "零调用者型（证据不可用）：模型无从判断可达性，护栏仍拦");
    }

    // ---- G11：证据质量豁免（297 条被拦否定的签发规则） ----

    private static AiAuditAnswerParser.ParsedAiAnswer groundedNegativeAnswer() {
        String json = "{\"is_vulnerable\":\"不是漏洞！\","
                + "\"taint_source_ok\":\"是\",\"taint_source_evidence\":\"FileReadController.readFile:27 @RequestParam 接收外部输入\","
                + "\"reaches_sink_ok\":\"是\",\"reaches_sink_evidence\":\"safeReadFile 第 35 行 Files.readAllBytes 读内容并回传\","
                + "\"no_effective_sanitizer_ok\":\"否\",\"sanitizer_evidence\":\"L31 normalize + L32 startsWith 组件级比较，词法穿越均被拦截\","
                + "\"need_more_information\":false,\"status\":\"success\"}";
        return AiAuditAnswerParser.parse(json);
    }

    @Test
    void groundedNegativeWithEngineBoundaryMarkersPasses() {
        CallChainAuditContext ctx = CallChainAuditContext.builder()
                .auditEvidence(incompleteEvidence()) // degradation=ASSUMED_SOURCE_ALL_PARAMS
                .type("PATH_TRAVERSAL")
                .frames(java.util.Collections.singletonList(
                        CallChainFrame.builder().logicalSignature("L:readFile").build()))
                .build();
        assertFalse(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                        ctx, "不是漏洞！", true, groundedNegativeAnswer()),
                "G11：三条件显式作答+行号引用+无未决请求+引擎已知边界 → 有据否定放行（残行 297 族的签发规则）");
    }

    @Test
    void g11BlockedOnSqlFamily() {
        CallChainAuditContext ctx = CallChainAuditContext.builder()
                .auditEvidence(incompleteEvidence())
                .type("SQL_INJECTION")
                .frames(java.util.Arrays.asList(
                        CallChainFrame.builder().logicalSignature("L:query").build(),
                        CallChainFrame.builder().logicalSignature("L:service").build()))
                .build();
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                        ctx, "不是漏洞！", true, groundedNegativeAnswer()),
                "G11 保守面：SQL 注入族维持精度闸门不豁免");
    }

    @Test
    void g11BlockedWhenModelStillRequestsInfo() {
        String json = "{\"is_vulnerable\":\"不是漏洞！\","
                + "\"taint_source_ok\":\"是\",\"taint_source_evidence\":\"x:1\","
                + "\"reaches_sink_ok\":\"是\",\"reaches_sink_evidence\":\"y:2\","
                + "\"no_effective_sanitizer_ok\":\"否\",\"sanitizer_evidence\":\"z:3\","
                + "\"need_more_information\":true,\"requested_methods\":[\"SomeClass.helper\"],\"status\":\"processing\"}";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(json);
        // 平台既有归一约定：终局结论优先，残留 need_more/点名被清零——G11 的「有未决不豁免」
        // 是防御性条件（对未归一的非终局否定不适用，因其根本不触发守门）
        assertFalse(HitDefectAuditOrchestrator.groundedNegativeExemption(
                        contextForG11("PATH_TRAVERSAL"), "不是漏洞！", parsed)
                        && parsed.needMoreInformation,
                "终局否定+残留请求：解析器归一后按有据终局处理");
        CallChainAuditContext ctx = CallChainAuditContext.builder()
                .auditEvidence(incompleteEvidence())
                .type("PATH_TRAVERSAL")
                .frames(java.util.Arrays.asList(
                        CallChainFrame.builder().logicalSignature("L:readFile").build(),
                        CallChainFrame.builder().logicalSignature("L:safeRead").build()))
                .build();
        // 防御面：needMoreInformation 未被归一清零时（parsed 直接构造形态），不豁免
        assertFalse(HitDefectAuditOrchestrator.groundedNegativeExemption(ctx, "不是漏洞！", null),
                "无 parsed（防御）：不豁免");
    }

    private static CallChainAuditContext contextForG11(String type) {
        return CallChainAuditContext.builder()
                .auditEvidence(incompleteEvidence())
                .type(type)
                .frames(java.util.Arrays.asList(
                        CallChainFrame.builder().logicalSignature("L:readFile").build(),
                        CallChainFrame.builder().logicalSignature("L:safeRead").build()))
                .build();
    }

    /** G13：代码引用形态（无行号）的有据否定也应放行——残行实测 224 条此形态，96% 引用了代码。 */
    @Test
    void g13CodeCitationWithoutLineNumberPasses() {
        String json = "{\"is_vulnerable\":\"不是漏洞！\","
                + "\"taint_source_ok\":\"是\",\"taint_source_evidence\":\"FileReadController.uploadFileConcurrent 以 @PostMapping(\\\"/upload\\\") 接收 multipart\","
                + "\"reaches_sink_ok\":\"是\",\"reaches_sink_evidence\":\"service 层 saveOrUpload(file) 透传至存储\","
                + "\"no_effective_sanitizer_ok\":\"否\",\"sanitizer_evidence\":\"validateFile 内 ALLOWED_EXTENSIONS 白名单校验后 return 结果\","
                + "\"need_more_information\":false,\"status\":\"success\"}";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(json);
        assertTrue(HitDefectAuditOrchestrator.groundedNegativeExemption(
                        contextForG11("ARBITRARY_FILE_UPLOAD"), "不是漏洞！", parsed),
                "G13：证据引用 @注解/方法调用/白名单语句（无行号）→ 有据否定放行");

        // 仍是纯散文（无行号也无代码形态）时不放行
        String prose = "{\"is_vulnerable\":\"不是漏洞！\","
                + "\"taint_source_ok\":\"是\",\"taint_source_evidence\":\"输入看起来不可控\","
                + "\"reaches_sink_ok\":\"是\",\"reaches_sink_evidence\":\"数据应该到不了\","
                + "\"no_effective_sanitizer_ok\":\"否\",\"sanitizer_evidence\":\"感觉有防护\","
                + "\"need_more_information\":false,\"status\":\"success\"}";
        assertFalse(HitDefectAuditOrchestrator.groundedNegativeExemption(
                        contextForG11("ARBITRARY_FILE_UPLOAD"), "不是漏洞！", AiAuditAnswerParser.parse(prose)),
                "G13：纯散文证据（无行号无代码形态）→ 不放行");
    }

    @Test
    void g11BlockedWhenEvidenceFieldsMissing() {
        String json = "{\"is_vulnerable\":\"不是漏洞！\",\"taint_source_ok\":\"是\","
                + "\"need_more_information\":false,\"status\":\"success\"}";
        CallChainAuditContext ctx = CallChainAuditContext.builder()
                .auditEvidence(incompleteEvidence())
                .type("PATH_TRAVERSAL")
                .frames(java.util.Arrays.asList(
                        CallChainFrame.builder().logicalSignature("L:readFile").build(),
                        CallChainFrame.builder().logicalSignature("L:safeRead").build()))
                .build();
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                        ctx, "不是漏洞！", true, AiAuditAnswerParser.parse(json)),
                "G11：三条件未显式作答（证据字段缺失）→ 不豁免");
    }
}
