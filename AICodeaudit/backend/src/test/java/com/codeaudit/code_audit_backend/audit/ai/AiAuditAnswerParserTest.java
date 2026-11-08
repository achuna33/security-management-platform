package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AiAuditAnswerParserTest {

    @Test
    void parseExtractsIsVulnerableFromCleanJson() {
        String answer = "{\"is_vulnerable\":\"存在漏洞！\",\"status\":\"success\",\"method\":\"\"}";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertEquals("存在漏洞！", parsed.isVulnerable);
        assertEquals("success", parsed.status);
        assertFalse(parsed.needsMoreCode());
        assertFalse(parsed.hasStructuredConclusion());
    }

    @Test
    void parseStripsThinkTagsAndExtractsConclusion() {
        String answer = "<think>reasoning here</think>\n"
                + "```json\n"
                + "{\n"
                + "  \"is_vulnerable\": \"不是漏洞！\",\n"
                + "  \"status\": \"success\",\n"
                + "  \"method\": \"\"\n"
                + "}\n"
                + "```";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertEquals("不是漏洞！", parsed.isVulnerable);
        assertTrue(parsed.cleanAnswer.contains("is_vulnerable"));
        assertFalse(parsed.cleanAnswer.contains("reasoning here"));
    }

    @Test
    void parseFallsBackWhenJsonHasTrailingNoise() {
        String answer = "{\n"
                + "\"is_vulnerable\": \"还不确定～\",\n"
                + "\"status\": \"success\",\n"
                + "\"method\": \"\"\n"
                + "}\n"
                + "以上为审计结论。";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertEquals("还不确定～", parsed.isVulnerable);
        assertEquals("success", parsed.status);
    }

    @Test
    void parseSupportsRedactedThinkingTags() {
        String answer = "<redacted_thinking>hidden</redacted_thinking>"
                + "{\"is_vulnerable\":\"存在漏洞！\",\"status\":\"success\",\"method\":\"\"}";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertEquals("存在漏洞！", parsed.isVulnerable);
        assertNotNull(parsed.cleanAnswer);
        assertFalse(parsed.cleanAnswer.contains("hidden"));
    }

    @Test
    void parseSupportsStructuredTextFallback() {
        String answer = "is_vulnerable: 存在漏洞！\n"
                + "propagation_path: api.py -> service.py -> sink.java:32\n"
                + "core_risk_file: src/main/java/com/example/Vuln.java\n"
                + "call_stack_details: 入口参数未校验\n"
                + "fix_suggestions: 增加白名单校验\n"
                + "status: success\n"
                + "method: \n";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertEquals("存在漏洞！", parsed.isVulnerable);
        assertEquals("api.py -> service.py -> sink.java:32", parsed.propagationPath);
        assertEquals("src/main/java/com/example/Vuln.java", parsed.coreRiskFile);
        assertEquals("入口参数未校验", parsed.callStackDetails);
        assertEquals("增加白名单校验", parsed.fixSuggestions);
        assertEquals("success", parsed.status);
        assertFalse(parsed.needsMoreCode());
    }

    @Test
    void parseSupportsStructuredTextProcessingState() {
        String answer = "is_vulnerable: 还不确定～\n"
                + "status: processing\n"
                + "method: com.example.VulnController#doPost(java.lang.String)\n";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertEquals("还不确定～", parsed.isVulnerable);
        assertEquals("processing", parsed.status);
        assertEquals("com.example.VulnController#doPost(java.lang.String)", parsed.method);
        assertTrue(parsed.needsMoreCode());
        assertTrue(parsed.shouldContinueSegmented());
        assertFalse(parsed.hasFinalConclusion());
    }

    @Test
    void parseSupportsExplicitMultipleMethodInformationRequest() {
        String answer = "{\"is_vulnerable\":\"还不确定～\",\"status\":\"processing\","
                + "\"need_more_information\":true,"
                + "\"information_request_reason\":\"需要确认 helper 是否覆盖输入\","
                + "\"requested_methods\":[\"a.A.helper(Ljava/lang/String;)Ljava/lang/String;\","
                + "\"a.A.normalize(Ljava/lang/String;)Ljava/lang/String;\"]}";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertTrue(parsed.needsMoreInformation());
        assertTrue(parsed.needsMoreCode());
        assertEquals(2, parsed.requestedMethods.size());
        assertEquals("需要确认 helper 是否覆盖输入", parsed.informationRequestReason);
    }

    @Test
    void parseKeepsLegacyMethodRequestCompatible() {
        String answer = "{\"is_vulnerable\":\"还不确定～\",\"status\":\"processing\","
                + "\"method\":\"a.A.helper(Ljava/lang/String;)Ljava/lang/String;\"}";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertTrue(parsed.needsMoreInformation());
        assertEquals(1, parsed.requestedMethods.size());
        assertEquals(parsed.method, parsed.requestedMethods.get(0));
    }

    @Test
    void parseRecoversInformationRequestWhenWorkflowControlTextDuplicatesJson() {
        String json = "{\"is_vulnerable\":\"还不确定～\",\"status\":\"processing\","
                + "\"need_more_information\":true,"
                + "\"requested_methods\":[\"org.owasp.Benchmark$Test.doSomething("
                + "Ljavax/servlet/http/HttpServletRequest;Ljava/lang/String;)Ljava/lang/String;\"]}";
        String answer = "false jsonmessage" + json + "\nworkflow_finished\n" + json;

        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);

        assertTrue(parsed.needsMoreInformation());
        assertTrue(parsed.needsMoreCode());
        assertEquals(1, parsed.requestedMethods.size());
        assertEquals("org.owasp.Benchmark$Test.doSomething("
                        + "Ljavax/servlet/http/HttpServletRequest;Ljava/lang/String;)Ljava/lang/String;",
                parsed.requestedMethods.get(0));
        assertTrue(parsed.cleanAnswer.startsWith("{\"is_vulnerable\""));
    }

    @Test
    void uncertainConclusionContinuesSegmentedEvenIfStatusSuccess() {
        String answer = "{\"is_vulnerable\":\"还不确定～\",\"status\":\"success\",\"method\":\"\"}";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertTrue(parsed.isUncertainConclusion());
        assertTrue(parsed.shouldContinueSegmented());
        assertFalse(parsed.hasFinalConclusion());
    }

    @Test
    void needsReviewIsAStableFinalConclusion() {
        String answer = "{\"is_vulnerable\":\"需要人工复核\",\"status\":\"success\",\"method\":\"\"}";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertEquals("需要人工复核", parsed.isVulnerable);
        assertTrue(parsed.isNeedsReviewConclusion());
        assertTrue(parsed.hasFinalConclusion());
        assertFalse(parsed.isUncertainConclusion());
    }

    @Test
    void definitiveVulnerableStopsSupplementEvenIfNeedMoreTrue() {
        String answer = "{\"is_vulnerable\":\"存在漏洞！\",\"status\":\"processing\","
                + "\"need_more_information\":true,"
                + "\"requested_methods\":[\"com.xq.tmall.util.OrderUtil\"],"
                + "\"information_request_reason\":\"还想再看一眼\"}";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);

        assertTrue(parsed.hasDefinitiveConclusion());
        assertTrue(parsed.hasFinalConclusion());
        assertFalse(parsed.needsMoreInformation());
        assertFalse(parsed.needsMoreCode());
        assertFalse(parsed.shouldContinueSegmented());
    }

    @Test
    void definitiveNotVulnerableStopsSupplementEvenIfNeedMoreTrue() {
        String answer = "{\"is_vulnerable\":\"不是漏洞！\",\"status\":\"success\","
                + "\"need_more_information\":true,"
                + "\"requested_methods\":[\"a.A.helper()V\"]}";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);

        assertTrue(parsed.hasDefinitiveConclusion());
        assertFalse(parsed.needsMoreInformation());
        assertFalse(parsed.shouldContinueSegmented());
    }

    @Test
    void binaryConclusionIsFinal() {
        String answer = "{\"is_vulnerable\":\"不是漏洞！\",\"status\":\"success\",\"method\":\"\"}";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertFalse(parsed.isUncertainConclusion());
        assertFalse(parsed.shouldContinueSegmented());
        assertTrue(parsed.hasFinalConclusion());
        assertFalse(parsed.hasStructuredConclusion());
    }

    @Test
    void strictJsonAcceptsCompleteSuccessObject() {
        AiAuditAnswerParser.ParsedAiAnswer parsed =
                AiAuditAnswerParser.parse(strictJson("不是漏洞！", "success",
                        "\"taint_source_ok\":\"否\","
                                + "\"taint_source_evidence\":\"入口参数来自请求但未进入该 sink\","
                                + "\"reaches_sink_ok\":\"未知\","
                                + "\"reaches_sink_evidence\":\"调用链在 helper 处缺少实现\","
                                + "\"no_effective_sanitizer_ok\":\"未知\","
                                + "\"sanitizer_evidence\":\"无法核对\","
                                + "\"need_more_information\":false,"
                                + "\"information_request_reason\":\"\","
                                + "\"requested_methods\":[],"
                                + "\"method\":\"\""));

        assertTrue(parsed.isStrictJson());
        assertTrue(parsed.hasStructuredConclusion());
        assertEquals("不是漏洞！", parsed.isVulnerable);
        assertEquals("否", extractTaintValue(parsed.cleanAnswer, "taint_source_ok"));
    }

    @Test
    void strictJsonAcceptsVulnerableWithExploitationSteps() {
        String tail = "\"taint_source_ok\":\"是\","
                + "\"taint_source_evidence\":\"request.getParameter 可控\","
                + "\"reaches_sink_ok\":\"是\","
                + "\"reaches_sink_evidence\":\"污点进入 sink\","
                + "\"no_effective_sanitizer_ok\":\"是\","
                + "\"sanitizer_evidence\":\"无过滤\","
                + "\"need_more_information\":false,"
                + "\"information_request_reason\":\"\","
                + "\"requested_methods\":[],"
                + "\"method\":\"\"";
        String withSteps = strictJson("存在漏洞！", "success", tail)
                .replace("\"exploitation_steps\":\"\"",
                        "\"exploitation_steps\":\"1) GET /files?path=../../etc/passwd 2) 响应含 root:! 即成功\"");
        AiAuditAnswerParser.ParsedAiAnswer parsed =
                AiAuditAnswerParser.parse(withSteps);

        assertTrue(parsed.isStrictJson());
        assertEquals("存在漏洞！", parsed.isVulnerable);
    }

    @Test
    void strictJsonRejectsVulnerableWithoutExploitationSteps() {
        AiAuditAnswerParser.ParsedAiAnswer parsed =
                AiAuditAnswerParser.parse(strictJson("存在漏洞！", "success",
                        "\"taint_source_ok\":\"是\","
                                + "\"taint_source_evidence\":\"request.getParameter 可控\","
                                + "\"reaches_sink_ok\":\"是\","
                                + "\"reaches_sink_evidence\":\"污点进入 sink\","
                                + "\"no_effective_sanitizer_ok\":\"是\","
                                + "\"sanitizer_evidence\":\"无过滤\","
                                + "\"need_more_information\":false,"
                                + "\"information_request_reason\":\"\","
                                + "\"requested_methods\":[],"
                                + "\"method\":\"\""));

        assertFalse(parsed.isStrictJson());
        assertFalse(parsed.hasStructuredConclusion());
    }

    @Test
    void strictJsonRejectsMissingTopLevelFields() {
        String answer = "{\"is_vulnerable\":\"需要人工复核\",\"status\":\"success\",\"method\":\"\"}";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);

        assertFalse(parsed.isStrictJson());
        assertFalse(parsed.hasStructuredConclusion());
        assertEquals("需要人工复核", parsed.isVulnerable);
    }

    @Test
    void strictJsonRejectsExtraFieldsAndWrongTypes() {
        String valid = strictJson("需要人工复核", "success",
                "\"taint_source_ok\":\"未知\","
                        + "\"taint_source_evidence\":\"\","
                        + "\"reaches_sink_ok\":\"未知\","
                        + "\"reaches_sink_evidence\":\"\","
                        + "\"no_effective_sanitizer_ok\":\"未知\","
                        + "\"sanitizer_evidence\":\"\","
                        + "\"need_more_information\":false,"
                        + "\"information_request_reason\":\"\","
                        + "\"requested_methods\":[],"
                        + "\"method\":\"\"");
        AiAuditAnswerParser.ParsedAiAnswer extraField =
                AiAuditAnswerParser.parse(valid.substring(0, valid.length() - 1)
                        + ",\"unexpected\":\"x\"}");
        AiAuditAnswerParser.ParsedAiAnswer wrongType =
                AiAuditAnswerParser.parse(valid.replace("\"need_more_information\":false",
                        "\"need_more_information\":\"false\""));

        assertFalse(extraField.isStrictJson());
        assertFalse(wrongType.isStrictJson());
    }

    @Test
    void strictJsonRejectsConclusionAndTaintTriadConflict() {
        AiAuditAnswerParser.ParsedAiAnswer parsed =
                AiAuditAnswerParser.parse(strictJson("存在漏洞！", "success",
                        "\"taint_source_ok\":\"否\","
                                + "\"taint_source_evidence\":\"已确认不是可控输入\","
                                + "\"reaches_sink_ok\":\"是\","
                                + "\"reaches_sink_evidence\":\"到达 sink\","
                                + "\"no_effective_sanitizer_ok\":\"是\","
                                + "\"sanitizer_evidence\":\"无有效过滤\","
                                + "\"need_more_information\":false,"
                                + "\"information_request_reason\":\"\","
                                + "\"requested_methods\":[],"
                                + "\"method\":\"\""));

        assertFalse(parsed.isStrictJson());
        assertFalse(parsed.hasStructuredConclusion());
    }

    @Test
    void strictJsonAllowsSegmentedProcessingWithoutMethodRequest() {
        AiAuditAnswerParser.ParsedAiAnswer parsed =
                AiAuditAnswerParser.parse(strictJson("还不确定～", "processing",
                        "\"taint_source_ok\":\"未知\","
                                + "\"taint_source_evidence\":\"\","
                                + "\"reaches_sink_ok\":\"未知\","
                                + "\"reaches_sink_evidence\":\"\","
                                + "\"no_effective_sanitizer_ok\":\"未知\","
                                + "\"sanitizer_evidence\":\"\","
                                + "\"need_more_information\":false,"
                                + "\"information_request_reason\":\"\","
                                + "\"requested_methods\":[],"
                                + "\"method\":\"\""));

        assertTrue(parsed.isStrictJson());
        assertTrue(parsed.shouldContinueSegmented());
        assertFalse(parsed.needsMoreCode());
        assertTrue(parsed.hasStructuredConclusion());
    }

    @Test
    void legacyProcessingNeedsReviewWithMethodsRewritesToUncertain() {
        String answer = "{\"is_vulnerable\":\"需要人工复核\",\"status\":\"processing\","
                + "\"need_more_information\":true,"
                + "\"requested_methods\":[\"org.example.Foo.bar()V\"],"
                + "\"information_request_reason\":\"缺 helper 实现\"}";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);

        assertTrue(parsed.needsMoreInformation());
        assertTrue(parsed.isUncertainConclusion());
        assertEquals("还不确定～", parsed.isVulnerable);
        assertEquals(1, parsed.requestedMethods.size());
    }

    @Test
    void needsReviewWithEmptyMethodsFoldsToTerminalSuccess() {
        // 截图同类非法组合：要人工复核却 need_more=true 且未点名任何方法
        String answer = "{\"is_vulnerable\":\"需要人工复核\",\"status\":\"processing\","
                + "\"need_more_information\":true,"
                + "\"information_request_reason\":\"\","
                + "\"requested_methods\":[],"
                + "\"method\":\"\"}";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);

        assertEquals("需要人工复核", parsed.isVulnerable);
        assertEquals("success", parsed.status);
        assertFalse(parsed.needsMoreInformation());
        assertFalse(parsed.needsMoreCode());
        assertTrue(parsed.hasFinalConclusion());
        assertTrue(parsed.cleanAnswer.contains("\"need_more_information\":false")
                || parsed.cleanAnswer.contains("\"need_more_information\": false"));
    }

    @Test
    void strictJsonRejectsProcessingNeedsReviewConclusion() {
        String answer = strictJson("需要人工复核", "processing",
                "\"taint_source_ok\":\"未知\","
                        + "\"taint_source_evidence\":\"\","
                        + "\"reaches_sink_ok\":\"未知\","
                        + "\"reaches_sink_evidence\":\"\","
                        + "\"no_effective_sanitizer_ok\":\"未知\","
                        + "\"sanitizer_evidence\":\"\","
                        + "\"need_more_information\":true,"
                        + "\"information_request_reason\":\"需要 helper 实现\","
                        + "\"requested_methods\":[\"a.A.helper()\"],"
                        + "\"method\":\"\"");
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);

        // 解析后改写为还不确定～；原非法组合不会被当成严格 JSON 放行
        assertEquals("还不确定～", parsed.isVulnerable);
        assertTrue(parsed.needsMoreInformation());
    }

    @Test
    void strictJsonRequiresReasonAndFlagForExplicitMethodRequest() {
        String answer = strictJson("还不确定～", "processing",
                "\"taint_source_ok\":\"未知\","
                        + "\"taint_source_evidence\":\"\","
                        + "\"reaches_sink_ok\":\"未知\","
                        + "\"reaches_sink_evidence\":\"\","
                        + "\"no_effective_sanitizer_ok\":\"未知\","
                        + "\"sanitizer_evidence\":\"\","
                        + "\"need_more_information\":true,"
                        + "\"information_request_reason\":\"需要 helper 实现\","
                        + "\"requested_methods\":[\"a.A.helper()\"],"
                        + "\"method\":\"\"");
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);

        assertTrue(parsed.isStrictJson());
        assertTrue(parsed.needsMoreCode());
        assertEquals(1, parsed.requestedMethods.size());
    }

    @Test
    void inferredOnlyConclusionIsNotStructured() {
        // 长推理文中仅出现结论词，无 JSON / 固定字段
        String answer = "首先分析调用栈 Frame1 到 Frame5。"
                + "用户希望我扮演安全专家逐步检查每个入口参数是否可控。"
                + "接下来分析 Sink 点是否可被利用。"
                + "综合来看存在漏洞！但还需要更多上下文才能写完整报告。";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertEquals("存在漏洞", parsed.isVulnerable);
        assertTrue(parsed.hasFinalConclusion());
        assertFalse(parsed.hasStructuredConclusion());
    }

    @Test
    void normalizeConclusionMapsToWhitelistValues() {
        assertEquals(AiAuditAnswerParser.CONCLUSION_VULNERABLE,
                AiAuditAnswerParser.normalizeConclusion("存在漏洞"));
        assertEquals(AiAuditAnswerParser.CONCLUSION_VULNERABLE,
                AiAuditAnswerParser.normalizeConclusion("漏洞成立！"));
        assertEquals(AiAuditAnswerParser.CONCLUSION_VULNERABLE,
                AiAuditAnswerParser.normalizeConclusion("True Positive"));
        assertEquals(AiAuditAnswerParser.CONCLUSION_NOT_VULNERABLE,
                AiAuditAnswerParser.normalizeConclusion("不是漏洞！"));
        // negative 必须先于 positive 判定，否则子串误判
        assertEquals(AiAuditAnswerParser.CONCLUSION_NOT_VULNERABLE,
                AiAuditAnswerParser.normalizeConclusion("Not Vulnerable"));
        assertEquals(AiAuditAnswerParser.CONCLUSION_NOT_VULNERABLE,
                AiAuditAnswerParser.normalizeConclusion("误报"));
        assertEquals(AiAuditAnswerParser.CONCLUSION_NEEDS_REVIEW,
                AiAuditAnswerParser.normalizeConclusion("需要人工复核"));
        assertEquals(AiAuditAnswerParser.CONCLUSION_NEEDS_REVIEW,
                AiAuditAnswerParser.normalizeConclusion("还不确定～"));
        assertEquals(AiAuditAnswerParser.CONCLUSION_NEEDS_REVIEW,
                AiAuditAnswerParser.normalizeConclusion("无法确认"));
        assertNull(AiAuditAnswerParser.normalizeConclusion(null));
        assertNull(AiAuditAnswerParser.normalizeConclusion("   "));
    }

    @Test
    void terminalConclusionValueExcludesUncertain() {
        assertTrue(AiAuditAnswerParser.isTerminalConclusionValue("存在漏洞！"));
        assertTrue(AiAuditAnswerParser.isTerminalConclusionValue("不是漏洞！"));
        assertTrue(AiAuditAnswerParser.isTerminalConclusionValue("需要人工复核"));
        assertFalse(AiAuditAnswerParser.isTerminalConclusionValue("还不确定～"));
        assertFalse(AiAuditAnswerParser.isTerminalConclusionValue("uncertain"));
        assertFalse(AiAuditAnswerParser.isTerminalConclusionValue(null));
        assertFalse(AiAuditAnswerParser.isTerminalConclusionValue(""));
    }

    private static String strictJson(String conclusion, String status, String tail) {
        return "{"
                + "\"is_vulnerable\":\"" + conclusion + "\","
                + "\"taint_source_ok\":\"未知\","
                + "\"taint_source_evidence\":\"\","
                + "\"reaches_sink_ok\":\"未知\","
                + "\"reaches_sink_evidence\":\"\","
                + "\"no_effective_sanitizer_ok\":\"未知\","
                + "\"sanitizer_evidence\":\"\","
                + "\"propagation_path\":\"Source -> Sink\","
                + "\"core_risk_file\":\"src/Test.java\","
                + "\"call_stack_details\":[{\"file_path\":\"src/Test.java\","
                + "\"function_name\":\"test\",\"code_snippet\":\"return sink();\","
                + "\"issue_description\":\"test frame\"}],"
                + "\"fix_suggestions\":\"补充验证\","
                + "\"exploitation_steps\":\"\","
                + "\"status\":\"" + status + "\","
                + tail
                + "}";
    }

    private static String extractTaintValue(String json, String field) {
        String marker = "\"" + field + "\":\"";
        int start = json.indexOf(marker);
        if (start < 0) {
            return null;
        }
        int valueStart = start + marker.length();
        int valueEnd = json.indexOf('"', valueStart);
        return valueEnd >= 0 ? json.substring(valueStart, valueEnd) : null;
    }
}
