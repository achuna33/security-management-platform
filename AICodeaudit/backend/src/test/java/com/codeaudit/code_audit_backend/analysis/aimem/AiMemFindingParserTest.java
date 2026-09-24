package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AiMemFindingParserTest {

    @Test
    void parsesFencedFindingsJson() {
        String raw = "```json\n{\"findings\":[{"
                + "\"title\":\"缺少对象鉴权\","
                + "\"type\":\"IDOR\","
                + "\"severity\":\"HIGH\","
                + "\"file\":\"UserController.java\","
                + "\"line\":41,"
                + "\"methodName\":\"delete\","
                + "\"description\":\"按 id 删除未校验归属\","
                + "\"proofStatus\":\"CANDIDATE\","
                + "\"confidence\":0.7"
                + "}]}\n```";
        List<UnifiedFinding> findings = AiMemFindingParser.parse(raw, 10);
        assertEquals(1, findings.size());
        assertEquals("IDOR", findings.get(0).getType());
        assertEquals("UserController.java", findings.get(0).getFile());
        assertEquals(Integer.valueOf(41), findings.get(0).getLine());
        assertEquals(FindingVerdict.CANDIDATE, findings.get(0).getProofStatus());
    }

    @Test
    void mapsAuthWordsToAccessControl() {
        List<UnifiedFinding> findings = AiMemFindingParser.parse(
                "{\"findings\":[{\"title\":\"permitAll\",\"type\":\"权限绕过\",\"file\":\"SecurityConfig.java\"}]}",
                5);
        assertEquals("ACCESS_CONTROL", findings.get(0).getType());
        assertTrue(findings.get(0).getTitle().contains("permitAll"));
    }

    @Test
    void preservesHttpRequestPackets() {
        List<UnifiedFinding> findings = AiMemFindingParser.parse(
                "{\"findings\":[{\"title\":\"IDOR\",\"type\":\"IDOR\","
                        + "\"httpRequests\":[{\"raw\":\"GET /users/1 HTTP/1.1\\r\\nHost: target.invalid\\r\\n\\r\\n\",\"verified\":false}]}]}",
                5);
        assertEquals(1, findings.size());
        assertEquals(1, findings.get(0).getHttpRequests().size());
        assertEquals("GET /users/1 HTTP/1.1" + (char) 13 + (char) 10
                        + "Host: target.invalid" + (char) 13 + (char) 10 + (char) 13 + (char) 10,
                findings.get(0).getHttpRequests().get(0).get("raw"));
    }

    @Test
    void preservesStructuredEvidenceAndWebEvidenceFields() {
        List<UnifiedFinding> findings = AiMemFindingParser.parse(
                "{\"findings\":[{\"title\":\"缺少范围校验\",\"type\":\"IDOR\","
                        + "\"severity\":\"HIGH\",\"file\":\"src/A.java\",\"line\":12,"
                        + "\"methodName\":\"remove\",\"description\":\"对象 id 未校验归属\","
                        + "\"recommendation\":\"增加租户校验\",\"ruleCode\":\"AUTHZ_SCOPE\","
                        + "\"proofStatus\":\"CANDIDATE\",\"confidence\":0.8,"
                        + "\"degradationReason\":\"NO_HTTP_INGRESS\","
                        + "\"evidence\":[{\"sequence\":2,\"kind\":\"sink\",\"role\":\"sink\","
                        + "\"file\":\"src/A.java\",\"line\":12,\"methodName\":\"remove\","
                        + "\"description\":\"调用删除服务\"}],"
                        + "\"scoreBreakdown\":{\"totalChains\":1},"
                        + "\"chains\":[{\"verdict\":\"CANDIDATE\"}],"
                        + "\"entryReach\":[{\"routeUri\":\"/api/a\"}],\"httpRequests\":[]}]}", 5);
        assertEquals(1, findings.size());
        UnifiedFinding finding = findings.get(0);
        assertEquals("NO_HTTP_INGRESS", finding.getDegradationReason());
        assertEquals(Integer.valueOf(2), finding.getEvidence().get(0).getSequence());
        assertEquals("sink", finding.getEvidence().get(0).getKind());
        assertEquals(Integer.valueOf(1), finding.getChains().size());
        assertEquals(Integer.valueOf(1), finding.getEntryReach().size());
        assertEquals(Integer.valueOf(1), ((Number) finding.getScoreBreakdown().get("totalChains")).intValue());
    }

    @Test
    void strictSubmissionRejectsMissingWebFieldsAndInvalidPackets() {
        assertThrows(IllegalArgumentException.class, () -> AiMemFindingParser.parseStrict(
                "{\"findings\":[{\"title\":\"IDOR\",\"description\":\"evidence\"}]}", 5));
        assertThrows(IllegalArgumentException.class, () -> AiMemFindingParser.parseStrict(
                "{\"findings\":[{\"title\":\"IDOR\",\"type\":\"IDOR\",\"severity\":\"HIGH\","
                        + "\"file\":\"A.java\",\"line\":1,\"methodName\":\"get\","
                        + "\"description\":\"evidence\",\"recommendation\":\"fix\","
                        + "\"ruleCode\":\"IDOR\",\"proofStatus\":\"CANDIDATE\","
                        + "\"confidence\":0.5,\"evidence\":[{\"description\":\"id reaches sink\"}],"
                        + "\"httpRequests\":[{\"raw\":\"GET /a HTTP/1.1\\r\\nHost: evil.invalid\\r\\n\\r\\n\"}]}]}", 5));
    }

    @Test
    void strictSubmissionRequiresTheSingleFindingsEnvelope() {
        assertThrows(IllegalArgumentException.class, () -> AiMemFindingParser.parseStrict(
                "[{\"title\":\"IDOR\"}]", 5));
        assertThrows(IllegalArgumentException.class, () -> AiMemFindingParser.parseStrict(
                "{\"findings\":[],\"extra\":true}", 5));
    }

    @Test
    void strictSubmissionAcceptsAndExtractsCoverageSummary() {
        String summary = "\"auditSummary\":{\"status\":\"PARTIAL\","
                + "\"inventory\":{\"filesDiscovered\":2,\"filesReviewed\":1,\"filesPartial\":1,"
                + "\"filesSkipped\":0,\"filesUnread\":0,\"artifactsDiscovered\":1,\"services\":1},"
                + "\"coverage\":{\"entriesDiscovered\":1,\"entriesReviewed\":1,\"callablesReviewed\":1,"
                + "\"branchesDiscovered\":1,\"branchesReviewed\":1,\"sinksDiscovered\":1,"
                + "\"sinksReviewed\":1,\"callersReconciled\":1},\"unresolved\":[],\"exclusions\":[],"
                + "\"limitations\":[\"read budget\"],\"reviewPasses\":[\"inventory\"]}";
        String finding = "\"title\":\"IDOR\",\"type\":\"IDOR\",\"severity\":\"HIGH\","
                + "\"file\":\"A.java\",\"line\":1,\"methodName\":\"get\","
                + "\"description\":\"object scope missing\",\"recommendation\":\"check owner\","
                + "\"ruleCode\":\"IDOR\",\"proofStatus\":\"CANDIDATE\",\"confidence\":0.5,"
                + "\"evidence\":[{\"description\":\"id reaches sink\"}],\"httpRequests\":[]";
        List<UnifiedFinding> findings = AiMemFindingParser.parseStrict(
                "{\"findings\":[{" + finding + "}]," + summary + "}", 5);
        assertEquals(1, findings.size());
        assertEquals("PARTIAL", AiMemFindingParser.extractAuditSummary(
                "{\"findings\":[]," + summary + "}").get("status"));
    }

    @Test
    void completeCoverageSummaryRejectsUnresolvedDebt() {
        String summary = "{\"status\":\"COMPLETE\",\"inventory\":{\"filesDiscovered\":1,"
                + "\"filesReviewed\":1,\"filesPartial\":0,\"filesSkipped\":0,\"filesUnread\":0,"
                + "\"artifactsDiscovered\":1,\"services\":1},\"coverage\":{\"entriesDiscovered\":0,"
                + "\"entriesReviewed\":0,\"callablesReviewed\":0,\"branchesDiscovered\":0,"
                + "\"branchesReviewed\":0,\"sinksDiscovered\":0,\"sinksReviewed\":0,"
                + "\"callersReconciled\":0},\"unresolved\":[{\"kind\":\"file\",\"id\":\"A.java\","
                + "\"reason\":\"not read\",\"nextAction\":\"read\"}],\"exclusions\":[],"
                + "\"limitations\":[],\"reviewPasses\":[]}";
        assertThrows(IllegalArgumentException.class, () -> AiMemFindingParser.parseStrict(
                "{\"findings\":[],\"auditSummary\":" + summary + "}", 5));
    }

    @Test
    void completeCoverageSummaryRequiresReviewPassAndCallerReconciliation() {
        String withoutPass = "{\"status\":\"COMPLETE\",\"inventory\":{\"filesDiscovered\":1,"
                + "\"filesReviewed\":1,\"filesPartial\":0,\"filesSkipped\":0,\"filesUnread\":0,"
                + "\"artifactsDiscovered\":1,\"services\":1},\"coverage\":{\"entriesDiscovered\":1,"
                + "\"entriesReviewed\":1,\"callablesReviewed\":1,\"branchesDiscovered\":1,"
                + "\"branchesReviewed\":1,\"sinksDiscovered\":1,\"sinksReviewed\":1,"
                + "\"callersReconciled\":0},\"unresolved\":[],\"exclusions\":[],"
                + "\"limitations\":[],\"reviewPasses\":[]}";
        String firstError = AuditSummaryValidator.validate(com.alibaba.fastjson2.JSON.parseObject(withoutPass));
        assertTrue(firstError != null && firstError.contains("review pass"), String.valueOf(firstError));

        String withPass = withoutPass.replace("\"reviewPasses\":[]",
                "\"reviewPasses\":[\"inventory\",\"entrypoints-authz\",\"injections-dataflow\","
                        + "\"files-boundaries\",\"business-state\",\"configuration-deployment\","
                        + "\"sinks-callers\",\"independent-review\"]");
        String secondError = AuditSummaryValidator.validate(com.alibaba.fastjson2.JSON.parseObject(withPass));
        assertTrue(secondError != null && secondError.contains("callersReconciled"), String.valueOf(secondError));
    }

    @Test
    void oneShotSummaryIsForcedPartialEvenWhenModelClaimsComplete() {
        String complete = "{\"status\":\"COMPLETE\",\"inventory\":{\"filesDiscovered\":1,"
                + "\"filesReviewed\":1,\"filesPartial\":0,\"filesSkipped\":0,\"filesUnread\":0,"
                + "\"artifactsDiscovered\":1,\"services\":1},\"coverage\":{\"entriesDiscovered\":0,"
                + "\"entriesReviewed\":0,\"callablesReviewed\":1,\"branchesDiscovered\":0,"
                + "\"branchesReviewed\":0,\"sinksDiscovered\":0,\"sinksReviewed\":0,"
                + "\"callersReconciled\":0},\"unresolved\":[],\"exclusions\":[],"
                + "\"limitations\":[],\"reviewPasses\":[\"inventory\"]}";
        java.util.Map<String, Object> summary = AuditSummaryValidator.forcePartial(
                com.alibaba.fastjson2.JSON.parseObject(complete), "bounded source excerpt");
        assertEquals("PARTIAL", summary.get("status"));
        assertTrue(!((java.util.List<?>) summary.get("unresolved")).isEmpty());
        assertTrue(((java.util.List<?>) summary.get("limitations")).contains("bounded source excerpt"));
    }

    @Test
    void strictSubmissionReportsScalarFindingEntriesAsContractErrors() {
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> AiMemFindingParser.parseStrict("{\"findings\":[\"not-an-object\"]}", 5));
        assertTrue(error.getMessage().contains("finding[0] must be an object"), error.getMessage());
    }

    @Test
    void strictSubmissionUsesZeroAndEmptyStringForUnknownLocation() {
        List<UnifiedFinding> findings = AiMemFindingParser.parseStrict(
                "{\"findings\":[{\"title\":\"配置风险\",\"type\":\"ACCESS_CONTROL\","
                        + "\"severity\":\"INFO\",\"file\":\"config/application.yml\",\"line\":0,"
                        + "\"methodName\":\"\",\"description\":\"配置缺少显式访问控制\","
                        + "\"recommendation\":\"补充最小权限配置\",\"ruleCode\":\"CONFIG_AUTHZ\","
                        + "\"proofStatus\":\"INCONCLUSIVE\",\"confidence\":0.25,"
                        + "\"evidence\":[{\"description\":\"配置项未声明访问控制策略\"}],"
                        + "\"httpRequests\":[]}]}", 5);
        assertEquals(1, findings.size());
        assertEquals(Integer.valueOf(0), findings.get(0).getLine());
        assertEquals("", findings.get(0).getMethodName());
        assertEquals("INFO", findings.get(0).getSeverity());
    }

    @Test
    void strictSubmissionRejectsNullLocationAndUnsafeFilePath() {
        String base = "\"title\":\"IDOR\",\"type\":\"IDOR\",\"severity\":\"HIGH\","
                + "\"file\":\"src/A.java\",\"line\":0,\"methodName\":\"get\","
                + "\"description\":\"object scope missing\",\"recommendation\":\"check owner\","
                + "\"ruleCode\":\"AUTHZ_SCOPE\",\"proofStatus\":\"CANDIDATE\","
                + "\"confidence\":0.5,\"evidence\":[{\"description\":\"id reaches sink\"}],"
                + "\"httpRequests\":[]";
        assertThrows(IllegalArgumentException.class, () -> AiMemFindingParser.parseStrict(
                "{\"findings\":[{" + base.replace("\"line\":0", "\"line\":null") + "}]}", 5));
        assertThrows(IllegalArgumentException.class, () -> AiMemFindingParser.parseStrict(
                "{\"findings\":[{" + base.replace("src/A.java", "../A.java") + "}]}", 5));
    }

    @Test
    void strictSubmissionRequiresEvidenceStep() {
        assertThrows(IllegalArgumentException.class, () -> AiMemFindingParser.parseStrict(
                "{\"findings\":[{\"title\":\"IDOR\",\"type\":\"IDOR\",\"severity\":\"HIGH\","
                        + "\"file\":\"A.java\",\"line\":1,\"methodName\":\"get\","
                        + "\"description\":\"evidence\",\"recommendation\":\"fix\","
                        + "\"ruleCode\":\"IDOR\",\"proofStatus\":\"CANDIDATE\","
                        + "\"confidence\":0.5,\"evidence\":[],\"httpRequests\":[]}]}", 5));
    }

    @Test
    void strictSubmissionDoesNotTreatBodyTextAsHostHeader() {
        String finding = "{\"title\":\"SSRF\",\"type\":\"SSRF\",\"severity\":\"HIGH\","
                + "\"file\":\"src/HttpClient.java\",\"line\":8,\"methodName\":\"fetch\","
                + "\"description\":\"外部 URL 进入请求客户端\",\"recommendation\":\"限制目标地址\","
                + "\"ruleCode\":\"SSRF_UNVALIDATED_URL\",\"proofStatus\":\"CANDIDATE\","
                + "\"confidence\":0.6,\"evidence\":[{\"description\":\"url reaches client\"}],"
                + "\"httpRequests\":[{\"raw\":\"GET /fetch HTTP/1.1\\r\\nContent-Type: text/plain\\r\\n"
                + "\\r\\nHost: target.invalid\"}]}";
        assertThrows(IllegalArgumentException.class, () -> AiMemFindingParser.parseStrict(
                "{\"findings\":[" + finding + "]}", 5));
    }

    @Test
    void strictSubmissionRejectsAbsoluteExternalRequestTargets() {
        String finding = "{\"title\":\"SSRF\",\"type\":\"SSRF\",\"severity\":\"HIGH\","
                + "\"file\":\"src/Client.java\",\"line\":2,\"methodName\":\"fetch\","
                + "\"description\":\"url reaches client\",\"recommendation\":\"allowlist hosts\","
                + "\"ruleCode\":\"SSRF_URL\",\"proofStatus\":\"CANDIDATE\",\"confidence\":0.6,"
                + "\"evidence\":[{\"description\":\"url reaches request client\"}],"
                + "\"httpRequests\":[{\"raw\":\"GET https://real.example/private HTTP/1.1\\r\\n"
                + "Host: target.invalid\\r\\n\\r\\n\"}]}";
        assertThrows(IllegalArgumentException.class, () -> AiMemFindingParser.parseStrict(
                "{\"findings\":[" + finding + "]}", 5));
    }

    @Test
    void modelCannotSelfDeclareAnHttpTemplateVerified() {
        assertThrows(IllegalArgumentException.class, () -> AiMemFindingParser.parseStrict(
                "{\"findings\":[{\"title\":\"SSRF\",\"type\":\"SSRF\",\"severity\":\"HIGH\","
                        + "\"file\":\"src/Client.java\",\"line\":2,\"methodName\":\"fetch\","
                        + "\"description\":\"url reaches client\",\"recommendation\":\"allowlist hosts\","
                        + "\"ruleCode\":\"SSRF_URL\",\"proofStatus\":\"CANDIDATE\",\"confidence\":0.6,"
                        + "\"evidence\":[{\"description\":\"url reaches request client\"}],"
                        + "\"httpRequests\":[{\"raw\":\"GET /fetch HTTP/1.1\\r\\nHost: target.invalid\\r\\n\\r\\n\","
                        + "\"verified\":true}]}]}", 5));
    }

    @Test
    void modelCannotUseNullForHttpVerificationState() {
        assertThrows(IllegalArgumentException.class, () -> AiMemFindingParser.parseStrict(
                "{\"findings\":[{\"title\":\"SSRF\",\"type\":\"SSRF\",\"severity\":\"HIGH\","
                        + "\"file\":\"src/Client.java\",\"line\":2,\"methodName\":\"fetch\","
                        + "\"description\":\"url reaches client\",\"recommendation\":\"allowlist hosts\","
                        + "\"ruleCode\":\"SSRF_URL\",\"proofStatus\":\"CANDIDATE\",\"confidence\":0.6,"
                        + "\"evidence\":[{\"description\":\"url reaches request client\"}],"
                        + "\"httpRequests\":[{\"raw\":\"GET /fetch HTTP/1.1\\r\\nHost: target.invalid\\r\\n\\r\\n\","
                        + "\"verified\":null}]}]}", 5));
    }
}
