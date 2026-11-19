package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.DeepAuditAnswerParser;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 深审提示词纪律单测——落空分支方法论、JSON 契约声明、用户 prompt 装配
 * （上游结论 + 链上下文预装）都在位，防止后续改提示词时把本次基准补齐的
 * 「最后一推」方法论改丢。
 */
class EntryPatrolDeepAuditPromptsTest {

    @Test
    void systemPromptCarriesFailOpenMethodology() {
        String p = EntryPatrolDeepAuditPrompts.SYSTEM_PROMPT;
        // 落空分支检查（本次基准的核心缺口）
        assertTrue(p.contains("落空分支"), "深审提示词必须包含落空分支检查");
        assertTrue(p.contains("查无记录"), "必须点名查无记录场景");
        assertTrue(p.contains("查无记录≠拒绝") || p.contains("查不到凭证"), "必须明确查无记录不等于拒绝");
        // 输入组合矩阵 + 参数通道
        assertTrue(p.contains("输入组合矩阵"));
        assertTrue(p.contains("trigger_params"));
        assertTrue(p.contains("bypass_path"));
        assertTrue(p.contains("poc_request"));
        // JSON 契约：无围栏单对象 + 三值 verdict
        assertTrue(p.contains("BYPASS_CONFIRMED|NOT_BYPASSABLE|NEEDS_REVIEW"));
        assertTrue(p.contains("无 markdown 围栏"));
        // 防答案泄露回归锁：提示词不得包含目标特定参数名/公开 PoC 串
        //（2026-11-02 基准复盘：曾把 jmLink/previousPage/PoC 示例写进方法论，污染盲测效度）
        assertFalse(p.contains("jmLink"), "深审提示词不得泄露目标参数名 jmLink");
        assertFalse(p.contains("previousPage"), "深审提示词不得泄露目标参数名 previousPage");
        assertFalse(p.contains("YWFhfHxiYmI="), "深审提示词不得泄露公开 PoC 串");
        assertFalse(p.contains("JimuReport"), "深审提示词不得点名具体产品");
    }

    @Test
    void userPromptAssemblesUpstreamConclusionAndChain() {
        EntryPatrolResult row = new EntryPatrolResult();
        row.setClassName("JimuReportTokenInterceptor");
        row.setMethodName("preHandle");
        row.setRoute(null);
        row.setFilePath("org/jeecg/modules/jmreport/config/firewall/interceptor/JimuReportTokenInterceptor.java");
        row.setVerdict("review");
        row.setCategory("AUTH_BYPASS");
        row.setAuthzPresent("是");
        row.setLayersJson("[\"INTERCEPTOR\"]");
        row.setRiskEvidence("拦截器存在 previousPage 分支进入分享令牌校验，疑似可伪造");
        row.setComponentsJson("[{\"title\":\"分享令牌通道\",\"code_ref\":\"org/jeecg/modules/jmreport/desreport/service/a/f.java:60\"}]");
        String prompt = EntryPatrolDeepAuditPrompts.buildDeepUserPrompt(
                row, "// 入口源码\nboolean ok = verifyToken(request);", "// ── a/f.java ──\nreturn true;");
        assertTrue(prompt.contains("JimuReportTokenInterceptor"));
        assertFalse(prompt.contains("巡检判定"));
        assertFalse(prompt.contains("AUTH_BYPASS"));
        assertFalse(prompt.contains("疑似可伪造"));
        assertTrue(prompt.contains("入口源码"));
        assertTrue(prompt.contains("a/f.java"));
        assertTrue(prompt.contains("return true;"));
        assertTrue(prompt.contains("read_source_file"));
    }

    @Test
    void upstreamConclusionsAreExcludedFromIndependentReview() {
        EntryPatrolResult row = new EntryPatrolResult();
        row.setClassName("C");
        row.setMethodName("m");
        row.setFilePath("a/b.java");
        row.setVerdict("confirmed");
        row.setCategory("IDOR");
        StringBuilder huge = new StringBuilder();
        for (int i = 0; i < 500; i++) {
            huge.append("风险论证长文本段").append(i);
        }
        row.setRiskEvidence(huge.toString());
        String prompt = EntryPatrolDeepAuditPrompts.buildDeepUserPrompt(row, "src", null);
        assertFalse(prompt.contains("风险论证长文本段"));
        assertFalse(prompt.contains("confirmed"));
        assertFalse(prompt.contains("IDOR"));
        assertTrue(prompt.length() < huge.length() + 2000);
    }

    // ── 深审守门（DEEP_EVIDENCE_GAP） ──────────────────────────────────────────

    private static DeepAuditAnswerParser.Parsed deepParsed(String verdict, String rootCause,
                                                            String triggerParamsJson,
                                                            String bypassPathJson, String poc) {
        return deepParsed(verdict, rootCause, triggerParamsJson, bypassPathJson, poc, null);
    }

    /** zero_credential 变体：null 时省略字段（老格式答案回放）。 */
    private static DeepAuditAnswerParser.Parsed deepParsed(String verdict, String rootCause,
                                                            String triggerParamsJson,
                                                            String bypassPathJson, String poc,
                                                            Boolean zeroCredential) {
        String json = "{\"verdict\":\"" + verdict + "\",\"root_cause\":\"" + rootCause + "\","
                + "\"trigger_params\":" + triggerParamsJson + ","
                + "\"bypass_path\":" + bypassPathJson + ","
                + "\"poc_request\":" + (poc == null ? "null" : "\"" + poc + "\"") + ","
                + "\"zero_credential\":" + (zeroCredential == null ? "false" : zeroCredential) + "}";
        DeepAuditAnswerParser.Parsed parsed = DeepAuditAnswerParser.parse(json);
        if (parsed.isParseFailed()) {
            throw new AssertionError("测试语料解析失败: " + json);
        }
        return parsed;
    }

    private static final String SOLID_CAUSE = "isShareingToken 对库中不存在 token 落空到末尾 return true，非 view 路径一律放行";
    private static final String ONE_TRIGGER = "[{\"name\":\"jmLink\",\"source\":\"query\",\"construction\":\"base64(a||b)\"}]";
    private static final String ONE_STEP = "[{\"code_ref\":\"a/f.java:110\",\"behavior\":\"落空放行\"}]";
    private static final String POC = "GET /jmreport/save?previousPage=x&jmLink=YWFhfHxiYmI=";

    @Test
    void guardPassesCompleteBypassClaim() {
        assertNull(EntryPatrolDeepAuditService.deepGuard(
                deepParsed("BYPASS_CONFIRMED", SOLID_CAUSE, ONE_TRIGGER, ONE_STEP, POC)));
    }

    @Test
    void guardDowngradesIncompleteBypassClaim() {
        // 无触发参数
        assertNotNull(EntryPatrolDeepAuditService.deepGuard(
                deepParsed("BYPASS_CONFIRMED", SOLID_CAUSE, "[]", ONE_STEP, POC)));
        // 无路径代码
        assertNotNull(EntryPatrolDeepAuditService.deepGuard(
                deepParsed("BYPASS_CONFIRMED", SOLID_CAUSE, ONE_TRIGGER, "[]", POC)));
        // 路径步骤缺 code_ref（无法定位放行代码）
        assertNotNull(EntryPatrolDeepAuditService.deepGuard(
                deepParsed("BYPASS_CONFIRMED", SOLID_CAUSE, ONE_TRIGGER,
                        "[{\"behavior\":\"放行\"}]", POC)));
        // 无 PoC
        assertNotNull(EntryPatrolDeepAuditService.deepGuard(
                deepParsed("BYPASS_CONFIRMED", SOLID_CAUSE, ONE_TRIGGER, ONE_STEP, null)));
        // 字面 "null" 的 PoC 同样视为缺失
        assertNotNull(EntryPatrolDeepAuditService.deepGuard(
                deepParsed("BYPASS_CONFIRMED", SOLID_CAUSE, ONE_TRIGGER, ONE_STEP, "null")));
        // 根因过短
        assertNotNull(EntryPatrolDeepAuditService.deepGuard(
                deepParsed("BYPASS_CONFIRMED", "可绕过", ONE_TRIGGER, ONE_STEP, POC)));
    }

    @Test
    void guardIgnoresNonConfirmVerdicts() {
        // NEEDS_REVIEW / NOT_BYPASSABLE 不走确认守门（编排器在守门前分流）——
        // 此处验证守门函数对确认三要素的一致性：非确认语料传入同规则仍按证据判定
        assertNotNull(EntryPatrolDeepAuditService.deepGuard(
                deepParsed("NEEDS_REVIEW", SOLID_CAUSE, "[]", "[]", null)));
    }

    /**
     * 零凭证通道（2026-11-03 项目 117 复核行归因补齐）：部署条件型漏洞（校验钩子未注入
     * 恒放行等）的触发条件是部署态而非请求参数——裸请求即达，trigger_params 天然为空，
     * PoC 本身即完整可照做证明。曾因强制参数非空把已闭合论证误降 NEEDS_REVIEW。
     */
    @Test
    void guardAcceptsZeroCredentialDeploymentConditionBypass() {
        String deployCause = "verifyToken 默认 Boolean bl=true，鉴权 SPI 未注入时跳过校验直接放行，"
                + "制品内无实现类即整面未授权可达";
        String poc = "GET /x/loadTableData?sql=select%201 HTTP/1.1（无任何 token header）";
        // 通过：空参数 + zero_credential=true + PoC（项目 117 拦截器行形态——root_cause/
        // bypass_path/PoC 全齐，只缺参数列表）
        assertNull(EntryPatrolDeepAuditService.deepGuard(
                deepParsed("BYPASS_CONFIRMED", deployCause, "[]", ONE_STEP, poc, true)));
        // 拒绝：空参数但未声明 zero_credential（默认 false，行为与旧版一致）
        assertNotNull(EntryPatrolDeepAuditService.deepGuard(
                deepParsed("BYPASS_CONFIRMED", deployCause, "[]", ONE_STEP, poc, false)));
        assertNotNull(EntryPatrolDeepAuditService.deepGuard(
                deepParsed("BYPASS_CONFIRMED", deployCause, "[]", ONE_STEP, poc)));
        // 拒绝：zero_credential=true 但无 PoC（裸请求的「裸」也必须可照做）
        assertNotNull(EntryPatrolDeepAuditService.deepGuard(
                deepParsed("BYPASS_CONFIRMED", deployCause, "[]", ONE_STEP, null, true)));
        // 拒绝：zero_credential=true 但 bypass_path 为空（放行代码定位不可省）
        assertNotNull(EntryPatrolDeepAuditService.deepGuard(
                deepParsed("BYPASS_CONFIRMED", deployCause, "[]", "[]", poc, true)));
    }
}
