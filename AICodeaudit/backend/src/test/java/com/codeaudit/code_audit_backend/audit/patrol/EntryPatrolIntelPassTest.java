package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.EntryPatrolAnswerParser;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 无提示独立发现（WI-1/WI-3）单测：自动巡检闸门继承语义 + 情报 pass 的
 * 结论解析/守门助手（同包直调，静态方法保持包可见）。
 */
class EntryPatrolIntelPassTest {

    // ── WI-1：项目闸门继承式判定 ──

    @Test
    void 巡检闸门_显式值优先_NULL继承AI审计开关() {
        ProjectConfigDTO explicitTrue = new ProjectConfigDTO();
        explicitTrue.setAiAuditEntryPatrolEnabled(Boolean.TRUE);
        explicitTrue.setAiAuditEnabled(Boolean.FALSE);
        assertTrue(EntryPatrolAutoListener.patrolEnabledFor(explicitTrue), "显式 TRUE 应尊重（即使 AI 审计关）");

        ProjectConfigDTO explicitFalse = new ProjectConfigDTO();
        explicitFalse.setAiAuditEntryPatrolEnabled(Boolean.FALSE);
        explicitFalse.setAiAuditEnabled(Boolean.TRUE);
        assertEquals(false, EntryPatrolAutoListener.patrolEnabledFor(explicitFalse), "显式 FALSE 应尊重");

        ProjectConfigDTO inherit = new ProjectConfigDTO();
        inherit.setAiAuditEnabled(Boolean.TRUE);
        assertTrue(EntryPatrolAutoListener.patrolEnabledFor(inherit), "NULL 应继承 aiAuditEnabled=TRUE");

        ProjectConfigDTO inheritOff = new ProjectConfigDTO();
        inheritOff.setAiAuditEnabled(Boolean.FALSE);
        assertEquals(false, EntryPatrolAutoListener.patrolEnabledFor(inheritOff), "NULL 继承 FALSE 同样生效");
    }

    // ── gold-diff dev1 r2（2026-11-12）：解析失败 → review 语义映射 ──

    @Test
    void 解析失败转人工复核_携带answerHead供诊断() {
        // 生产实测形态：单轮墙钟超时后 fullAnswer 是调查叙述而非结论 schema
        String narration = "直接尝试常见配置文件位置，确认 Secret 默认值。尝试读取仓库中的 conf/schema.yaml 并比对默认配置……";
        EntryPatrolOrchestrator.PatrolEntryResult r = EntryPatrolOrchestrator.unparseableToReview(
                "api/internal/filter/authentication.go#Handle#37", "CONCLUSION_UNPARSEABLE",
                narration, 100, 2000);
        assertEquals("review", r.verdict, "不猜测纪律：无结论 schema 转人工复核而非 failed");
        assertTrue(r.detail.contains("CONCLUSION_UNPARSEABLE"));
        assertTrue(r.detail.contains("answerHead=直接尝试常见配置文件位置"),
                "answerHead 随行供人工诊断");
        assertNull(r.parsed);
    }

    @Test
    void 解析失败超长answerHead截断到120字() {
        StringBuilder longText = new StringBuilder();
        for (int i = 0; i < 50; i++) {
            longText.append("很长的调查叙述内容占位");
        }
        EntryPatrolOrchestrator.PatrolEntryResult r = EntryPatrolOrchestrator.unparseableToReview(
                "project-intel", "INTEL_CONCLUSION_UNPARSEABLE", longText.toString(), 0, 0);
        assertEquals("review", r.verdict);
        int headStart = r.detail.indexOf("answerHead=");
        assertTrue(headStart > 0);
        assertTrue(r.detail.length() - headStart - "answerHead=".length() <= 120,
                "answerHead 截断到 120 字（实际 " + (r.detail.length() - headStart - 11) + "）");
    }

    // ── WI-3：findings 数组提取（容忍围栏/数组形态） ──

    @Test
    void 情报结论提取_对象形态与顶层数组形态() {
        com.alibaba.fastjson2.JSONArray findings = EntryPatrolOrchestrator
                .extractIntelFindings("{\"findings\":[{\"cve_id\":\"CVE-2024-36401\"}]}");
        assertEquals(1, findings.size());
        assertEquals("CVE-2024-36401", findings.getJSONObject(0).getString("cve_id"));

        com.alibaba.fastjson2.JSONArray arrayForm = EntryPatrolOrchestrator
                .extractIntelFindings("前置噪声 [{\"cve_id\":\"CVE-1\"},{\"cve_id\":\"CVE-2\"}] 后置噪声");
        assertEquals(2, arrayForm.size());

        assertNull(EntryPatrolOrchestrator.extractIntelFindings("完全不是 JSON"));
    }

    // ── WI-3：intelGuard——复用三元组守门 + code_ref 硬要求 ──

    @Test
    void 情报守门_无源码定位一律拒绝() {
        EntryPatrolAnswerParser.Parsed noCodeRef = EntryPatrolAnswerParser.parse("{"
                + "\"verdict\":\"存在漏洞\",\"vuln_category\":\"KNOWN_CVE\","
                + "\"risk_evidence\":\"" + repeat('证', 120) + "\","
                + "\"evidence_refs\":[{\"kind\":\"intel_ref\",\"ref\":\"CVE-2024-36401\"}]}");
        String guard = EntryPatrolOrchestrator.intelGuard(noCodeRef);
        assertNotNull(guard, "纯情报引用无 code_ref 必须被拒");
        assertTrue(guard.contains("INTEL_REQUIRES_CODE_REF"));

        EntryPatrolAnswerParser.Parsed withCodeRef = EntryPatrolAnswerParser.parse("{"
                + "\"verdict\":\"存在漏洞\",\"vuln_category\":\"KNOWN_CVE\","
                + "\"risk_evidence\":\"" + repeat('证', 120) + "\","
                + "\"evidence_refs\":[{\"kind\":\"intel_ref\",\"ref\":\"CVE-2024-36401\"},"
                + "{\"kind\":\"code_ref\",\"ref\":\"src/main/java/Foo.java#L42\"}]}");
        assertNull(EntryPatrolOrchestrator.intelGuard(withCodeRef), "情报+源码定位应放行");
    }

    @Test
    void 情报守门_复用三元组语义_鉴权族无层级证据仍拒绝() {
        EntryPatrolAnswerParser.Parsed authzNoLayers = EntryPatrolAnswerParser.parse("{"
                + "\"verdict\":\"存在漏洞\",\"vuln_category\":\"AUTH_BYPASS\","
                + "\"authz_present\":\"否\",\"risk_evidence\":\"" + repeat('证', 120) + "\","
                + "\"evidence_refs\":[{\"kind\":\"code_ref\",\"ref\":\"src/Foo.java#L1\"}]}");
        String guard = EntryPatrolOrchestrator.intelGuard(authzNoLayers);
        assertNotNull(guard, "鉴权族 authz=否 但 layers 空 → evidenceGuard 应拒绝");
        assertTrue(guard.contains("layers"));
    }

    private static String repeat(char c, int n) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < n; i++) {
            sb.append(c);
        }
        return sb.toString();
    }
}
