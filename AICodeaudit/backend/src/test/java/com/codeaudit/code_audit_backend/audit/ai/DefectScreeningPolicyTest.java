package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 「需 LLM 鉴别的 SAST 候选」判定回归：展示侧隐藏与准入侧送审必须同源同真同假。
 */
class DefectScreeningPolicyTest {

    private static final String[] CONTROL_TYPES = {"AUTH_BYPASS", "JWT_AUTH_BYPASS", "IDOR",
            "BUSINESS_LOGIC", "WEAK_PASSWORD", "SESSION_FIXATION", "SENSITIVE_DATA_EXPOSURE",
            "INFORMATION_LEAK"};

    @Test
    void 控制范式_SAST来源_需要LLM鉴别() {
        for (String type : CONTROL_TYPES) {
            assertTrue(DefectScreeningPolicy.requiresLlmScreening(type, "SAST"), type);
            // 存量行与引擎直出行 discovery_source 可能为空，按 SAST 口径
            assertTrue(DefectScreeningPolicy.requiresLlmScreening(type, null), type + " null 来源");
            assertTrue(DefectScreeningPolicy.requiresLlmScreening(type, ""), type + " 空串来源");
            assertTrue(DefectScreeningPolicy.requiresLlmScreening(type, " sast "), type + " 大小写不敏感");
        }
        // type 字段实际形态是「类型码 — 描述」，子串匹配天然兼容
        assertTrue(DefectScreeningPolicy.requiresLlmScreening("IDOR — 越权访问漏洞", "SAST"));
    }

    @Test
    void 控制范式_非SAST来源_不在此列() {
        // 巡检/合并来源的行自身已带 Agent 结论，不属于「待鉴别的 SAST 候选」
        for (String source : new String[]{"LLM", "HYBRID"}) {
            assertFalse(DefectScreeningPolicy.requiresLlmScreening("IDOR", source), source);
            assertFalse(DefectScreeningPolicy.requiresLlmScreening("AUTH_BYPASS", source), source);
        }
    }

    @Test
    void 非控制范式_SAST来源_不在此列() {
        assertFalse(DefectScreeningPolicy.requiresLlmScreening("SQL_INJECTION", "SAST"));
        assertFalse(DefectScreeningPolicy.requiresLlmScreening("SSRF", "SAST"));
        // 硬编码凭证族归秘密范式，走各自的准入旁路，不在控制范式口径内
        assertFalse(DefectScreeningPolicy.requiresLlmScreening("HARDCODED_CREDENTIALS", "SAST"));
        assertFalse(DefectScreeningPolicy.requiresLlmScreening(null, "SAST"));
        assertFalse(DefectScreeningPolicy.requiresLlmScreening("", "SAST"));
    }

    @Test
    void 展示侧与准入侧判定同源() {
        // 契约锚：列表接口下发的 requiresLlmScreening 与编排器的准入旁路必须同真同假——
        // 漂移即出现「关闭时看不见、开启后也没人审」的静默丢失。
        String[][] samples = {
                {"IDOR", "SAST"}, {"AUTH_BYPASS", null}, {"IDOR", "LLM"},
                {"SQL_INJECTION", "SAST"}, {"HARDCODED_CREDENTIALS", "SAST"}};
        for (String[] sample : samples) {
            VulnerabilityDTO dto = new VulnerabilityDTO();
            dto.setType(sample[0]);
            dto.setDiscoverySource(sample[1]);
            boolean displaySide = DefectScreeningPolicy.requiresLlmScreening(sample[0], sample[1]);
            boolean admissionSide = HitDefectAuditOrchestrator.isControlParadigmCandidate(dto);
            assertTrue(displaySide == admissionSide, "判定漂移: " + sample[0] + "/" + sample[1]);
        }
    }
}
