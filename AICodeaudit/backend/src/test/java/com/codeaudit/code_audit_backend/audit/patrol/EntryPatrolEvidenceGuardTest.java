package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.EntryPatrolAnswerParser;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * TODO-191 PR-C：巡检证据护栏（PATROL_EVIDENCE_GAP）单测——
 * 鉴权族类目（AUTH_BYPASS/JWT_AUTH_BYPASS/IDOR）强制「authz_present=否 + layers 证据 +
 * 风险论证实质」；非鉴权族要求 ownership/client_trust/authz 至少一项「是」。
 * 护栏失败不落库（防 LLM 误报洪水），由编排器转 review 计数。
 */
class EntryPatrolEvidenceGuardTest {

    private static EntryPatrolAnswerParser.Parsed parsed(String category, String authzPresent,
                                                          java.util.List<String> layers, String detail,
                                                          String riskEvidence, String ownership,
                                                          String clientTrust) {
        return parsed(category, authzPresent, layers, detail, riskEvidence, ownership, clientTrust, null);
    }

    /** 四元组变体：controlEffective 为 null 时省略字段（老格式答案回放）。 */
    private static EntryPatrolAnswerParser.Parsed parsed(String category, String authzPresent,
                                                          java.util.List<String> layers, String detail,
                                                          String riskEvidence, String ownership,
                                                          String clientTrust, String controlEffective) {
        String json = "{\"verdict\":\"存在漏洞\",\"vuln_category\":\"" + category + "\","
                + "\"authz_present\":\"" + authzPresent + "\","
                + "\"authz_evidence\":{\"layers\":" + com.alibaba.fastjson2.JSON.toJSONString(layers)
                + ",\"detail\":\"" + detail + "\"},"
                + "\"ownership_binding\":\"" + ownership + "\","
                + "\"client_trust_violation\":\"" + clientTrust + "\","
                + (controlEffective != null ? "\"control_effective\":\"" + controlEffective + "\"," : "")
                + "\"risk_evidence\":\"" + riskEvidence + "\"}";
        EntryPatrolAnswerParser.Parsed parsed = EntryPatrolAnswerParser.parse(json);
        if (parsed.isParseFailed()) {
            throw new AssertionError("测试语料解析失败: " + json);
        }
        return parsed;
    }

    private static final String SOLID_EVIDENCE = "入口以 @PathVariable id 直取订单并整单返回，"
            + "全路径无属主校验、无 Principal 参与，遍历 id 可读任意用户订单";
    private static final String THIN_EVIDENCE = "可能有风险";

    @Test
    void authzFamilyRequiresMissingControlAndLayers() {
        // 通过：控制缺失 + NOT_FOUND 层 + 检索明细 + 实质论证
        assertNull(EntryPatrolOrchestrator.evidenceGuard(parsed(
                "AUTH_BYPASS", "否", Collections.singletonList("NOT_FOUND"),
                "已检索 SecurityConfig/拦截器/web.xml 零命中", SOLID_EVIDENCE, "未知", "否")));
        // 拒绝：authz_present=未知（未完成控制存在性论证）
        assertNotNull(EntryPatrolOrchestrator.evidenceGuard(parsed(
                "AUTH_BYPASS", "未知", Collections.singletonList("NOT_FOUND"),
                "检索过", SOLID_EVIDENCE, "未知", "否")));
        // 拒绝：layers 为空（AUTH_BYPASS 仍要求——IDOR 已改为 ownership 门）
        assertNotNull(EntryPatrolOrchestrator.evidenceGuard(parsed(
                "AUTH_BYPASS", "否", Collections.<String>emptyList(), "", SOLID_EVIDENCE, "否", "否")));
        // 拒绝：仅 NOT_FOUND 且无检索明细（未证明已检索）
        assertNotNull(EntryPatrolOrchestrator.evidenceGuard(parsed(
                "AUTH_BYPASS", "否", Collections.singletonList("NOT_FOUND"), "", SOLID_EVIDENCE, "未知", "否")));
        // 拒绝：论证过短
        assertNotNull(EntryPatrolOrchestrator.evidenceGuard(parsed(
                "JWT_AUTH_BYPASS", "否", Collections.singletonList("NOT_FOUND"),
                "已检索", THIN_EVIDENCE, "未知", "否")));
    }

    @Test
    void nonAuthzFamilyRequiresSubstantiveSignal() {
        // 通过：客户端信任违例信号 + 实质论证
        assertNull(EntryPatrolOrchestrator.evidenceGuard(parsed(
                "WEAK_PASSWORD", "未知", Collections.<String>emptyList(), "",
                "口令以明文 equals 比较，无 BCrypt/摘要参与，拖库即泄露且存在时序侧信道",
                "未知", "是")));
        // 拒绝：三项信号全无「是」
        assertNotNull(EntryPatrolOrchestrator.evidenceGuard(parsed(
                "SESSION_FIXATION", "未知", Collections.<String>emptyList(), "",
                SOLID_EVIDENCE, "未知", "未知")));
        // 拒绝：论证过短
        assertNotNull(EntryPatrolOrchestrator.evidenceGuard(parsed(
                "BUSINESS_LOGIC", "未知", Collections.<String>emptyList(), "",
                THIN_EVIDENCE, "未知", "是")));
    }

    @Test
    void guardTreatsLayeredEvidenceWithSearchDetailAsPassing() {
        // 层级证据 + 检索明细齐全时护栏放行（与空 layers 对照的正例）
        assertNull(EntryPatrolOrchestrator.evidenceGuard(parsed(
                "AUTH_BYPASS", "否", Arrays.asList("NOT_FOUND"), "已检索 SecurityConfig/拦截器零命中",
                SOLID_EVIDENCE, "未知", "否")));
    }

    /**
     * 第三通道：控制本体无效（control_effective=否）——2026-11-03 项目 117 复核行归因补齐。
     * 控制面组件（拦截器/签名器本体）的缺陷论证形态：控制存在（authz=是）但实现可伪造/空转，
     * 曾因两条确认通道都不匹配被误降 review。
     */
    @Test
    void authzFamilyAcceptsControlInvalidChannel() {
        String controlInvalidEvidence = "签名密钥为随制品公开的硬编码常量且配置读取为死代码，"
                + "任何持有制品者可离线伪造合法签名，校验可被无条件绕过";
        // 通过：authz=是 + trust=否 + control_effective=否 + 实质论证（项目 117 签名拦截器形态）
        assertNull(EntryPatrolOrchestrator.evidenceGuard(parsed(
                "AUTH_BYPASS", "是", Collections.singletonList("INTERCEPTOR"),
                "已读 preHandle 源码：DEFAULT_SECRET 硬编码拼接 MD5",
                controlInvalidEvidence, "未知", "否", "否")));
        // 拒绝：control_effective 未评估（未知）——控制存在且未证明无效，不得确认
        assertNotNull(EntryPatrolOrchestrator.evidenceGuard(parsed(
                "AUTH_BYPASS", "是", Collections.singletonList("INTERCEPTOR"), "读过源码",
                controlInvalidEvidence, "未知", "否", "未知")));
        // 拒绝：老格式答案（无 control_effective 字段）行为不变
        assertNotNull(EntryPatrolOrchestrator.evidenceGuard(parsed(
                "AUTH_BYPASS", "是", Collections.singletonList("INTERCEPTOR"), "读过源码",
                controlInvalidEvidence, "未知", "否")));
        // 拒绝：通道命中但论证过短（证据下限对三条通道一致）
        assertNotNull(EntryPatrolOrchestrator.evidenceGuard(parsed(
                "AUTH_BYPASS", "是", Collections.singletonList("INTERCEPTOR"), "读过源码",
                THIN_EVIDENCE, "未知", "否", "否")));
        // IDOR 不受该通道影响（属主门独立）
        assertNotNull(EntryPatrolOrchestrator.evidenceGuard(parsed(
                "IDOR", "是", Collections.singletonList("INTERCEPTOR"), "读过源码",
                SOLID_EVIDENCE, "是", "否", "否")));
    }
}
