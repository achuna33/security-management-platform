package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.analysis.DiscoverySources;

/**
 * 漏洞甄别口径——「需 LLM 鉴别的 SAST 候选」判定的单一事实源。
 *
 * <p>控制缺失型（越权/鉴权绕过/会话固定等）没有 sink 可言，污点三段论结构性不适用；
 * SAST 行级检测器只能按文本模式产出候选，落库默认 CANDIDATE（静态刻度 0.45），低于
 * 批量 AI 审计默认阈值 0.5——常规批次空转，候选以「未审查」形态挂在漏洞列表里。</p>
 *
 * <p>同一判定同时供给两处消费面，二者必须同真同假（漂移即出现「关闭时看不见、开启后
 * 也没人审」的静默丢失）：</p>
 * <ul>
 *   <li>展示侧：项目关闭 AI 审计（aiAuditEnabled=false）时，这类候选不在前端展示；</li>
 *   <li>准入侧：{@link HitDefectAuditOrchestrator#selectCandidates} 对其旁路置信度阈值，
 *       保证开启后一定进入 LLM 鉴别。</li>
 * </ul>
 *
 * <p>范式清单不在此维护——见 {@link AuditParadigmRouting#isControlParadigm}。</p>
 */
public final class DefectScreeningPolicy {

    private DefectScreeningPolicy() {
    }

    /**
     * 是否为「需 LLM 鉴别的 SAST 候选」：SAST 产出（discovery_source 空值按 SAST）且类型属控制范式。
     * 巡检/合并来源（LLM/HYBRID）的行不在此列——它们自身已带 Agent 结论。
     *
     * @param vulnType 漏洞类型名（大小写不敏感；null/空视为否）
     * @param discoverySource 发现来源（NULL/空按 SAST，与 {@link DiscoverySources#resolve} 同口径）
     */
    public static boolean requiresLlmScreening(String vulnType, String discoverySource) {
        return DiscoverySources.SAST.equals(DiscoverySources.resolve(discoverySource))
                && AuditParadigmRouting.isControlParadigm(vulnType);
    }
}
