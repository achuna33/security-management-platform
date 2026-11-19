package com.codeaudit.code_audit_backend.analysis.plan;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/** S6/TODO-074：审计计划单元来源（INV-2：范围 ⊇ SAST 候选且含非 SAST 推导单元）。 */
public enum AuditPlanOrigin {
    SAST_FINDING,
    ENTRYPOINT,
    BUSINESS_FLOW,
    TRUST_BOUNDARY,
    CALLGRAPH_NEIGHBORHOOD,
    HIGH_RISK_HEURISTIC,
    INCREMENTAL_DIFF,
    /**
     * TODO-161/A3：巡检（AI_MEM）发现作为计划单元——discovery_source='LLM' 的漏洞行。
     * 非 mandatory（复核策略随 A5/TODO-163 接入，本期只保证枚举与台账可见）；
     * HYBRID 合并行仍记 SAST_FINDING（mandatory——主行承载 SAST 证据锚点，INV-1 义务优先）。
     */
    LLM_FINDING
}
