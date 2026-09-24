package com.codeaudit.code_audit_backend.analysis.plan;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/** S6/TODO-074：审计计划单元来源（INV-2：范围 ⊇ SAST 候选且含非 SAST 推导单元）。 */
public enum AuditPlanOrigin {
    SAST_FINDING,
    ENTRYPOINT,
    TRUST_BOUNDARY,
    CALLGRAPH_NEIGHBORHOOD,
    HIGH_RISK_HEURISTIC,
    INCREMENTAL_DIFF
}
