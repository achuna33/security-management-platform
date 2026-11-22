package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditScopeDefinition;
import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditFlowScopePlanner;
import com.codeaudit.code_audit_backend.model.AuditPlanUnitEntity;
import java.util.*;
import java.util.function.Function;

/**
 * v2 单元调度顺序：入口 / FLOW / AUTHORIZATION_OPERATION 三路公平轮转（§12），
 * 避免新增授权操作单元挤占原有审计范围；discovery 债务单元最先（不可执行，快速留痕）。
 * 版本进入 FrozenJob.dispatchPolicyVersion 与 schedulingDigest；混合版本节点拒绝执行。
 */
public final class AuditUnitSchedulingPolicy {
    public static final String VERSION = "flow-entry-authz-round-robin/3.0";

    private AuditUnitSchedulingPolicy() { }

    static List<AuditPlanUnitEntity> order(List<AuditPlanUnitEntity> population,
            Function<AuditPlanUnitEntity, AuditScopeDefinition> frozenScope) {
        List<AuditPlanUnitEntity> entries = new ArrayList<AuditPlanUnitEntity>();
        List<AuditPlanUnitEntity> flows = new ArrayList<AuditPlanUnitEntity>();
        List<AuditPlanUnitEntity> discovery = new ArrayList<AuditPlanUnitEntity>();
        List<AuditPlanUnitEntity> authorizations = new ArrayList<AuditPlanUnitEntity>();
        Set<String> keys = new HashSet<String>();
        for (AuditPlanUnitEntity unit : population) {
            if (unit == null || unit.getUnitKey() == null || !keys.add(unit.getUnitKey())) {
                throw new IllegalArgumentException("INVALID_SCHEDULING_POPULATION");
            }
            if (!unit.getUnitKey().startsWith("flow:") && !unit.getUnitKey().startsWith("authz:")) {
                entries.add(unit);
                continue;
            }
            AuditScopeDefinition scope = frozenScope.apply(unit);
            if (scope == null || !unit.getUnitKey().equals(scope.unitKey())) {
                throw new IllegalArgumentException("SCHEDULING_SCOPE_MISMATCH");
            }
            scope.validate(scope.getSnapshotId());
            if (unit.getUnitKey().startsWith("authz:")) {
                if (!AuditScopeDefinition.AUTHZ_VERSION.equals(scope.getVersion())
                        || !"AUTHORIZATION_OPERATION".equals(scope.getKind())) {
                    throw new IllegalArgumentException("SCHEDULING_AUTHZ_SCOPE_INVALID");
                }
                authorizations.add(unit);
            } else if ("FLOW_DISCOVERY".equals(scope.getKind()) && !AuditFlowScopePlanner.executableDiscovery(scope)) {
                discovery.add(unit);
            } else {
                flows.add(unit);
            }
        }
        Comparator<AuditPlanUnitEntity> stable = Comparator.comparing(AuditPlanUnitEntity::getUnitKey);
        entries.sort(stable); flows.sort(stable); discovery.sort(stable); authorizations.sort(stable);
        List<AuditPlanUnitEntity> result = new ArrayList<AuditPlanUnitEntity>(discovery);
        for (int index = 0; index < Math.max(Math.max(entries.size(), flows.size()), authorizations.size()); index++) {
            if (index < flows.size()) result.add(flows.get(index));
            if (index < entries.size()) result.add(entries.get(index));
            if (index < authorizations.size()) result.add(authorizations.get(index));
        }
        return result;
    }
}
