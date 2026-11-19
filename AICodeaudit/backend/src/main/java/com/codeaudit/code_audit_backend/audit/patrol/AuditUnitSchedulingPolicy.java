package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditScopeDefinition;
import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditFlowScopePlanner;
import com.codeaudit.code_audit_backend.model.AuditPlanUnitEntity;
import java.util.*;
import java.util.function.Function;

public final class AuditUnitSchedulingPolicy {
    public static final String VERSION = "flow-entry-round-robin/2.1";

    private AuditUnitSchedulingPolicy() { }

    static List<AuditPlanUnitEntity> order(List<AuditPlanUnitEntity> population,
            Function<AuditPlanUnitEntity, AuditScopeDefinition> frozenScope) {
        List<AuditPlanUnitEntity> entries = new ArrayList<AuditPlanUnitEntity>();
        List<AuditPlanUnitEntity> flows = new ArrayList<AuditPlanUnitEntity>();
        List<AuditPlanUnitEntity> discovery = new ArrayList<AuditPlanUnitEntity>();
        Set<String> keys = new HashSet<String>();
        for (AuditPlanUnitEntity unit : population) {
            if (unit == null || unit.getUnitKey() == null || !keys.add(unit.getUnitKey())) {
                throw new IllegalArgumentException("INVALID_SCHEDULING_POPULATION");
            }
            if (!unit.getUnitKey().startsWith("flow:")) entries.add(unit);
            else {
                AuditScopeDefinition scope = frozenScope.apply(unit);
                if (scope == null || !unit.getUnitKey().equals(scope.unitKey())) {
                    throw new IllegalArgumentException("SCHEDULING_SCOPE_MISMATCH");
                }
                scope.validate(scope.getSnapshotId());
                if ("FLOW_DISCOVERY".equals(scope.getKind()) && !AuditFlowScopePlanner.executableDiscovery(scope)) discovery.add(unit);
                else flows.add(unit);
            }
        }
        Comparator<AuditPlanUnitEntity> stable = Comparator.comparing(AuditPlanUnitEntity::getUnitKey);
        entries.sort(stable); flows.sort(stable); discovery.sort(stable);
        List<AuditPlanUnitEntity> result = new ArrayList<AuditPlanUnitEntity>(discovery);
        for (int index = 0; index < Math.max(entries.size(), flows.size()); index++) {
            if (index < flows.size()) result.add(flows.get(index));
            if (index < entries.size()) result.add(entries.get(index));
        }
        return result;
    }
}
