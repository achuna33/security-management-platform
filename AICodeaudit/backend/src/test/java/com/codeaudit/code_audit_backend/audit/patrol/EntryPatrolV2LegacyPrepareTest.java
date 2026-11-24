package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanService;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditConcurrencyGovernor;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.ai.evidence.AssessmentPublicationDispatcher;
import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditUnitExecutionService;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.repository.AuditEvidenceSnapshotRepository;
import com.codeaudit.code_audit_backend.repository.AuditPlanRepository;
import com.codeaudit.code_audit_backend.repository.AuditPlanUnitRepository;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.scan.inventory.EvidenceSnapshotBuilder;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * TODO-228 / W4：LEGACY 契约的巡检不依赖项目「AI 审计」开关。
 *
 * <p>产品决策（见 {@code EntryPatrolAutoListenerTest}）：项目巡检开关显式 TRUE 时，即使 AI 审计
 * 关闭也发起巡检。但契约前置检查对所有模式都要求 AI 审计开启——LEGACY 项目的自动巡检因此
 * 必然失败（实测项目 #226：作业 158 记 failed、0 入口，报 AUDIT_CONTRACT_FREEZE_FAILED）。
 * V2 模式依赖项目 AI 模型与预算绑定，仍要求 AI 审计开启。</p>
 */
@ExtendWith(MockitoExtension.class)
class EntryPatrolV2LegacyPrepareTest {

    @Mock private ProjectConfigRepository configurations;
    @Mock private AuditEvidenceSnapshotRepository snapshots;
    @Mock private EvidenceSnapshotBuilder evidence;
    @Mock private AuditPlanRepository planRepository;
    @Mock private AuditPlanUnitRepository units;
    @Mock private AuditPlanService plans;
    @Mock private AuditUnitExecutionService execution;
    @Mock private AssessmentPublicationDispatcher publisher;
    @Mock private SkillEngineInvoker invoker;
    @Mock private AiAuditConcurrencyGovernor governor;

    private EntryPatrolV2Coordinator coordinator;

    @BeforeEach
    void setUp() {
        coordinator = new EntryPatrolV2Coordinator(configurations, snapshots, evidence, planRepository, units,
                plans, execution, publisher, invoker, governor, new ObjectMapper());
    }

    @Test
    void legacyContractDoesNotRequireProjectAiAuditSwitch() throws Exception {
        ProjectConfig config = new ProjectConfig();
        config.setAiAuditEnabled(Boolean.FALSE);
        config.setAiAuditContractMode("LEGACY");
        when(configurations.findByProjectId(7L)).thenReturn(config);

        EntryPatrolV2Coordinator.FrozenJob frozen = coordinator.prepare(7L, 158L, null, null);

        assertEquals("LEGACY", frozen.getMode());
        verifyNoInteractions(snapshots, evidence, plans, execution, publisher, invoker, governor);
    }

    @Test
    void v2ContractsStillRequireProjectAiAuditSwitch() {
        ProjectConfig config = new ProjectConfig();
        config.setAiAuditEnabled(Boolean.FALSE);
        config.setAiAuditContractMode("SHADOW_V2");
        when(configurations.findByProjectId(7L)).thenReturn(config);

        IllegalStateException error = assertThrows(IllegalStateException.class,
                () -> coordinator.prepare(7L, 159L, null, null));
        assertEquals("AI_AUDIT_DISABLED", error.getMessage());
        verifyNoInteractions(snapshots, evidence, plans, execution, publisher, invoker, governor);
    }
}
