package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.scan.inventory.EntryInventoryService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelQueryService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.mock;

/**
 * TODO-226 / W0-2：一审 confirmed（主行、关联层行、情报 pass 共用同一回写点）落库后
 * 结论列只写白名单规范值「存在漏洞！」——读侧归一口径与命中缺陷轨道一致。
 */
@ExtendWith(MockitoExtension.class)
class EntryPatrolConclusionWriteBackTest {

    @Mock private VulnerabilityRepository vulnerabilityRepository;

    private EntryPatrolOrchestrator orchestrator;

    @BeforeEach
    void setUp() {
        orchestrator = new EntryPatrolOrchestrator(mock(EntryInventoryService.class),
                mock(ProjectConfigService.class), mock(FindingEvidencePersistenceService.class),
                mock(SkillEngineInvoker.class), mock(EntryPatrolResultRepository.class),
                vulnerabilityRepository, mock(VulnIntelQueryService.class));
    }

    @Test
    void firstStageConfirmationWritesCanonicalConclusionAndLeavesDescriptionAlone() {
        Vulnerability row = new Vulnerability();
        row.setId(700L);
        row.setDescription("一审风险论证");
        when(vulnerabilityRepository.findById(700L)).thenReturn(Optional.of(row));
        when(vulnerabilityRepository.save(row)).thenAnswer(invocation -> invocation.getArgument(0));

        ReflectionTestUtils.invokeMethod(orchestrator, "writeBackConclusion", 700L);

        assertEquals(AiAuditAnswerParser.CONCLUSION_VULNERABLE, row.getAiAuditConclusion());
        assertEquals("一审风险论证", row.getDescription());
        verify(vulnerabilityRepository).save(row);
    }
}
