package com.codeaudit.code_audit_backend.audit.ai.skill;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.component.ComponentPersistenceService;
import com.codeaudit.code_audit_backend.component.ComponentVulnerabilityAiBridgeService;
import com.codeaudit.code_audit_backend.component.ResolvedDependency;
import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import com.codeaudit.code_audit_backend.dto.ComponentRiskFindingDTO;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.Mockito;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 对话技能扫描快照落库：幂等任务复用、契约映射（severity/resolutionSource）、
 * persistScan 调用参数、AI 队列门控、失败开放。
 */
@ExtendWith(MockitoExtension.class)
class ChatSkillScanIngestServiceTest {

    @Mock
    private ComponentPersistenceService persistenceService;
    @Mock
    private ComponentVulnerabilityAiBridgeService bridgeService;
    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private ProjectService projectService;
    @Mock
    private ProjectConfigService projectConfigService;
    @Mock
    private AiAuditLogService aiAuditLogService;
    @Mock
    private ScaRuntimeConfig scaRuntimeConfig;

    private ChatSkillScanIngestService service;

    @BeforeEach
    void setUp() {
        service = new ChatSkillScanIngestService(persistenceService, bridgeService,
                auditTaskRepository, projectService, projectConfigService, scaRuntimeConfig,
                aiAuditLogService);
    }

    private static ChatSkillPromptEnricher.ChatSkillHit hitWithIngest(Map<String, Object> ingestData) {
        ChatSkillPromptEnricher.ChatSkillHit hit =
                new ChatSkillPromptEnricher.ChatSkillHit("section", "java", false);
        hit.getSkillIds().add("dependency-vuln-scan");
        hit.setIngestData(ingestData);
        return hit;
    }

    private static Map<String, Object> ingestPayload() {
        Map<String, Object> comp = new LinkedHashMap<>();
        comp.put("ecosystem", "Maven");
        comp.put("packageName", "com.h2database:h2");
        comp.put("version", "2.1.214");
        comp.put("scope", "runtime");
        comp.put("direct", true);
        comp.put("versionResolved", true);
        comp.put("resolutionSource", "bom");
        comp.put("sourcePath", "Vul/pom.xml");
        Map<String, Object> finding = new LinkedHashMap<>();
        finding.put("ecosystem", "Maven");
        finding.put("packageName", "com.h2database:h2");
        finding.put("version", "2.1.214");
        finding.put("vulnId", "GHSA-22wj-vf5f-wrvj");
        finding.put("cveIds", Collections.singletonList("CVE-2022-45868"));
        finding.put("severity", "高危");
        finding.put("summary", "password exposure");
        finding.put("cvssScore", 7.8);
        finding.put("detailsUrl", "https://osv.dev/vulnerability/GHSA-22wj-vf5f-wrvj");
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("components", Collections.singletonList(comp));
        payload.put("findings", Collections.singletonList(finding));
        return payload;
    }

    private void stubTaskFlow(boolean existingTask) {
        when(projectService.getProjectEntityById(61L)).thenReturn(null);
        Mockito.lenient().when(projectConfigService.getProjectConfigByProjectId(61L)).thenReturn(null);
        if (existingTask) {
            AuditTask task = new AuditTask();
            task.setId(909L);
            when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc("chat-sca-61-dependency-vuln-scan"))
                    .thenReturn(Optional.of(task));
            when(auditTaskRepository.save(any(AuditTask.class))).thenAnswer(inv -> inv.getArgument(0));
        } else {
            when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc(any()))
                    .thenReturn(Optional.empty());
            when(auditTaskRepository.save(any(AuditTask.class))).thenAnswer(inv -> {
                AuditTask t = inv.getArgument(0);
                t.setId(777L);
                return t;
            });
        }
        Mockito.lenient().when(scaRuntimeConfig.isSyncToAiQueue()).thenReturn(false);
    }

    @Test
    void ingestPersistsSnapshotAndMapsContract() {
        stubTaskFlow(false);
        ChatSkillPromptEnricher.ChatSkillHit hit = hitWithIngest(ingestPayload());

        ChatSkillScanIngestService.IngestSummary summary = service.ingest(61L, 5L, hit);

        assertNotNull(summary);
        assertEquals(777L, summary.getTaskId().longValue());
        assertEquals(1, summary.getComponents());
        assertEquals(1, summary.getVulns());
        ArgumentCaptor<List> depsCaptor = ArgumentCaptor.forClass(List.class);
        ArgumentCaptor<Map> findingsCaptor = ArgumentCaptor.forClass(Map.class);
        verify(persistenceService).persistScan(eq(61L), eq(777L), depsCaptor.capture(),
                findingsCaptor.capture(), any());
        List<ResolvedDependency> deps = depsCaptor.getValue();
        assertEquals(1, deps.size());
        assertEquals("bom", deps.get(0).getResolutionSource());
        assertEquals("runtime", deps.get(0).getScope());
        List<ComponentRiskFindingDTO> dtos = new ArrayList<ComponentRiskFindingDTO>(
                (List<ComponentRiskFindingDTO>) (List<?>) findingsCaptor.getValue().values().iterator().next());
        assertEquals("HIGH", dtos.get(0).getSeverity(), "中文严重度应映射为平台域值");
        assertEquals("GHSA-22wj-vf5f-wrvj", dtos.get(0).getVulnId());
        verify(bridgeService, never()).syncTaskToAiQueue(anyLong(), anyLong());
        verify(aiAuditLogService).record(any(AiAuditLogRecord.class));
    }

    @Test
    void ingestReusesSnapshotTaskByIdempotencyKey() {
        stubTaskFlow(true);
        ChatSkillPromptEnricher.ChatSkillHit hit = hitWithIngest(ingestPayload());

        ChatSkillScanIngestService.IngestSummary summary = service.ingest(61L, 5L, hit);

        assertEquals(909L, summary.getTaskId().longValue(), "已存在任务应复用（替换快照语义）");
        ArgumentCaptor<AuditTask> taskCaptor = ArgumentCaptor.forClass(AuditTask.class);
        verify(auditTaskRepository).save(taskCaptor.capture());
        assertEquals(AuditTask.TaskStatus.success, taskCaptor.getValue().getStatus());
        assertNotNull(taskCaptor.getValue().getEndTime());
    }

    @Test
    void ingestSyncsAiQueueWhenGateEnabled() {
        stubTaskFlow(false);
        when(scaRuntimeConfig.isSyncToAiQueue()).thenReturn(true);
        when(bridgeService.syncTaskToAiQueue(61L, 777L)).thenReturn(1);

        service.ingest(61L, 5L, hitWithIngest(ingestPayload()));

        verify(bridgeService).syncTaskToAiQueue(61L, 777L);
    }

    @Test
    void ingestFailsOpenWithoutIngestData() {
        assertNull(service.ingest(61L, 5L, hitWithIngest(null)));
        assertNull(service.ingest(61L, 5L, null));
        assertNull(service.ingest(null, 5L, hitWithIngest(ingestPayload())));
        verify(persistenceService, never()).persistScan(anyLong(), anyLong(), any(), any(), any());
    }

    @Test
    void ingestFailsOpenOnPersistenceError() {
        stubTaskFlow(false);
        when(persistenceService.persistScan(anyLong(), anyLong(), any(), any(), any()))
                .thenThrow(new IllegalStateException("db down"));

        ChatSkillScanIngestService.IngestSummary summary = service.ingest(61L, 5L,
                hitWithIngest(ingestPayload()));

        assertNull(summary, "落库异常应失败开放返回 null");
        verify(aiAuditLogService).record(any(AiAuditLogRecord.class));
    }

    @Test
    void snapshotTaskMarkedChatSnapshotOnCreate() {
        stubTaskFlow(false);

        service.ingest(61L, 5L, hitWithIngest(ingestPayload()));

        ArgumentCaptor<AuditTask> taskCaptor = ArgumentCaptor.forClass(AuditTask.class);
        verify(auditTaskRepository).save(taskCaptor.capture());
        assertEquals(AuditTask.TaskKind.CHAT_SNAPSHOT, taskCaptor.getValue().getTaskKind());
    }

    @Test
    void snapshotTaskKindOverwrittenOnReuse() {
        // 存量快照任务（TODO-114 迁移前的旧行，taskKind 缺省 SCAN）复用时必须覆盖为 CHAT_SNAPSHOT
        stubTaskFlow(true);
        AuditTask existing = new AuditTask();
        existing.setId(909L);
        existing.setTaskKind(AuditTask.TaskKind.SCAN);
        when(auditTaskRepository.findTopByIdempotencyKeyOrderByIdDesc("chat-sca-61-dependency-vuln-scan"))
                .thenReturn(Optional.of(existing));

        service.ingest(61L, 5L, hitWithIngest(ingestPayload()));

        ArgumentCaptor<AuditTask> taskCaptor = ArgumentCaptor.forClass(AuditTask.class);
        verify(auditTaskRepository).save(taskCaptor.capture());
        assertEquals(AuditTask.TaskKind.CHAT_SNAPSHOT, taskCaptor.getValue().getTaskKind());
    }

    @Test
    void severityNormalizationCoversChineseAndAliases() {
        assertEquals("CRITICAL", ChatSkillScanIngestService.normalizeSeverity("严重"));
        assertEquals("HIGH", ChatSkillScanIngestService.normalizeSeverity("high"));
        assertEquals("MEDIUM", ChatSkillScanIngestService.normalizeSeverity("MODERATE"));
        assertEquals("LOW", ChatSkillScanIngestService.normalizeSeverity("低危"));
        assertEquals("LOW", ChatSkillScanIngestService.normalizeSeverity(null));
        assertEquals("LOW", ChatSkillScanIngestService.normalizeSeverity("  "));
    }
}
