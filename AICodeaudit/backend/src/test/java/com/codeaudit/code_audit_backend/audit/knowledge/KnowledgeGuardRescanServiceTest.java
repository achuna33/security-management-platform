package com.codeaudit.code_audit_backend.audit.knowledge;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
import com.codeaudit.code_audit_backend.repository.ProjectKnowledgeRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** 守门规则收紧后的存量回扫（方案 §4.3）：命中的 ACTIVE 行置 STALE 并记事件，不删除。 */
class KnowledgeGuardRescanServiceTest {

    private ProjectKnowledge hit;
    private ProjectKnowledge clean;
    private ProjectKnowledge alreadyStale;
    private ProjectKnowledgeRepository repository;
    private AiAuditLogService logService;
    private KnowledgeGuardRescanService rescan;

    private void setUp() {
        hit = fact(1L, "鉴权层级", "项目无鉴权/授权层，接口为匿名可达");
        clean = fact(2L, "身份来源", "会话身份取自服务端 CurrentUserHolder");
        alreadyStale = fact(3L, "旧行", "项目无鉴权层");
        alreadyStale.setStatus(ProjectKnowledge.Status.STALE);
        repository = mock(ProjectKnowledgeRepository.class);
        logService = mock(AiAuditLogService.class);
        when(repository.findByStatusOrderByIdAsc(ProjectKnowledge.Status.ACTIVE))
                .thenReturn(Arrays.asList(hit, clean, alreadyStale));
        when(repository.save(any(ProjectKnowledge.class))).thenAnswer(invocation -> invocation.getArgument(0));
        rescan = new KnowledgeGuardRescanService(new ProjectKnowledgeService(repository), repository, logService);
    }

    @Test
    void rescanStalesHitsAndRecordsEvent() {
        setUp();
        assertEquals(1, rescan.rescan());
        assertEquals(ProjectKnowledge.Status.STALE, hit.getStatus());
        assertEquals(ProjectKnowledge.Status.ACTIVE, clean.getStatus());
        // 不删除：只改状态
        verify(repository, never()).deleteAll(any(Iterable.class));
        verify(repository, never()).deleteByProjectId(any());
        ArgumentCaptor<AiAuditLogRecord> captor = ArgumentCaptor.forClass(AiAuditLogRecord.class);
        verify(logService).record(captor.capture());
        AiAuditLogRecord event = captor.getValue();
        assertEquals(AiAuditLogEventType.KNOWLEDGE_GUARD_RESCAN, event.getEventType());
        assertEquals(AiAuditLogEventType.STATUS_SUCCESS, event.getStatus());
        assertEquals(3, event.getDetails().get("scanned"));
        assertEquals(1, event.getDetails().get("staleCount"));
    }

    @Test
    void rescanWithoutNewHitsRecordsNoEvent() {
        setUp();
        when(repository.findByStatusOrderByIdAsc(ProjectKnowledge.Status.ACTIVE))
                .thenReturn(Collections.singletonList(clean));
        assertEquals(0, rescan.rescan());
        assertEquals(ProjectKnowledge.Status.ACTIVE, clean.getStatus());
        verifyNoInteractions(logService);
    }

    @Test
    void rescanIsIdempotent() {
        setUp();
        assertEquals(1, rescan.rescan());
        // 已是 STALE 的行不再进入候选：第二次回扫没有新命中
        when(repository.findByStatusOrderByIdAsc(ProjectKnowledge.Status.ACTIVE))
                .thenReturn(Arrays.asList(hit, clean).subList(1, 2));
        assertEquals(0, rescan.rescan());
    }

    @Test
    void repositoryFailureIsRecordedAsFailedEvent() {
        repository = mock(ProjectKnowledgeRepository.class);
        logService = mock(AiAuditLogService.class);
        when(repository.findByStatusOrderByIdAsc(ProjectKnowledge.Status.ACTIVE))
                .thenThrow(new RuntimeException("db down"));
        rescan = new KnowledgeGuardRescanService(new ProjectKnowledgeService(repository), repository, logService);
        assertEquals(0, rescan.rescan());
        ArgumentCaptor<AiAuditLogRecord> captor = ArgumentCaptor.forClass(AiAuditLogRecord.class);
        verify(logService).record(captor.capture());
        assertEquals(AiAuditLogEventType.STATUS_FAILED, captor.getValue().getStatus());
        assertEquals("GUARD_RESCAN_FAILED", captor.getValue().getErrorCode());
    }

    @Test
    void unwiredServiceDoesNothing() {
        KnowledgeGuardRescanService unwired = new KnowledgeGuardRescanService(null, null, null);
        unwired.onApplicationReady();
        assertEquals(0, unwired.rescan());
    }

    @Test
    void startupHookRunsAsynchronously() {
        setUp();
        rescan.onApplicationReady();
        verify(logService, org.mockito.Mockito.timeout(5000)).record(any(AiAuditLogRecord.class));
    }

    private static ProjectKnowledge fact(Long id, String title, String content) {
        ProjectKnowledge knowledge = new ProjectKnowledge();
        knowledge.setId(id);
        knowledge.setProjectId(7L);
        knowledge.setKind(ProjectKnowledge.Kind.ARCH_FACT);
        knowledge.setTitle(title);
        knowledge.setContent(content);
        knowledge.setOrigin(ProjectKnowledge.Origin.AGENT_DISTILL);
        knowledge.setStatus(ProjectKnowledge.Status.ACTIVE);
        return knowledge;
    }
}
