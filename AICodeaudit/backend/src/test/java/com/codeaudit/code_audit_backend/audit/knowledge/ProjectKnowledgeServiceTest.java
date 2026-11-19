package com.codeaudit.code_audit_backend.audit.knowledge;

import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
import com.codeaudit.code_audit_backend.repository.ProjectKnowledgeRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.Mockito;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ProjectKnowledgeServiceTest {

    @Mock
    ProjectKnowledgeRepository repository;

    private ProjectKnowledge entry(ProjectKnowledge.Kind kind, String title, String content) {
        ProjectKnowledge knowledge = new ProjectKnowledge();
        knowledge.setProjectId(1L);
        knowledge.setKind(kind);
        knowledge.setTitle(title);
        knowledge.setContent(content);
        knowledge.setOrigin(ProjectKnowledge.Origin.DETERMINISTIC);
        return knowledge;
    }

    @Test
    void recordAcceptsDescriptiveFact() {
        when(repository.findByProjectIdAndKindAndTitle(anyLong(), any(), any()))
                .thenReturn(Optional.empty());
        when(repository.countByProjectId(anyLong())).thenReturn(0L);
        ProjectKnowledgeService service = new ProjectKnowledgeService(repository);
        assertTrue(service.record(entry(ProjectKnowledge.Kind.ARCH_FACT,
                "鉴权层级", "鉴权发生在 AuthInterceptor（INTERCEPTOR 层），覆盖 /api/**")));
        ArgumentCaptor<ProjectKnowledge> captor = ArgumentCaptor.forClass(ProjectKnowledge.class);
        verify(repository).save(captor.capture());
        assertEquals(ProjectKnowledge.Status.ACTIVE, captor.getValue().getStatus());
    }

    @Test
    void recordRejectsEvaluativeLanguage() {
        ProjectKnowledgeService service = new ProjectKnowledgeService(repository);
        assertFalse(service.record(entry(ProjectKnowledge.Kind.ARCH_FACT,
                "鉴权评价", "该项目鉴权体系完备")));
        verify(repository, never()).save(any(ProjectKnowledge.class));
    }

    @Test
    void recordRejectsDistillWithoutEvidence() {
        ProjectKnowledgeService service = new ProjectKnowledgeService(repository);
        ProjectKnowledge distill = entry(ProjectKnowledge.Kind.ARCH_FACT,
                "金额取值来源", "订单金额由服务端定价表查询");
        distill.setOrigin(ProjectKnowledge.Origin.AGENT_DISTILL);
        distill.setEvidenceRefs(null);
        assertFalse(service.record(distill));
        verify(repository, never()).save(any(ProjectKnowledge.class));
    }

    @Test
    void recordUpsertsSameKeyInPlace() {
        ProjectKnowledge existing = entry(ProjectKnowledge.Kind.AUTHZ_CONTROL, "鉴权控制注册", "旧内容");
        when(repository.findByProjectIdAndKindAndTitle(anyLong(), any(), eq("鉴权控制注册")))
                .thenReturn(Optional.of(existing));
        when(repository.countByProjectId(anyLong())).thenReturn(0L);
        ProjectKnowledgeService service = new ProjectKnowledgeService(repository);
        ProjectKnowledge updated = entry(ProjectKnowledge.Kind.AUTHZ_CONTROL, "鉴权控制注册",
                "新内容：INTERCEPTOR 2 条");
        assertTrue(service.record(updated));
        ArgumentCaptor<ProjectKnowledge> captor = ArgumentCaptor.forClass(ProjectKnowledge.class);
        verify(repository).save(captor.capture());
        assertEquals("新内容：INTERCEPTOR 2 条", captor.getValue().getContent());
        assertEquals(ProjectKnowledge.Status.ACTIVE, captor.getValue().getStatus());
    }

    @Test
    void activeFactsSegmentRendersNumberedItems() {
        ProjectKnowledge a = entry(ProjectKnowledge.Kind.AUTHZ_CONTROL, "鉴权控制注册",
                "INTERCEPTOR 覆盖 /api/**");
        ProjectKnowledge b = entry(ProjectKnowledge.Kind.ARCH_FACT, "身份来源",
                "会话身份取自 HttpSession 属性");
        b.setOrigin(ProjectKnowledge.Origin.AGENT_DISTILL);
        when(repository.findByProjectIdAndStatusOrderByUpdatedAtDesc(1L, ProjectKnowledge.Status.ACTIVE))
                .thenReturn(Arrays.asList(a, b));
        ProjectKnowledgeService service = new ProjectKnowledgeService(repository);
        String segment = service.activeFactsSegment(1L);
        assertNotNull(segment);
        assertTrue(segment.contains("以调用链为准"));
        assertTrue(segment.contains("[鉴权控制|确定性提取]"));
        assertTrue(segment.contains("来源未绑定，仅作历史检索线索"));
        assertTrue(segment.contains("不证明当前入口的控制、政策或有效性"));
        assertTrue(segment.contains("[架构事实|批次蒸馏]"));
        assertTrue(segment.contains("1."));
        assertTrue(segment.contains("2."));
    }

    @Test
    void activeFactsSegmentNullWhenEmptyOrUnwired() {
        when(repository.findByProjectIdAndStatusOrderByUpdatedAtDesc(2L, ProjectKnowledge.Status.ACTIVE))
                .thenReturn(Collections.<ProjectKnowledge>emptyList());
        ProjectKnowledgeService service = new ProjectKnowledgeService(repository);
        assertNull(service.activeFactsSegment(2L));
        assertNull(new ProjectKnowledgeService(null).activeFactsSegment(1L));
    }

    @Test
    void markStaleIfSourceChangedMarksMismatchAndMissing() {
        ProjectKnowledge matching = entry(ProjectKnowledge.Kind.ARCH_FACT, "一致", "内容");
        matching.setSourceFile("a.java");
        matching.setFileHash("h1");
        ProjectKnowledge changed = entry(ProjectKnowledge.Kind.ARCH_FACT, "已变", "内容");
        changed.setSourceFile("b.java");
        changed.setFileHash("h2");
        ProjectKnowledge gone = entry(ProjectKnowledge.Kind.ARCH_FACT, "已删", "内容");
        gone.setSourceFile("c.java");
        gone.setFileHash("h3");
        ProjectKnowledge noAnchor = entry(ProjectKnowledge.Kind.AUTHZ_CONTROL, "汇总", "内容");
        noAnchor.setSourceFile("d.java");
        noAnchor.setFileHash(null);
        when(repository.findByProjectIdAndStatusAndSourceFileIsNotNull(1L, ProjectKnowledge.Status.ACTIVE))
                .thenReturn(Arrays.asList(matching, changed, gone, noAnchor));
        ProjectKnowledgeService service = new ProjectKnowledgeService(repository);
        int stale = service.markStaleIfSourceChanged(1L, file ->
                "a.java".equals(file) ? "h1" : ("b.java".equals(file) ? "h9" : null));
        assertEquals(2, stale);
        assertEquals(ProjectKnowledge.Status.ACTIVE, matching.getStatus());
        assertEquals(ProjectKnowledge.Status.STALE, changed.getStatus());
        assertEquals(ProjectKnowledge.Status.STALE, gone.getStatus());
        // 无指纹锚（fileHash=null）的项目级汇总不判失效
        assertEquals(ProjectKnowledge.Status.ACTIVE, noAnchor.getStatus());
    }

    @Test
    void recordSwallowsRepositoryFailure() {
        when(repository.findByProjectIdAndKindAndTitle(anyLong(), any(), any()))
                .thenThrow(new RuntimeException("db down"));
        ProjectKnowledgeService service = new ProjectKnowledgeService(repository);
        assertFalse(service.record(entry(ProjectKnowledge.Kind.ARCH_FACT, "t", "描述性内容")));
        List<ProjectKnowledge> empty = service.list(1L);
        assertTrue(empty.isEmpty());
    }
}
