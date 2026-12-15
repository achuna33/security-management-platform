package com.codeaudit.code_audit_backend.audit.knowledge;

import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
import com.codeaudit.code_audit_backend.repository.ProjectKnowledgeRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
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
    void recordRejectsMissingControlAssertion() {
        // 存量库反例（id=132）：黑名单拦不住的缺失断言，会被注入后续控制范式审计
        ProjectKnowledgeService service = new ProjectKnowledgeService(repository);
        assertFalse(service.record(entry(ProjectKnowledge.Kind.ARCH_FACT,
                "鉴权层级", "项目无鉴权/授权层，接口为匿名可达")));
        assertFalse(service.record(entry(ProjectKnowledge.Kind.ARCH_FACT,
                "地图查询入口", "方法 c 未标注 @RequiresRoles/@RequiresPermissions 注解")));
        verify(repository, never()).save(any(ProjectKnowledge.class));
    }

    @Test
    void recordRejectsWhenTitleIsFlaggedButContentIsClean() {
        ProjectKnowledgeService service = new ProjectKnowledgeService(repository);
        assertFalse(service.record(entry(ProjectKnowledge.Kind.ARCH_FACT,
                "疑似缺少校验的入口", "导出入口为 POST /export")));
        verify(repository, never()).save(any(ProjectKnowledge.class));
    }

    @Test
    void activeFactsSegmentNullWhenInjectionDisabled() {
        ProjectKnowledgeService service = new ProjectKnowledgeService(repository);
        service.setInjectEnabled(true);
        when(repository.findByProjectIdAndStatusOrderByUpdatedAtDesc(1L, ProjectKnowledge.Status.ACTIVE))
                .thenReturn(Collections.singletonList(
                        entry(ProjectKnowledge.Kind.ARCH_FACT, "身份来源", "会话身份取自 HttpSession 属性")));
        assertNotNull(service.activeFactsSegment(1L));
        // 注入开关关闭：已有知识不再进入任何审计提示词（回滚与对照测量）
        service.setInjectEnabled(false);
        assertNull(service.activeFactsSegment(1L));
        verify(repository, times(1)).findByProjectIdAndStatusOrderByUpdatedAtDesc(1L, ProjectKnowledge.Status.ACTIVE);
    }

    @Test
    void markStaleByGuardFlagsOnlyActiveHits() {
        ProjectKnowledge hit = entry(ProjectKnowledge.Kind.ARCH_FACT, "鉴权层级", "项目无鉴权/授权层");
        ProjectKnowledge clean = entry(ProjectKnowledge.Kind.ARCH_FACT, "身份来源", "会话身份取自 HttpSession 属性");
        ProjectKnowledge alreadyStale = entry(ProjectKnowledge.Kind.ARCH_FACT, "旧行", "项目无鉴权层");
        alreadyStale.setStatus(ProjectKnowledge.Status.STALE);
        ProjectKnowledgeService service = new ProjectKnowledgeService(repository);
        int stale = service.markStaleByGuard(Arrays.asList(hit, clean, alreadyStale));
        assertEquals(1, stale);
        assertEquals(ProjectKnowledge.Status.STALE, hit.getStatus());
        assertEquals(ProjectKnowledge.Status.ACTIVE, clean.getStatus());
        // 回扫幂等：已是 STALE 的不再动（不重复保存）
        verify(repository, times(1)).save(hit);
        assertEquals(0, service.markStaleByGuard(Collections.<ProjectKnowledge>emptyList()));
        assertEquals(0, service.markStaleByGuard(null));
    }

    @Test
    void markStaleByGuardKeepsGoingWhenOneSaveFails() {
        ProjectKnowledge first = entry(ProjectKnowledge.Kind.ARCH_FACT, "a", "项目无鉴权层");
        ProjectKnowledge second = entry(ProjectKnowledge.Kind.ARCH_FACT, "b", "接口未配置过滤器链");
        when(repository.save(first)).thenThrow(new RuntimeException("db down"));
        ProjectKnowledgeService service = new ProjectKnowledgeService(repository);
        assertEquals(1, service.markStaleByGuard(Arrays.asList(first, second)));
        assertEquals(ProjectKnowledge.Status.STALE, second.getStatus());
    }

    @Test
    void markStaleByEvidenceUsesResolverAndRetiresDeterministicRows() {
        ProjectKnowledge matching = distill(1L, "一致", "[{\"file\":\"a.java\"}]", "src/a.java", "h1");
        ProjectKnowledge changed = distill(2L, "已变", "[{\"file\":\"b.java\"}]", "src/b.java", "h2");
        ProjectKnowledge gone = distill(3L, "定位不到", "[{\"file\":\"c.java\"}]", "src/c.java", "h3");
        ProjectKnowledge relocated = distill(4L, "换锚点仍一致", "[{\"file\":\"c.java\"}]", "src/c.java", "h9");
        ProjectKnowledge deterministic = entry(ProjectKnowledge.Kind.AUTHZ_CONTROL, "鉴权控制注册汇总", "制品内提取到鉴权控制注册 2 条");
        deterministic.setSourceFile(null);
        deterministic.setFileHash(null);
        ProjectKnowledge legacyUnanchored = distill(5L, "旧行无指纹", "[{\"file\":\"d.java\"}]", "d.java", null);
        ProjectKnowledge legacyUnlocatable = distill(6L, "旧行定位不到", "[{\"file\":\"e.java\"}]", "e.java", null);
        ProjectKnowledge noEvidence = entry(ProjectKnowledge.Kind.ARCH_FACT, "没有证据", "内容");
        noEvidence.setOrigin(ProjectKnowledge.Origin.AGENT_DISTILL);
        when(repository.findByProjectIdAndStatusOrderByUpdatedAtDesc(1L, ProjectKnowledge.Status.ACTIVE))
                .thenReturn(Arrays.asList(matching, changed, gone, relocated, deterministic,
                        legacyUnanchored, legacyUnlocatable, noEvidence));
        ProjectKnowledgeService service = new ProjectKnowledgeService(repository);
        int[] checked = new int[2];
        int stale = service.markStaleByEvidence(1L, refs -> {
            // 制品变化后：a.java 没动（h1），b.java 改了（h8），c.java 挪到了别处（h9），
            // d.java 还在（h5），e.java 不再存在
            if (refs.contains("a.java")) return Arrays.asList(verified("src/a.java", "h1"));
            if (refs.contains("b.java")) return Arrays.asList(verified("src/b.java", "h8"));
            if (refs.contains("c.java")) return Arrays.asList(verified("src/other/c.java", "h9"));
            if (refs.contains("d.java")) return Arrays.asList(verified("src/d.java", "h5"));
            return Collections.<KnowledgeEvidenceResolver.Resolution>emptyList();
        }, checked);
        // 已变、定位不到、DETERMINISTIC 汇总、旧行里定位不到的
        assertEquals(4, stale);
        // 没有证据的行无从核对，不计入
        assertEquals(7, checked[0]);
        assertEquals(1, checked[1]);
        assertEquals(ProjectKnowledge.Status.ACTIVE, matching.getStatus());
        assertEquals(ProjectKnowledge.Status.STALE, changed.getStatus());
        assertEquals(ProjectKnowledge.Status.STALE, gone.getStatus());
        // 锚点换了位置但内容指纹相同：仍然成立，不失效
        assertEquals(ProjectKnowledge.Status.ACTIVE, relocated.getStatus());
        // DETERMINISTIC 汇总是项目级结论：随制品变化置 STALE，待下次覆盖计算重新写入
        assertEquals(ProjectKnowledge.Status.STALE, deterministic.getStatus());
        // 旧行没有指纹锚：证据在当前制品里仍可定位 → 补上锚点，保持 ACTIVE
        assertEquals(ProjectKnowledge.Status.ACTIVE, legacyUnanchored.getStatus());
        assertEquals("src/d.java", legacyUnanchored.getSourceFile());
        assertEquals("h5", legacyUnanchored.getFileHash());
        // 旧行没有指纹锚且证据已定位不到：失效
        assertEquals(ProjectKnowledge.Status.STALE, legacyUnlocatable.getStatus());
        assertEquals(ProjectKnowledge.Status.ACTIVE, noEvidence.getStatus());
    }

    @Test
    void markStaleByEvidenceTreatsResolverFailureAsChanged() {
        ProjectKnowledge fact = distill(1L, "事实", "[{\"file\":\"a.java\"}]", "src/a.java", "h1");
        when(repository.findByProjectIdAndStatusOrderByUpdatedAtDesc(1L, ProjectKnowledge.Status.ACTIVE))
                .thenReturn(Collections.singletonList(fact));
        ProjectKnowledgeService service = new ProjectKnowledgeService(repository);
        assertEquals(1, service.markStaleByEvidence(1L, refs -> {
            throw new IllegalStateException("session closed");
        }, new int[1]));
        assertEquals(ProjectKnowledge.Status.STALE, fact.getStatus());
    }

    @Test
    void evictOverflowEvictsOldestStaleFirstThenOldestActive() {
        ProjectKnowledge newestActive = entry(ProjectKnowledge.Kind.ARCH_FACT, "最新", "内容");
        newestActive.setId(1L);
        ProjectKnowledge olderStale = entry(ProjectKnowledge.Kind.ARCH_FACT, "较旧（已失效）", "内容");
        olderStale.setId(2L);
        olderStale.setStatus(ProjectKnowledge.Status.STALE);
        ProjectKnowledge oldestActive = entry(ProjectKnowledge.Kind.ARCH_FACT, "最旧", "内容");
        oldestActive.setId(3L);
        when(repository.findByProjectIdAndKindAndTitle(anyLong(), any(), any()))
                .thenReturn(Optional.empty());
        when(repository.countByProjectId(anyLong())).thenReturn(202L);
        // 列表最新在前
        when(repository.findByProjectIdOrderByUpdatedAtDesc(1L))
                .thenReturn(Arrays.asList(newestActive, olderStale, oldestActive));
        ProjectKnowledgeService service = new ProjectKnowledgeService(repository);
        assertTrue(service.record(entry(ProjectKnowledge.Kind.ARCH_FACT, "新事实", "内容")));
        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<ProjectKnowledge>> evicted = ArgumentCaptor.forClass(List.class);
        verify(repository).deleteAll(evicted.capture());
        // 超出 2 条：先淘汰最旧的 STALE，再淘汰最旧的 ACTIVE；最新的 ACTIVE 保留
        assertEquals(Arrays.asList(olderStale, oldestActive), evicted.getValue());
    }

    private ProjectKnowledge distill(Long id, String title, String evidenceRefs, String sourceFile, String fileHash) {
        ProjectKnowledge knowledge = entry(ProjectKnowledge.Kind.ARCH_FACT, title, "内容");
        knowledge.setId(id);
        knowledge.setOrigin(ProjectKnowledge.Origin.AGENT_DISTILL);
        knowledge.setEvidenceRefs(evidenceRefs);
        knowledge.setSourceFile(sourceFile);
        knowledge.setFileHash(fileHash);
        return knowledge;
    }

    private static KnowledgeEvidenceResolver.Resolution verified(String sourceFile, String sha256) {
        return KnowledgeEvidenceResolver.Resolution.of(
                KnowledgeEvidenceResolver.Status.VERIFIED, "ref", sourceFile, sha256, "定位");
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

    @Test
    void listPropagatesReadFailureSoTheApiReportsAnError() {
        // 写入失败可以吞（不阻塞审计）；读取失败必须暴露——吞掉后接口返回空列表，
        // 页面显示「暂无知识」，与「确实没有知识」无法区分（R3）
        when(repository.findByProjectIdOrderByUpdatedAtDesc(1L))
                .thenThrow(new RuntimeException("db down"));
        ProjectKnowledgeService service = new ProjectKnowledgeService(repository);
        RuntimeException failure = assertThrows(RuntimeException.class, () -> service.list(1L));
        assertEquals("db down", failure.getMessage());
        // 未装配（分离部署）：空列表而不是 NPE
        assertTrue(new ProjectKnowledgeService(null).list(1L).isEmpty());
        assertTrue(service.list(null).isEmpty());
    }

    @Test
    void purgeProjectDeletesEveryRowOfTheProjectAndSwallowsFailure() {
        when(repository.deleteByProjectId(7L)).thenReturn(3);
        ProjectKnowledgeService service = new ProjectKnowledgeService(repository);
        assertEquals(3, service.purgeProject(7L));
        // 未装配、没有项目 ID：无事可做
        assertEquals(0, new ProjectKnowledgeService(null).purgeProject(7L));
        assertEquals(0, service.purgeProject(null));
        // 删除失败只告警，不向蒸馏线程抛（删除本身在新事务里提交，见 KnowledgeRepositoryTransactionTest）
        when(repository.deleteByProjectId(8L)).thenThrow(new RuntimeException("db down"));
        assertEquals(0, service.purgeProject(8L));
    }

    // ── 已沉淀的蒸馏知识（供蒸馏对照） ─────────────────────────

    private ProjectKnowledge stored(long id, ProjectKnowledge.Origin origin) {
        ProjectKnowledge knowledge = entry(ProjectKnowledge.Kind.ARCH_FACT, "知识" + id, "内容" + id);
        knowledge.setId(id);
        knowledge.setOrigin(origin);
        return knowledge;
    }

    @Test
    void listActiveDistilledKeepsOnlyDistilledRowsNewestFirstWithinTheLimit() {
        // 仓储已按 ACTIVE 过滤、最新在前；这里再筛掉汇总行等非蒸馏来源，并截到上限
        when(repository.findByProjectIdAndStatusOrderByUpdatedAtDesc(1L, ProjectKnowledge.Status.ACTIVE))
                .thenReturn(Arrays.asList(stored(12L, ProjectKnowledge.Origin.AGENT_DISTILL),
                        stored(9L, ProjectKnowledge.Origin.DETERMINISTIC),
                        stored(11L, ProjectKnowledge.Origin.AGENT_DISTILL),
                        stored(10L, ProjectKnowledge.Origin.HUMAN)));

        List<ProjectKnowledge> listed = new ProjectKnowledgeService(repository).listActiveDistilled(1L, 2);

        assertEquals(Arrays.asList(12L, 11L), Arrays.asList(listed.get(0).getId(), listed.get(1).getId()));
        assertTrue(new ProjectKnowledgeService(repository).listActiveDistilled(1L, 30).size() == 2);
    }

    @Test
    void listActiveDistilledFailureIsAnEmptyList() {
        // 对照旧知识只是为了不重复入库，查不出来不该让蒸馏失败
        when(repository.findByProjectIdAndStatusOrderByUpdatedAtDesc(anyLong(), any()))
                .thenThrow(new RuntimeException("db down"));

        assertTrue(new ProjectKnowledgeService(repository).listActiveDistilled(1L, 30).isEmpty());
    }
}
