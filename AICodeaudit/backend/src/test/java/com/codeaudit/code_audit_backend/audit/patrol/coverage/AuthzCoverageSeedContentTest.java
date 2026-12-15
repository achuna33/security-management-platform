package com.codeaudit.code_audit_backend.audit.patrol.coverage;

import com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeContentGuard;
import com.codeaudit.code_audit_backend.audit.knowledge.ProjectKnowledgeService;
import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/** 工作流 C：确定性知识种子的正文构建（纯函数）与写入接线。 */
class AuthzCoverageSeedContentTest {

    @Test
    void seedContentIncludesCountsAndRegistrations() {
        String content = AuthzCoverageFactsService.seedContent(
                2,
                Arrays.asList(
                        "INTERCEPTOR include=[/api/**] exclude=[/public/**] 源 config/WebConfig.java:57",
                        "WEB_FILTER include=[/*] exclude=[] 源 config/AuthFilter.java:31"),
                42, 100);
        assertTrue(content.contains("鉴权控制注册 2 条"));
        assertTrue(content.contains("事实覆盖入口文件 42/100"));
        assertTrue(content.contains("INTERCEPTOR include=[/api/**]"));
        assertTrue(content.contains("源 config/WebConfig.java:57"));
    }

    @Test
    void seedContentAppendsTotalWhenTruncated() {
        String content = AuthzCoverageFactsService.seedContent(
                7, Collections.singletonList("INTERCEPTOR include=[/api/**] 源 a.java:1"), 5, 9);
        assertTrue(content.contains("等共 7 条"));
    }

    @Test
    void seedContentPassesKnowledgeGuard() {
        // 种子正文必须能通过内容守门（否则 record 会拒收自己的确定性种子）
        String content = AuthzCoverageFactsService.seedContent(
                1, Collections.singletonList("INTERCEPTOR include=[/api/**] exclude=[/public/**] 源 a.java:1"), 3, 4);
        assertFalse(KnowledgeContentGuard.containsEvaluativeLanguage(content));
        assertFalse(KnowledgeContentGuard.evaluate(AuthzCoverageFactsService.SEED_TITLE, content).isRejected());
        assertFalse(KnowledgeContentGuard.evaluate(AuthzCoverageFactsService.SEED_TITLE, AuthzCoverageFactsService.seedContent(bundle(3)))
                .isRejected());
    }

    @Test
    void seedContentFromCoverageBundleListsFirstFiveRegistrationsAndDistinctFiles() {
        Map<String, Object> bundle = bundle(7);
        String content = AuthzCoverageFactsService.seedContent(bundle);
        assertTrue(content.contains("制品内提取到鉴权控制注册 7 条，事实覆盖入口文件 2/4："), content);
        assertTrue(content.contains("源 config/WebConfig.java:54；"), content);
        assertTrue(content.contains("WebConfig.java:58；等共 7 条"), "只列前 5 条：" + content);
        assertFalse(content.contains("WebConfig.java:59"), "只列前 5 条：" + content);
        // 入口文件按 distinct 计数：同一文件的多个入口方法只算一个文件
        assertFalse(content.contains("3/4"), content);
    }

    @Test
    void seedProjectKnowledgeWritesOneDeterministicRowPerProject() {
        AuthzCoverageFactsService service = new AuthzCoverageFactsService();
        ProjectKnowledgeService knowledgeService = mock(ProjectKnowledgeService.class);
        ReflectionTestUtils.setField(service, "projectKnowledgeService", knowledgeService);

        service.seedProjectKnowledge(7L, bundle(2));

        ArgumentCaptor<ProjectKnowledge> captor = ArgumentCaptor.forClass(ProjectKnowledge.class);
        verify(knowledgeService).record(captor.capture());
        ProjectKnowledge seed = captor.getValue();
        assertEquals(Long.valueOf(7L), seed.getProjectId());
        assertEquals(ProjectKnowledge.Kind.AUTHZ_CONTROL, seed.getKind());
        assertEquals(AuthzCoverageFactsService.SEED_TITLE, seed.getTitle());
        assertEquals(ProjectKnowledge.Origin.DETERMINISTIC, seed.getOrigin());
        // 项目级汇总：不绑定单个文件，不参与指纹失效
        assertNull(seed.getSourceFile());
        assertNull(seed.getFileHash());
        assertTrue(seed.getContent().startsWith("制品内提取到鉴权控制注册 2 条"));

        // 没有提取到注册时不写：「0 条」不携带信息，注入审计反而会被读成「项目没有鉴权」
        service.seedProjectKnowledge(7L, Collections.<String, Object>singletonMap("registrations", Collections.emptyList()));
        service.seedProjectKnowledge(7L, null);
        verify(knowledgeService, times(1)).record(any(ProjectKnowledge.class));

        // 写入失败只记日志（覆盖事实计算不受影响）
        doThrow(new RuntimeException("db down")).when(knowledgeService).record(any(ProjectKnowledge.class));
        service.seedProjectKnowledge(8L, bundle(1));
        // 未装配知识服务（分离部署）：零行为
        new AuthzCoverageFactsService().seedProjectKnowledge(9L, bundle(1));
    }

    private static Map<String, Object> bundle(int registrations) {
        List<Map<String, Object>> registrationRows = new ArrayList<Map<String, Object>>();
        for (int i = 0; i < registrations; i++) {
            Map<String, Object> registration = new TreeMap<String, Object>();
            registration.put("kind", "INTERCEPTOR");
            registration.put("include", Arrays.asList("/api/**", "/mapi/**"));
            registration.put("exclude", Arrays.asList("/api/public/**"));
            registration.put("sourceRef", "config/WebConfig.java:" + (54 + i));
            registrationRows.add(registration);
        }
        List<Map<String, Object>> entries = new ArrayList<Map<String, Object>>();
        for (String file : new String[]{"src/A.java", "src/A.java", "src/B.java", null}) {
            Map<String, Object> entry = new TreeMap<String, Object>();
            entry.put("entryKey", "k" + entries.size());
            entry.put("sourceFile", file);
            entries.add(entry);
        }
        Map<String, Object> bundle = new TreeMap<String, Object>();
        bundle.put("registrations", registrationRows);
        bundle.put("entries", entries);
        return bundle;
    }
}
