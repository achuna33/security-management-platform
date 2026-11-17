package com.codeaudit.code_audit_backend.audit.knowledge;

import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRuntime;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ProjectKnowledgeDistillServiceTest {

    @Mock
    VulnerabilityService vulnerabilityService;
    @Mock
    AiAuditLogService aiAuditLogService;
    @Mock
    NativeAgentRuntime nativeAgentRuntime;
    @Mock
    ProjectKnowledgeService projectKnowledgeService;
    @Mock
    EntryPatrolResultRepository entryPatrolResultRepository;
    @Mock
    ProjectConfigService projectConfigService;

    @TempDir
    Path tempDir;

    private static final String FILE_UUID = "artifact-uuid";

    private ProjectKnowledgeDistillService newService() throws Exception {
        ProjectKnowledgeDistillService service = new ProjectKnowledgeDistillService(
                vulnerabilityService, aiAuditLogService, nativeAgentRuntime,
                projectKnowledgeService, entryPatrolResultRepository, projectConfigService);
        ReflectionTestUtils.setField(service, "uploadFilePath", tempDir.toString());
        // 目录制品：uploads/artifact-uuid/src/AuthInterceptor.java
        Path source = tempDir.resolve(FILE_UUID).resolve("src/AuthInterceptor.java");
        Files.createDirectories(source.getParent());
        Files.write(source, "public class AuthInterceptor { addPathPatterns(\"/api/**\"); }"
                .getBytes("UTF-8"));
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setFileUuid(FILE_UUID);
        // lenient：提前抛错的用例（空语料/空答案）不会走到 fileUuid 解析
        org.mockito.Mockito.lenient()
                .when(projectConfigService.getProjectConfigByProjectId(1L)).thenReturn(config);
        return service;
    }

    private static VulnerabilityDTO auditedDefect() {
        VulnerabilityDTO dto = new VulnerabilityDTO();
        dto.setId(10L);
        dto.setType("AUTH_BYPASS — 鉴权绕过风险");
        dto.setFile("src/AuthInterceptor.java");
        dto.setMethodName("preHandle");
        dto.setAiAuditConclusion("不是漏洞！");
        dto.setAiAuditResult("鉴权拦截器覆盖该入口");
        return dto;
    }

    @Test
    void distillAcceptsValidFactAndFiltersFabricatedEvidence() throws Exception {
        ProjectKnowledgeDistillService service = newService();
        when(vulnerabilityService.getVulnerabilitiesByProjectId(1L))
                .thenReturn(Collections.singletonList(auditedDefect()));
        when(entryPatrolResultRepository.findLatestJobResultsByProject(1L))
                .thenReturn(Collections.emptyList());
        String answer = "{\"facts\":["
                // ① 证据文件在制品中存在 → 守门通过
                + "{\"kind\":\"ARCH_FACT\",\"title\":\"鉴权层级\",\"content\":\"鉴权发生在 AuthInterceptor（INTERCEPTOR 层）\","
                + "\"evidence\":[{\"file\":\"src/AuthInterceptor.java\",\"line\":1,\"quote\":\"addPathPatterns\"}],\"confidence\":0.9},"
                // ② 证据文件为编造路径 → 制品存在性守门拦截
                + "{\"kind\":\"ARCH_FACT\",\"title\":\"编造事实\",\"content\":\"无中生有的模块\","
                + "\"evidence\":[{\"file\":\"nope/Fake.java\",\"line\":9}],\"confidence\":0.5}"
                + "]}";
        NativeAgentOutcome outcome = new NativeAgentOutcome();
        outcome.setFullAnswer(answer);
        outcome.setModel("test-model");
        outcome.setTokensIn(1000);
        outcome.setTokensOut(200);
        when(nativeAgentRuntime.run(any(), any())).thenReturn(outcome);
        when(projectKnowledgeService.record(any(ProjectKnowledge.class)))
                .thenAnswer(inv -> !"无中生有的模块".equals(
                        ((ProjectKnowledge) inv.getArgument(0)).getContent()));

        Map<String, Object> body = service.distill(1L);
        assertEquals(Integer.valueOf(2), body.get("factCount"));
        assertEquals(Integer.valueOf(1), body.get("accepted"));
        assertEquals(Integer.valueOf(1), body.get("filtered"));

        ArgumentCaptor<ProjectKnowledge> captor = ArgumentCaptor.forClass(ProjectKnowledge.class);
        org.mockito.Mockito.verify(projectKnowledgeService)
                .record(captor.capture());
        ProjectKnowledge recorded = captor.getValue();
        assertEquals(ProjectKnowledge.Origin.AGENT_DISTILL, recorded.getOrigin());
        assertEquals(ProjectKnowledge.Kind.ARCH_FACT, recorded.getKind());
        assertEquals("src/AuthInterceptor.java", recorded.getSourceFile());
        assertNotNull(recorded.getEvidenceRefs());
        assertNotNull(recorded.getFileHash(), "目录制品证据文件应绑定内容指纹");
    }

    @Test
    void distillThrowsWhenCorpusEmpty() throws Exception {
        ProjectKnowledgeDistillService service = newService();
        when(vulnerabilityService.getVulnerabilitiesByProjectId(2L)).thenReturn(null);
        when(entryPatrolResultRepository.findLatestJobResultsByProject(2L)).thenReturn(null);
        assertThrows(IllegalArgumentException.class, () -> service.distill(2L));
    }

    @Test
    void distillThrowsWhenModelReturnsEmpty() throws Exception {
        ProjectKnowledgeDistillService service = newService();
        when(vulnerabilityService.getVulnerabilitiesByProjectId(1L))
                .thenReturn(Collections.singletonList(auditedDefect()));
        when(entryPatrolResultRepository.findLatestJobResultsByProject(1L))
                .thenReturn(Collections.emptyList());
        when(nativeAgentRuntime.run(any(), any())).thenReturn(new NativeAgentOutcome());
        assertThrows(IllegalStateException.class, () -> service.distill(1L));
    }

    @Test
    void promptContainsHardDisciplines() throws Exception {
        ProjectKnowledgeDistillService service = newService();
        when(vulnerabilityService.getVulnerabilitiesByProjectId(1L))
                .thenReturn(Collections.singletonList(auditedDefect()));
        when(entryPatrolResultRepository.findLatestJobResultsByProject(1L))
                .thenReturn(Collections.emptyList());
        NativeAgentOutcome outcome = new NativeAgentOutcome();
        outcome.setFullAnswer("{\"facts\":[]}");
        when(nativeAgentRuntime.run(any(), any())).thenReturn(outcome);
        service.distill(1L);
        ArgumentCaptor<com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRequest> captor =
                ArgumentCaptor.forClass(com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRequest.class);
        org.mockito.Mockito.verify(nativeAgentRuntime).run(captor.capture(), any());
        String prompt = captor.getValue().getPrompt();
        assertTrue(prompt.contains("file:line"), "证据引用纪律");
        assertTrue(prompt.contains("禁止任何评价性表述"), "去评价化纪律（AGENTS.md 约束）");
        assertTrue(prompt.contains("facts"), "输出契约");
        List<String> corpus = Collections.singletonList(prompt);
        assertTrue(corpus.get(0).contains("src/AuthInterceptor.java"), "语料应含文件路径供证据引用");
    }
}
