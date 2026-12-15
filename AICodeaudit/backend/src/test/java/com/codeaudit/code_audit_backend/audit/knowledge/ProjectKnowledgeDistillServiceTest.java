package com.codeaudit.code_audit_backend.audit.knowledge;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRequest;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRequest.Scene;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRuntime;
import com.codeaudit.code_audit_backend.audit.knowledge.ProjectKnowledgeDistillService.DistillResult;
import com.codeaudit.code_audit_backend.dto.AiAuditLogDTO;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.EntryPatrolJob;
import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
import com.codeaudit.code_audit_backend.model.VulnerabilityAuditPath;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityAuditPathRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.Pageable;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeCorpusDigesterTest.defect;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeCorpusDigesterTest.path;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeCorpusDigesterTest.patrol;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeTestArchives.bogusClass;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeTestArchives.entries;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeTestArchives.put;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeTestArchives.sha256Prefix;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeTestArchives.utf8;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeTestArchives.writeArchive;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeTestArchives.zip;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 蒸馏链路（方案 §4.1）：不带 projectId 的 REPORT 单发、四种 outcome 的事件字段、
 * 语料签名去重、同项目互斥、制品打不开按失败、逐条处置码。
 */
class ProjectKnowledgeDistillServiceTest {

    static final String FILE_UUID = "artifact-uuid";
    static final String WEB_CONFIG = "src/main/java/com/acme/config/WebMvcConfig.java";
    static final String NESTED_JAR = "lib/acme-lib.jar";

    @TempDir
    Path tempDir;

    VulnerabilityService vulnerabilityService;
    AiAuditLogService aiAuditLogService;
    NativeAgentRuntime nativeAgentRuntime;
    ProjectKnowledgeService projectKnowledgeService;
    EntryPatrolResultRepository entryPatrolResultRepository;
    ProjectConfigService projectConfigService;
    VulnerabilityAuditPathRepository vulnerabilityAuditPathRepository;
    ProjectRepository projectRepository;
    ProjectKnowledgeDistillService service;

    @BeforeEach
    void setUp() throws IOException {
        vulnerabilityService = mock(VulnerabilityService.class);
        aiAuditLogService = mock(AiAuditLogService.class);
        nativeAgentRuntime = mock(NativeAgentRuntime.class);
        projectKnowledgeService = mock(ProjectKnowledgeService.class);
        entryPatrolResultRepository = mock(EntryPatrolResultRepository.class);
        projectConfigService = mock(ProjectConfigService.class);
        vulnerabilityAuditPathRepository = mock(VulnerabilityAuditPathRepository.class);
        projectRepository = mock(ProjectRepository.class);
        service = new ProjectKnowledgeDistillService(vulnerabilityService, aiAuditLogService, nativeAgentRuntime,
                projectKnowledgeService, entryPatrolResultRepository, projectConfigService,
                vulnerabilityAuditPathRepository, projectRepository);
        ReflectionTestUtils.setField(service, "uploadFilePath", tempDir.toString());
        service.setEnabled(true);
        when(projectRepository.existsById(anyLong())).thenReturn(true);

        Map<String, byte[]> archive = entries();
        put(archive, WEB_CONFIG, "class WebMvcConfig {}");
        archive.put(NESTED_JAR, zip(nestedJar()));
        writeArchive(tempDir, FILE_UUID, archive);

        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setFileUuid(FILE_UUID);
        when(projectConfigService.getProjectConfigByProjectId(1L)).thenReturn(config);
        when(vulnerabilityService.getVulnerabilitiesByProjectId(1L))
                .thenReturn(Arrays.asList(defect(1L, 10), defect(2L, 20)));
        when(vulnerabilityAuditPathRepository.findByVulnerabilityIdInAndActiveTrueOrderByVulnerabilityIdAscPathIndexAscIdAsc(
                anyCollection())).thenReturn(Arrays.asList(
                path(101L, 1L, "{\"decision\":\"CONFIRMED\",\"taint_source_evidence\":\"getParameter(name)\"}", null),
                path(102L, 2L, "{\"derived\":true,\"conclusion\":\"confirmed\"}", 101L)));
        when(entryPatrolResultRepository.findLatestSuccessJobResultsByProject(eq(1L), anyCollection()))
                .thenReturn(Arrays.asList(patrol(7L, "/api/orders/1", "src/A.java", "OrderController", "confirmed")));
        when(projectKnowledgeService.record(any(ProjectKnowledge.class))).thenReturn(true);
        when(nativeAgentRuntime.run(any(NativeAgentRequest.class), isNull()))
                .thenAnswer(invocation -> outcome(answer()));
    }

    @AfterEach
    void tearDown() {
        service.shutdown();
    }

    private static Map<String, byte[]> nestedJar() {
        Map<String, byte[]> inner = entries();
        inner.put("com/acme/lib/TokenKit.class", bogusClass("tokenkit"));
        return inner;
    }

    /** 6 条事实：2 条可入库，4 条分别落在四种拒收原因上。 */
    static String answer() {
        return "{\"facts\":["
                + "{\"kind\":\"ARCH_FACT\",\"title\":\"三个拦截器统一注册于 /api/**\","
                + "\"content\":\"WebMvcConfig 在 /api/** 上按序注册三个拦截器，order 依次为 10/20/30\","
                + "\"evidence\":[{\"file\":\"" + WEB_CONFIG + "\",\"line\":32,\"quote\":\"addInterceptors\"}],\"confidence\":0.9},"
                + "{\"kind\":\"ARCH_FACT\",\"title\":\"TokenKit 校验签名令牌\","
                + "\"content\":\"TokenKit.verify 负责校验签名令牌\","
                + "\"evidence\":[{\"file\":\"com.acme.lib.TokenKit\",\"line\":0,\"quote\":\"verify\"}],\"confidence\":0.8},"
                + "{\"kind\":\"ARCH_FACT\",\"title\":\"没有证据的事实\",\"content\":\"会话身份取自 HttpSession\",\"evidence\":[],\"confidence\":0.5},"
                + "{\"kind\":\"ARCH_FACT\",\"title\":\"带评价词的事实\",\"content\":\"该方法疑似存在越权风险\",\"evidence\":[{\"file\":\""
                + WEB_CONFIG + "\",\"line\":3,\"quote\":\"x\"}]},"
                + "{\"kind\":\"ARCH_FACT\",\"title\":\"类找不到的事实\",\"content\":\"Gone 负责派生角色值\","
                + "\"evidence\":[{\"file\":\"com.acme.missing.Gone\",\"line\":0},{\"file\":\"com.acme.missing.Gone#derive\",\"line\":7}]},"
                + "{\"kind\":\"ARCH_FACT\",\"title\":\"路径不存在的事实\",\"content\":\"导出目录取自配置\","
                + "\"evidence\":[{\"file\":\"docs/readme.md\",\"line\":0}]}"
                + "]}";
    }

    static NativeAgentOutcome outcome(String fullAnswer) {
        NativeAgentOutcome outcome = new NativeAgentOutcome();
        outcome.setFullAnswer(fullAnswer);
        outcome.setModel("glm-4.5");
        outcome.setTokensIn(11277L);
        outcome.setTokensOut(16191L);
        outcome.setLlmCalls(1);
        return outcome;
    }

    private AiAuditLogRecord recordedEvent() {
        ArgumentCaptor<AiAuditLogRecord> captor = ArgumentCaptor.forClass(AiAuditLogRecord.class);
        verify(aiAuditLogService, atLeastOnce()).record(captor.capture());
        List<AiAuditLogRecord> all = captor.getAllValues();
        return all.get(all.size() - 1);
    }

    // ── 请求与语料 ─────────────────────────────────────────────

    @Test
    void distillRequestSkipsRagAndTargetsPathResultsOnly() {
        DistillResult result = service.distill(1L, "tester", false);
        assertTrue(result.isAccepted());
        ArgumentCaptor<NativeAgentRequest> request = ArgumentCaptor.forClass(NativeAgentRequest.class);
        verify(nativeAgentRuntime).run(request.capture(), isNull());
        // 不带 projectId：带上会把整段蒸馏提示词当成 RAG 检索词
        assertNull(request.getValue().getProjectId());
        assertEquals(Scene.REPORT, request.getValue().getScene());
        String prompt = request.getValue().getPrompt();
        assertTrue(prompt.contains("—— 缺陷审计判定（2 条）——"), prompt);
        assertTrue(prompt.contains("—— 入口巡检论证（1 行）——"), prompt);
        assertTrue(prompt.contains("- #1 sqli | com/acme/A.java#a:10 | 判定：confirmed"), prompt);
        // 缺陷行新的在前；第 2 条缺陷的路径是派生行，论证取代表路径（本批内），根路径所在的后续行写「同组」
        assertTrue(prompt.indexOf("- #2 t |") < prompt.indexOf("- #1 sqli |"), prompt);
        assertTrue(prompt.contains("| 论证: 同组，论证见 #2"), prompt);

        // 定向加载：只查这批缺陷的 active 路径行（新的在前），不做项目全量查询
        verify(vulnerabilityAuditPathRepository).findByVulnerabilityIdInAndActiveTrueOrderByVulnerabilityIdAscPathIndexAscIdAsc(
                eq(Arrays.asList(2L, 1L)));
        verify(vulnerabilityAuditPathRepository, never()).findByProjectIdAndActiveTrue(anyLong());
        // 巡检语料取最近一次成功收尾的任务（失败 / 取消的批次不算）
        verify(entryPatrolResultRepository).findLatestSuccessJobResultsByProject(1L,
                Arrays.asList(EntryPatrolJob.JobStatus.success, EntryPatrolJob.JobStatus.partial));
        verify(entryPatrolResultRepository, never()).findLatestJobResultsByProject(anyLong());
    }

    @Test
    void derivedRowFetchesRepresentativeByIdWhenOutsideThisBatch() {
        when(vulnerabilityAuditPathRepository.findByVulnerabilityIdInAndActiveTrueOrderByVulnerabilityIdAscPathIndexAscIdAsc(
                anyCollection())).thenReturn(Arrays.asList(
                path(201L, 1L, "{\"derived\":true,\"conclusion\":\"confirmed\"}", 900L)));
        VulnerabilityAuditPath representative = path(900L, 555L,
                "{\"decision\":\"CONFIRMED\",\"sanitizer_evidence\":\"白名单\"}", null);
        when(vulnerabilityAuditPathRepository.findAllById(anyCollection()))
                .thenReturn(Arrays.asList(representative));
        service.distill(1L, "tester", false);
        ArgumentCaptor<NativeAgentRequest> request = ArgumentCaptor.forClass(NativeAgentRequest.class);
        verify(nativeAgentRuntime).run(request.capture(), isNull());
        assertTrue(request.getValue().getPrompt().contains("| 论证: sanitizer=白名单"), request.getValue().getPrompt());
        ArgumentCaptor<Collection<Long>> ids = ArgumentCaptor.forClass(Collection.class);
        verify(vulnerabilityAuditPathRepository).findAllById(ids.capture());
        assertEquals(Arrays.asList(900L), new ArrayList<Long>(ids.getValue()));
    }

    // ── 四种 outcome 与事件字段 ────────────────────────────────

    @Test
    @SuppressWarnings("unchecked")
    void acceptedOutcomeRecordsPerFactDispositionsAndTokens() {
        DistillResult result = service.distill(1L, "tester", false);
        assertEquals(ProjectKnowledgeDistillService.OUTCOME_ACCEPTED, result.getOutcome());
        assertEquals(6, result.getFactCount());
        assertEquals(2, result.getAcceptedCount());
        assertEquals(4, result.getFilteredCount());

        ArgumentCaptor<ProjectKnowledge> saved = ArgumentCaptor.forClass(ProjectKnowledge.class);
        verify(projectKnowledgeService, times(2)).record(saved.capture());
        ProjectKnowledge exact = saved.getAllValues().get(0);
        assertEquals(ProjectKnowledge.Kind.ARCH_FACT, exact.getKind());
        assertEquals(ProjectKnowledge.Origin.AGENT_DISTILL, exact.getOrigin());
        assertEquals(WEB_CONFIG, exact.getSourceFile());
        assertEquals(sha256Prefix(utf8("class WebMvcConfig {}")), exact.getFileHash());
        assertEquals(FILE_UUID, exact.getScanFileUuid());
        // 证据引用保留模型原样输出
        assertTrue(exact.getEvidenceRefs().contains("\"file\":\"" + WEB_CONFIG + "\""));
        // 类全限定名证据：定位到内嵌 jar 里的条目，写可重定位的条目写法
        ProjectKnowledge nested = saved.getAllValues().get(1);
        assertEquals(NESTED_JAR + "!com/acme/lib/TokenKit.class", nested.getSourceFile());
        assertEquals(sha256Prefix(bogusClass("tokenkit")), nested.getFileHash());

        AiAuditLogRecord event = recordedEvent();
        assertEquals(AiAuditLogEventType.KNOWLEDGE_DISTILL_COMPLETED, event.getEventType());
        assertEquals(AiAuditLogEventType.STATUS_SUCCESS, event.getStatus());
        assertEquals("tester", event.getOperatorUsername());
        assertEquals(Long.valueOf(1L), event.getProjectId());
        assertEquals(ProjectKnowledgeDistillService.SCENE_KNOWLEDGE_DISTILL, event.getScene());
        assertEquals("glm-4.5", event.getModelName());
        assertEquals(Integer.valueOf(1), event.getLlmCalls());
        assertTrue(event.getDurationMs() >= 0);
        Map<String, Object> details = event.getDetails();
        assertEquals("ACCEPTED", details.get("outcome"));
        assertEquals(Boolean.TRUE, details.get("jsonPresent"));
        assertEquals(6, details.get("factCount"));
        assertEquals(2, details.get("accepted"));
        assertEquals(4, details.get("filtered"));
        assertEquals(11277L, details.get("tokensIn"));
        assertEquals(16191L, details.get("tokensOut"));
        assertEquals("tester", details.get("operator"));
        assertEquals(64, String.valueOf(details.get("corpusSignature")).length());
        assertEquals(1, details.get("trackARows"));
        assertEquals(2, details.get("trackBRows"));
        assertEquals(answer(), details.get("rawAnswerHead"));

        Map<String, Integer> reasons = (Map<String, Integer>) details.get("reasons");
        assertEquals(Integer.valueOf(1), reasons.get("FILTER_NO_EVIDENCE"));
        assertEquals(Integer.valueOf(1), reasons.get("REJECT_EVALUATIVE"));
        assertEquals(Integer.valueOf(1), reasons.get("FILTER_EVIDENCE_CLASS_NOT_FOUND"));
        assertEquals(Integer.valueOf(1), reasons.get("FILTER_EVIDENCE_UNRESOLVED"));
        assertEquals(Integer.valueOf(2), details.get("evidenceVerified"));
        assertEquals(Integer.valueOf(5), details.get("evidenceTotal"));

        List<Map<String, Object>> items = (List<Map<String, Object>>) details.get("items");
        assertEquals(6, items.size());
        assertEquals("ACCEPTED", items.get(0).get("disposition"));
        assertEquals("ARCH_FACT", items.get(0).get("kind"));
        assertEquals("三个拦截器统一注册于 /api/**", items.get(0).get("title"));
        assertEquals("FILTER_NO_EVIDENCE", items.get(2).get("disposition"));
        assertEquals("事实没有带证据引用", items.get(2).get("detail"));
        assertEquals("REJECT_EVALUATIVE", items.get(3).get("disposition"));
        assertTrue(String.valueOf(items.get(3).get("detail")).contains("疑似"), "拒收原因里应有命中词");
        assertEquals("FILTER_EVIDENCE_CLASS_NOT_FOUND", items.get(4).get("disposition"));
        assertTrue(String.valueOf(items.get(4).get("detail")).contains("证据 0/2 可定位"));
        assertEquals("FILTER_EVIDENCE_UNRESOLVED", items.get(5).get("disposition"));
        assertTrue(String.valueOf(items.get(1).get("detail")).contains(NESTED_JAR + "!com/acme/lib/TokenKit.class"));
    }

    @Test
    void noFactsOutcomeIsSuccessWithZeroCounts() {
        when(nativeAgentRuntime.run(any(NativeAgentRequest.class), isNull())).thenReturn(outcome("{\"facts\":[]}"));
        DistillResult result = service.distill(1L, "tester", false);
        assertTrue(result.isAccepted());
        assertEquals("NO_FACTS", result.getOutcome());
        assertEquals(0, result.getFactCount());
        AiAuditLogRecord event = recordedEvent();
        assertEquals(AiAuditLogEventType.STATUS_SUCCESS, event.getStatus());
        assertEquals("NO_FACTS", event.getDetails().get("outcome"));
        assertEquals(0, event.getDetails().get("factCount"));
        assertEquals(0, event.getDetails().get("accepted"));
        verify(projectKnowledgeService, never()).record(any(ProjectKnowledge.class));
    }

    @Test
    void allFilteredOutcomeIsSuccessButExplainsWhy() {
        when(nativeAgentRuntime.run(any(NativeAgentRequest.class), isNull())).thenReturn(outcome(
                "{\"facts\":[{\"kind\":\"ARCH_FACT\",\"title\":\"t\",\"content\":\"c\",\"evidence\":[{\"file\":\"no/such.java\"}]}]}"));
        DistillResult result = service.distill(1L, "tester", false);
        assertTrue(result.isAccepted());
        assertEquals("ALL_FILTERED", result.getOutcome());
        assertEquals(1, result.getFactCount());
        assertEquals(1, result.getFilteredCount());
        assertEquals(Integer.valueOf(1), result.getReasons().get("FILTER_EVIDENCE_UNRESOLVED"));
        AiAuditLogRecord event = recordedEvent();
        assertEquals(AiAuditLogEventType.STATUS_SUCCESS, event.getStatus());
        assertEquals("ALL_FILTERED", event.getDetails().get("outcome"));
    }

    @Test
    void unparseableAnswerIsFailureWithRawAnswerHead() {
        when(nativeAgentRuntime.run(any(NativeAgentRequest.class), isNull()))
                .thenReturn(outcome("模型输出了一段说明文字，没有 JSON"));
        DistillResult result = service.distill(1L, "tester", false);
        assertFalse(result.isAccepted());
        AiAuditLogRecord event = recordedEvent();
        assertEquals(AiAuditLogEventType.STATUS_FAILED, event.getStatus());
        assertEquals(ProjectKnowledgeDistillService.ERROR_UNPARSEABLE_ANSWER, event.getErrorCode());
        assertEquals(Boolean.FALSE, event.getDetails().get("jsonPresent"));
        assertEquals("模型输出了一段说明文字，没有 JSON", event.getDetails().get("rawAnswerHead"));
        assertEquals(11277L, event.getDetails().get("tokensIn"));
        verify(projectKnowledgeService, never()).record(any(ProjectKnowledge.class));
    }

    @Test
    void emptyAnswerAndModelErrorAreVisibleFailures() {
        when(nativeAgentRuntime.run(any(NativeAgentRequest.class), isNull())).thenReturn(outcome("   "));
        service.distill(1L, "tester", false);
        assertEquals(ProjectKnowledgeDistillService.ERROR_EMPTY_ANSWER, recordedEvent().getErrorCode());

        NativeAgentOutcome errored = outcome(null);
        errored.setError("upstream timeout");
        errored.setErrorCode("PROVIDER_TIMEOUT");
        when(nativeAgentRuntime.run(any(NativeAgentRequest.class), isNull())).thenReturn(errored);
        service.distill(1L, "tester", false);
        AiAuditLogRecord event = recordedEvent();
        assertEquals(AiAuditLogEventType.STATUS_FAILED, event.getStatus());
        assertEquals("PROVIDER_TIMEOUT", event.getErrorCode());
        assertEquals("upstream timeout", event.getErrorMessage());
    }

    @Test
    void artifactUnavailableIsFailureNotPassThrough() {
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setFileUuid("missing-artifact");
        when(projectConfigService.getProjectConfigByProjectId(1L)).thenReturn(config);
        DistillResult result = service.distill(1L, "tester", false);
        assertFalse(result.isAccepted());
        // 制品打不开：不调模型、不放行
        verify(nativeAgentRuntime, never()).run(any(NativeAgentRequest.class), any());
        AiAuditLogRecord event = recordedEvent();
        assertEquals(AiAuditLogEventType.STATUS_FAILED, event.getStatus());
        assertEquals(ProjectKnowledgeDistillService.ERROR_ARTIFACT_UNAVAILABLE, event.getErrorCode());
        verify(projectKnowledgeService, never()).record(any(ProjectKnowledge.class));
    }

    @Test
    void noCorpusIsFailureAndDoesNotCallModel() {
        when(vulnerabilityService.getVulnerabilitiesByProjectId(1L)).thenReturn(new ArrayList<>());
        when(entryPatrolResultRepository.findLatestSuccessJobResultsByProject(eq(1L), anyCollection()))
                .thenReturn(new ArrayList<>());
        DistillResult result = service.distill(1L, "tester", false);
        assertFalse(result.isAccepted());
        verify(nativeAgentRuntime, never()).run(any(NativeAgentRequest.class), any());
        AiAuditLogRecord event = recordedEvent();
        assertEquals(ProjectKnowledgeDistillService.ERROR_NO_CORPUS, event.getErrorCode());
        assertEquals(0, event.getDetails().get("patrolRowsTotal"));
    }

    // ── 语料签名去重与互斥 ─────────────────────────────────────

    @Test
    void sameCorpusSignatureIsSkippedUnlessManual() {
        String first = ((Map<String, Object>) recordedDetailsAfterRun()).get("corpusSignature").toString();
        DistillResult second = service.distill(1L, "tester", false);
        assertFalse(second.isAccepted());
        assertEquals("NO_NEW_CORPUS", second.getOutcome());
        verify(nativeAgentRuntime, times(1)).run(any(NativeAgentRequest.class), isNull());

        AiAuditLogRecord skipped = recordedEvent();
        assertEquals(AiAuditLogEventType.KNOWLEDGE_DISTILL_SKIPPED, skipped.getEventType());
        assertEquals(AiAuditLogEventType.STATUS_SKIPPED, skipped.getStatus());
        assertEquals("NO_NEW_CORPUS", skipped.getDetails().get("reason"));
        assertEquals(first, skipped.getDetails().get("corpusSignature"));
        assertEquals("tester", skipped.getOperatorUsername());

        // 手动触发不受去重限制
        DistillResult manual = service.distill(1L, "tester", true);
        assertTrue(manual.isAccepted());
        verify(nativeAgentRuntime, times(2)).run(any(NativeAgentRequest.class), isNull());
    }

    @Test
    void newAuditConclusionChangesSignatureAndRunsAgain() {
        service.distill(1L, "tester", false);
        VulnerabilityAuditPath fresh = path(101L, 1L,
                "{\"decision\":\"CONFIRMED\",\"taint_source_evidence\":\"getParameter(name)\"}", null);
        fresh.setUpdatedAt(fresh.getUpdatedAt().plusHours(1));
        when(vulnerabilityAuditPathRepository.findByVulnerabilityIdInAndActiveTrueOrderByVulnerabilityIdAscPathIndexAscIdAsc(
                anyCollection())).thenReturn(Arrays.asList(fresh,
                path(102L, 2L, "{\"derived\":true,\"conclusion\":\"confirmed\"}", 101L)));
        DistillResult second = service.distill(1L, "tester", false);
        assertTrue(second.isAccepted());
        verify(nativeAgentRuntime, times(2)).run(any(NativeAgentRequest.class), isNull());
    }

    @Test
    @SuppressWarnings("unchecked")
    void failedRunDoesNotRememberSignature() {
        when(nativeAgentRuntime.run(any(NativeAgentRequest.class), isNull())).thenReturn(outcome("no json"));
        service.distill(1L, "tester", false);
        String failedSignature = ((Map<String, Object>) recordedEvent().getDetails()).get("corpusSignature").toString();
        assertNotNull(failedSignature);
        when(nativeAgentRuntime.run(any(NativeAgentRequest.class), isNull())).thenReturn(outcome(answer()));
        DistillResult retry = service.distill(1L, "tester", false);
        assertTrue(retry.isAccepted());
        verify(nativeAgentRuntime, times(2)).run(any(NativeAgentRequest.class), isNull());
    }

    @Test
    void concurrentTriggerOnSameProjectIsSkippedAndRerunAfterwards() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch entered = new CountDownLatch(1);
        when(nativeAgentRuntime.run(any(NativeAgentRequest.class), isNull())).thenAnswer(invocation -> {
            entered.countDown();
            release.await(10, TimeUnit.SECONDS);
            return outcome(answer());
        });
        assertTrue(service.triggerAsync(1L, "op-a").isAccepted());
        assertTrue(entered.await(10, TimeUnit.SECONDS));
        assertTrue(service.isRunning(1L));

        DistillResult whileRunning = service.triggerAsync(1L, "op-b");
        assertFalse(whileRunning.isAccepted());
        assertEquals("RUNNING", whileRunning.getOutcome());
        DistillResult manualWhileRunning = service.triggerManual(1L, "op-c");
        assertFalse(manualWhileRunning.isAccepted());

        release.countDown();
        verify(nativeAgentRuntime, timeout(10000)).run(any(NativeAgentRequest.class), isNull());
        // 运行中收到的触发在本轮结束后补跑一次；语料没变 → 按签名去重，不再调模型
        verify(aiAuditLogService, timeout(10000).times(3)).record(any(AiAuditLogRecord.class));
        verify(nativeAgentRuntime, times(1)).run(any(NativeAgentRequest.class), isNull());
        ArgumentCaptor<AiAuditLogRecord> events = ArgumentCaptor.forClass(AiAuditLogRecord.class);
        verify(aiAuditLogService, times(3)).record(events.capture());
        List<String> reasons = new ArrayList<String>();
        for (AiAuditLogRecord event : events.getAllValues()) {
            if (AiAuditLogEventType.KNOWLEDGE_DISTILL_SKIPPED.equals(event.getEventType())) {
                reasons.add(String.valueOf(event.getDetails().get("reason")));
            }
        }
        assertEquals(Arrays.asList("RUNNING", "NO_NEW_CORPUS"), reasons);
    }

    @Test
    void queueFullIsSkippedWithEventAndDoesNotLeaveTheProjectMarkedRunning() throws Exception {
        // 队列容量 2：1 个在跑、2 个排队后，第 4 个项目被拒——要留痕，也不能留下「运行中」的假状态
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setFileUuid(FILE_UUID);
        when(projectConfigService.getProjectConfigByProjectId(anyLong())).thenReturn(config);
        when(vulnerabilityService.getVulnerabilitiesByProjectId(anyLong()))
                .thenReturn(Arrays.asList(defect(1L, 10), defect(2L, 20)));
        when(entryPatrolResultRepository.findLatestSuccessJobResultsByProject(anyLong(), anyCollection()))
                .thenReturn(Arrays.asList(patrol(7L, "/api/orders/1", "src/A.java", "OrderController", "confirmed")));
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch entered = new CountDownLatch(1);
        when(nativeAgentRuntime.run(any(NativeAgentRequest.class), isNull())).thenAnswer(invocation -> {
            entered.countDown();
            release.await(10, TimeUnit.SECONDS);
            return outcome(answer());
        });

        assertTrue(service.triggerAsync(1L, "op").isAccepted());
        assertTrue(entered.await(10, TimeUnit.SECONDS));
        assertTrue(service.triggerAsync(2L, "op").isAccepted());
        assertTrue(service.triggerAsync(3L, "op").isAccepted());

        DistillResult overflow = service.triggerAsync(4L, "op");
        assertFalse(overflow.isAccepted());
        assertEquals("QUEUE_FULL", overflow.getOutcome());
        // 被拒的项目不能残留「运行中」标记：否则界面一直显示蒸馏中，手动触发也一直被拒
        assertFalse(service.isRunning(4L));
        assertEquals("蒸馏队列已满，请稍后重试", service.triggerManual(4L, "op").getMessage());

        release.countDown();
        verify(nativeAgentRuntime, timeout(20000).times(3)).run(any(NativeAgentRequest.class), isNull());
        ArgumentCaptor<AiAuditLogRecord> events = ArgumentCaptor.forClass(AiAuditLogRecord.class);
        verify(aiAuditLogService, timeout(10000).times(4)).record(events.capture());
        List<String> skipped = new ArrayList<String>();
        for (AiAuditLogRecord event : events.getAllValues()) {
            if (AiAuditLogEventType.KNOWLEDGE_DISTILL_SKIPPED.equals(event.getEventType())) {
                skipped.add(event.getProjectId() + ":" + event.getDetails().get("reason"));
            }
        }
        assertEquals(Arrays.asList("4:QUEUE_FULL"), skipped);
        // 队列腾出后同一项目可以再次触发
        assertTrue(service.triggerAsync(4L, "op").isAccepted());
        verify(nativeAgentRuntime, timeout(10000).times(4)).run(any(NativeAgentRequest.class), isNull());
    }

    @Test
    void disabledAndShutdownAreSkippedWithEvents() {
        service.setEnabled(false);
        DistillResult disabled = service.triggerAsync(1L, "op");
        assertFalse(disabled.isAccepted());
        assertEquals("DISABLED", disabled.getOutcome());
        assertFalse(service.triggerManual(1L, "op").isAccepted());
        verify(nativeAgentRuntime, never()).run(any(NativeAgentRequest.class), any());

        service.setEnabled(true);
        service.shutdown();
        DistillResult shutdown = service.triggerAsync(1L, "op");
        assertEquals("SHUTDOWN", shutdown.getOutcome());
        ArgumentCaptor<AiAuditLogRecord> events = ArgumentCaptor.forClass(AiAuditLogRecord.class);
        verify(aiAuditLogService, times(2)).record(events.capture());
        assertEquals("DISABLED", events.getAllValues().get(0).getDetails().get("reason"));
        assertEquals(AiAuditLogEventType.STATUS_SKIPPED, events.getAllValues().get(0).getStatus());
        assertEquals("SHUTDOWN", events.getAllValues().get(1).getDetails().get("reason"));
    }

    // ── 事件体量与上次结果 ─────────────────────────────────────

    @Test
    @SuppressWarnings("unchecked")
    void eventDetailsStayWithinStorageLimit() {
        // 真实上限组合：原始回答 2000 字符（含引文转义后更长）+ 20 条满长逐条明细
        List<Map<String, Object>> items = new ArrayList<Map<String, Object>>();
        for (int i = 0; i < 20; i++) {
            Map<String, Object> item = new java.util.LinkedHashMap<String, Object>();
            item.put("title", repeat("题", 60));
            item.put("kind", "ARCH_FACT");
            item.put("disposition", KnowledgeEvidenceResolver.FILTER_EVIDENCE_UNRESOLVED);
            item.put("detail", repeat("因", 160));
            items.add(item);
        }
        Map<String, Object> details = new java.util.LinkedHashMap<String, Object>();
        details.put("corpusSignature", repeat("s", 64));
        String head = repeat("{\"quote\":\"引文\"}\n", 150);
        details.put("rawAnswerHead", head);
        details.put("items", items);
        assertTrue(JSON.toJSONString(details).length() > 8000, "夹具本身应超限："
                + JSON.toJSONString(details).length());

        Map<String, Object> fitted = ProjectKnowledgeDistillService.fitDetails(details);
        // detail_json 落库上限 8000 字符，超出会被静默截断成非法 JSON
        int size = JSON.toJSONString(fitted).length();
        assertTrue(size <= ProjectKnowledgeDistillService.MAX_EVENT_DETAIL_CHARS, "size=" + size);
        // 第一步只缩原始回答：逐条明细（排查靠它）完整保留
        assertEquals(20, ((List<Map<String, Object>>) fitted.get("items")).size());
        assertEquals(repeat("因", 160), ((List<Map<String, Object>>) fitted.get("items")).get(19).get("detail"));
        assertTrue(String.valueOf(fitted.get("rawAnswerHead")).length() < head.length());
        assertEquals(head, details.get("rawAnswerHead"), "不改调用方的明细");
    }

    @Test
    @SuppressWarnings("unchecked")
    void eventDetailsTrimItemDetailsAndDropTailWhenStillTooLarge() {
        List<Map<String, Object>> items = new ArrayList<Map<String, Object>>();
        for (int i = 0; i < 20; i++) {
            Map<String, Object> item = new java.util.LinkedHashMap<String, Object>();
            item.put("title", repeat("题", 60));
            item.put("kind", "ARCH_FACT");
            item.put("disposition", KnowledgeEvidenceResolver.FILTER_EVIDENCE_UNRESOLVED);
            item.put("detail", repeat("因", 160));
            items.add(item);
        }
        Map<String, Object> details = new java.util.LinkedHashMap<String, Object>();
        details.put("rawAnswerHead", repeat("答", 2000));
        details.put("items", items);
        // 另有一个不会被收缩的大字段，逼出「裁明细、减条数」两步
        details.put("coverageReport", repeat("x", 7300));
        Map<String, Object> fitted = ProjectKnowledgeDistillService.fitDetails(details);
        int size = JSON.toJSONString(fitted).length();
        assertTrue(size <= ProjectKnowledgeDistillService.MAX_EVENT_DETAIL_CHARS, "size=" + size);
        assertEquals(Boolean.TRUE, fitted.get("itemsTruncated"));
        List<Map<String, Object>> kept = (List<Map<String, Object>>) fitted.get("items");
        assertTrue(kept.size() >= 1 && kept.size() < 20, "kept=" + kept.size());
        assertTrue(String.valueOf(kept.get(0).get("detail")).length() <= 61);
        assertEquals(20, ((List<Map<String, Object>>) details.get("items")).size(), "不改调用方的明细");
    }

    @Test
    void rawAnswerHeadHonoursLogCharsSwitch() {
        ReflectionTestUtils.setField(service, "rawAnswerLogChars", 0);
        when(nativeAgentRuntime.run(any(NativeAgentRequest.class), isNull())).thenReturn(outcome("{\"facts\":[]}"));
        service.distill(1L, "tester", false);
        assertNull(recordedEvent().getDetails().get("rawAnswerHead"));
    }

    @Test
    void lastRunSummarisesLatestEventOfEitherType() {
        AiAuditLogDTO completed = new AiAuditLogDTO();
        completed.setEventType(AiAuditLogEventType.KNOWLEDGE_DISTILL_COMPLETED);
        completed.setStatus("success");
        completed.setModelName("glm-4.5");
        completed.setCreatedAt(java.time.LocalDateTime.of(2026, 12, 13, 10, 0));
        completed.setDetailJson("{\"outcome\":\"ALL_FILTERED\",\"factCount\":10,\"accepted\":0,"
                + "\"reasons\":{\"FILTER_EVIDENCE_CLASS_NOT_FOUND\":9}}");
        when(aiAuditLogService.search(eq(AiAuditLogEventType.KNOWLEDGE_DISTILL_COMPLETED), isNull(), eq(1L), isNull(),
                isNull(), isNull(), isNull(), isNull(), isNull(), any(Pageable.class)))
                .thenReturn(new PageImpl<AiAuditLogDTO>(Arrays.asList(completed)));
        when(aiAuditLogService.search(eq(AiAuditLogEventType.KNOWLEDGE_DISTILL_SKIPPED), isNull(), eq(1L), isNull(),
                isNull(), isNull(), isNull(), isNull(), isNull(), any(Pageable.class)))
                .thenReturn(new PageImpl<AiAuditLogDTO>(new ArrayList<AiAuditLogDTO>()));

        Map<String, Object> lastRun = service.lastRun(1L);
        assertEquals("ALL_FILTERED", lastRun.get("outcome"));
        assertEquals("success", lastRun.get("status"));
        assertEquals("glm-4.5", lastRun.get("model"));
        assertEquals(10, lastRun.get("factCount"));
        assertEquals(0, lastRun.get("accepted"));
        assertEquals("2026-12-13T10:00", lastRun.get("at"));
        @SuppressWarnings("unchecked")
        Map<String, Object> reasons = (Map<String, Object>) lastRun.get("reasons");
        assertEquals(9, ((Number) reasons.get("FILTER_EVIDENCE_CLASS_NOT_FOUND")).intValue());
        assertFalse(lastRun.containsKey("items"));
    }

    @Test
    void lastRunCarriesHowManyFactsUpdatedExistingKnowledge() {
        AiAuditLogDTO completed = new AiAuditLogDTO();
        completed.setEventType(AiAuditLogEventType.KNOWLEDGE_DISTILL_COMPLETED);
        completed.setStatus("success");
        completed.setCreatedAt(java.time.LocalDateTime.of(2026, 12, 14, 0, 10));
        completed.setDetailJson("{\"outcome\":\"ACCEPTED\",\"factCount\":3,\"accepted\":2,\"filtered\":1,"
                + "\"existingKnowledge\":25,\"updatedInPlace\":1}");
        when(aiAuditLogService.search(eq(AiAuditLogEventType.KNOWLEDGE_DISTILL_COMPLETED), isNull(), eq(1L), isNull(),
                isNull(), isNull(), isNull(), isNull(), isNull(), any(Pageable.class)))
                .thenReturn(new PageImpl<AiAuditLogDTO>(Arrays.asList(completed)));
        when(aiAuditLogService.search(eq(AiAuditLogEventType.KNOWLEDGE_DISTILL_SKIPPED), isNull(), eq(1L), isNull(),
                isNull(), isNull(), isNull(), isNull(), isNull(), any(Pageable.class)))
                .thenReturn(new PageImpl<AiAuditLogDTO>(new ArrayList<AiAuditLogDTO>()));

        Map<String, Object> lastRun = service.lastRun(1L);
        assertEquals(25, lastRun.get("existingKnowledge"));
        assertEquals(1, lastRun.get("updatedInPlace"));
    }

    // ── 异常兜底 ───────────────────────────────────────────────

    @Test
    void pathRepositoryFailureIsReportedAsWarningNotAbort() {
        when(vulnerabilityAuditPathRepository.findByVulnerabilityIdInAndActiveTrueOrderByVulnerabilityIdAscPathIndexAscIdAsc(
                anyCollection())).thenThrow(new RuntimeException("db down"));
        DistillResult result = service.distill(1L, "tester", false);
        assertTrue(result.isAccepted());
        AiAuditLogRecord event = recordedEvent();
        assertEquals(Arrays.asList("路径表读取失败：db down"), event.getDetails().get("warnings"));
        assertEquals(0, event.getDetails().get("trackBRows"));
    }

    @Test
    void defectsWhosePathResultsAreEmptyDoNotPushOutOlderOnesWithResults() {
        // 项目 62 的形态：最新的 50 条带结论缺陷路径结果全空（needs_review / paused），真实论证在更早的缺陷上。
        // 上限必须作用在「有路径结果」的缺陷上，否则缺陷轨道被没有结果的行占满
        when(vulnerabilityService.getVulnerabilitiesByProjectId(1L)).thenReturn(concludedDefects(60));
        when(vulnerabilityAuditPathRepository.findVulnerabilityIdsWithResult(anyCollection()))
                .thenReturn(Arrays.asList(1L, 2L));
        when(vulnerabilityAuditPathRepository.findByVulnerabilityIdInAndActiveTrueOrderByVulnerabilityIdAscPathIndexAscIdAsc(
                anyCollection())).thenReturn(Arrays.asList(
                path(101L, 1L, "{\"decision\":\"CONFIRMED\",\"taint_source_evidence\":\"getParameter(name)\"}", null),
                path(102L, 2L, "{\"decision\":\"CONFIRMED\",\"sanitizer_evidence\":\"白名单\"}", null)));

        DistillResult result = service.distill(1L, "tester", false);

        assertTrue(result.isAccepted());
        // 60 条里只有 2 条有结果：只为这 2 条加载路径行（最新在前）
        verify(vulnerabilityAuditPathRepository).findByVulnerabilityIdInAndActiveTrueOrderByVulnerabilityIdAscPathIndexAscIdAsc(
                eq(Arrays.asList(2L, 1L)));
        AiAuditLogRecord event = recordedEvent();
        assertEquals(60, event.getDetails().get("concludedDefects"));
        assertEquals(2, event.getDetails().get("auditedDefects"));
        assertEquals(2, event.getDetails().get("trackBDefects"));
    }

    @Test
    void resultFilterFailureFallsBackToTheNewestFiftyAndIsReportedAsAWarning() {
        when(vulnerabilityService.getVulnerabilitiesByProjectId(1L)).thenReturn(concludedDefects(60));
        when(vulnerabilityAuditPathRepository.findVulnerabilityIdsWithResult(anyCollection()))
                .thenThrow(new RuntimeException("db down"));

        service.distill(1L, "tester", false);

        // 筛选失败不中断蒸馏：退回「最新 50 条带结论者」，并把失败记进事件
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Collection<Long>> ids = ArgumentCaptor.forClass(Collection.class);
        verify(vulnerabilityAuditPathRepository).findByVulnerabilityIdInAndActiveTrueOrderByVulnerabilityIdAscPathIndexAscIdAsc(
                ids.capture());
        List<Long> loaded = new ArrayList<Long>(ids.getValue());
        assertEquals(50, loaded.size());
        assertEquals(Long.valueOf(60L), loaded.get(0));
        assertEquals(Long.valueOf(11L), loaded.get(49));
        assertEquals(Arrays.asList("路径结果筛选失败：db down"), recordedEvent().getDetails().get("warnings"));
    }

    /** n 条带结论的缺陷，id 升序（列表尾部是最新的一条）。 */
    private static List<VulnerabilityDTO> concludedDefects(int count) {
        List<VulnerabilityDTO> all = new ArrayList<VulnerabilityDTO>();
        for (long id = 1; id <= count; id++) {
            all.add(defect(id, 10));
        }
        return all;
    }

    @Test
    void unexpectedExceptionBecomesFailureEvent() {
        when(vulnerabilityService.getVulnerabilitiesByProjectId(1L)).thenThrow(new RuntimeException("boom"));
        DistillResult result = service.distill(1L, "tester", false);
        assertFalse(result.isAccepted());
        AiAuditLogRecord event = recordedEvent();
        assertEquals(AiAuditLogEventType.STATUS_FAILED, event.getStatus());
        assertEquals(ProjectKnowledgeDistillService.ERROR_INTERNAL, event.getErrorCode());
        verify(nativeAgentRuntime, never()).run(any(NativeAgentRequest.class), any());
    }

    // ── 项目在蒸馏期间被删除 ──────────────────────────────────

    @Test
    void deletedProjectIsSkippedBeforeAnythingIsCollected() {
        when(projectRepository.existsById(anyLong())).thenReturn(false);

        DistillResult result = service.distill(1L, "tester", false);

        assertFalse(result.isAccepted());
        assertEquals(ProjectKnowledgeDistillService.PROJECT_DELETED, result.getOutcome());
        // 排队等执行的那几分钟里项目被删：不收集语料、不调模型
        verify(vulnerabilityService, never()).getVulnerabilitiesByProjectId(anyLong());
        verify(nativeAgentRuntime, never()).run(any(NativeAgentRequest.class), any());
        AiAuditLogRecord event = recordedEvent();
        assertEquals(AiAuditLogEventType.KNOWLEDGE_DISTILL_SKIPPED, event.getEventType());
        assertEquals(ProjectKnowledgeDistillService.PROJECT_DELETED, event.getDetails().get("reason"));
    }

    @Test
    void answerIsDiscardedWhenTheProjectIsDeletedWhileTheModelRuns() {
        // 批末触发的蒸馏在等模型时项目被删（真机验收时模型在删除 38 秒后才返回，结果照样入了库）
        when(nativeAgentRuntime.run(any(NativeAgentRequest.class), isNull())).thenAnswer(invocation -> {
            when(projectRepository.existsById(anyLong())).thenReturn(false);
            return outcome(answer());
        });

        DistillResult result = service.distill(1L, "tester", false);

        assertFalse(result.isAccepted());
        verify(projectKnowledgeService, never()).record(any(ProjectKnowledge.class));
        verify(projectKnowledgeService, never()).purgeProject(anyLong());
        AiAuditLogRecord event = recordedEvent();
        assertEquals(AiAuditLogEventType.KNOWLEDGE_DISTILL_COMPLETED, event.getEventType());
        assertEquals(AiAuditLogEventType.STATUS_FAILED, event.getStatus());
        assertEquals(ProjectKnowledgeDistillService.PROJECT_DELETED, event.getErrorCode());
        // 模型已经调用过：失败事件同样带出用量
        assertEquals(11277L, event.getDetails().get("tokensIn"));
        assertEquals(16191L, event.getDetails().get("tokensOut"));
    }

    @Test
    void rowsWrittenJustBeforeTheDeletionAreRemovedAfterwards() {
        // 开始、模型返回后两次核对时项目还在，写完之后已被删除
        when(projectRepository.existsById(1L)).thenReturn(true, true, false);
        when(projectKnowledgeService.purgeProject(1L)).thenReturn(2);

        DistillResult result = service.distill(1L, "tester", false);

        assertFalse(result.isAccepted());
        // 项目删除的清理早已跑完：这一轮写进去的两行只能由蒸馏自己清掉
        verify(projectKnowledgeService, times(2)).record(any(ProjectKnowledge.class));
        verify(projectKnowledgeService).purgeProject(1L);
        AiAuditLogRecord event = recordedEvent();
        assertEquals(ProjectKnowledgeDistillService.PROJECT_DELETED, event.getErrorCode());
        assertEquals("FAILED", event.getDetails().get("outcome"));
        assertEquals(2, event.getDetails().get("removedAfterProjectDeletion"));
    }

    @Test
    void existenceCheckFailureNeverCountsAsDeletion() {
        when(projectRepository.existsById(anyLong())).thenThrow(new RuntimeException("db down"));

        DistillResult result = service.distill(1L, "tester", false);

        // 查不出来按「还在」：判成已删除会清掉一个在用项目的知识
        assertTrue(result.isAccepted());
        verify(projectKnowledgeService, never()).purgeProject(anyLong());
    }

    // ── 已沉淀知识的再表述：就地更新，不另起一条 ────────────────

    private static ProjectKnowledge distilled(long id, String title, String content) {
        ProjectKnowledge knowledge = new ProjectKnowledge();
        knowledge.setId(id);
        knowledge.setProjectId(1L);
        knowledge.setKind(ProjectKnowledge.Kind.ARCH_FACT);
        knowledge.setTitle(title);
        knowledge.setContent(content);
        knowledge.setOrigin(ProjectKnowledge.Origin.AGENT_DISTILL);
        knowledge.setStatus(ProjectKnowledge.Status.ACTIVE);
        return knowledge;
    }

    /** 一条过了守门与证据校验的事实；updateOfJson 为空串时不带该字段。 */
    private static String fact(String title, String content, String updateOfJson) {
        return "{\"kind\":\"ARCH_FACT\",\"title\":\"" + title + "\",\"content\":\"" + content
                + "\",\"evidence\":[{\"file\":\"" + WEB_CONFIG + "\",\"line\":32,\"quote\":\"addInterceptors\"}]"
                + ",\"confidence\":0.9" + updateOfJson + "}";
    }

    private static String answerOf(String... facts) {
        return "{\"facts\":[" + String.join(",", facts) + "]}";
    }

    private static final String NEW_CONTENT = "WebMvcConfig 按序注册三个拦截器，order 依次为 10/20/30";

    private List<String> recordedTitles() {
        ArgumentCaptor<ProjectKnowledge> saved = ArgumentCaptor.forClass(ProjectKnowledge.class);
        verify(projectKnowledgeService, atLeastOnce()).record(saved.capture());
        List<String> titles = new ArrayList<String>();
        for (ProjectKnowledge knowledge : saved.getAllValues()) {
            titles.add(knowledge.getTitle());
        }
        return titles;
    }

    @Test
    void aRestatementTaggedByTheModelUpdatesTheExistingRowInPlace() {
        when(projectKnowledgeService.listActiveDistilled(1L, 30)).thenReturn(Collections.singletonList(
                distilled(12L, "拦截器注册位置", "WebMvcConfig 在 /api/** 上注册三个拦截器")));
        when(nativeAgentRuntime.run(any(NativeAgentRequest.class), isNull()))
                .thenAnswer(invocation -> outcome(answerOf(
                        fact("三个拦截器统一注册于 /api/**", NEW_CONTENT, ",\"updateOf\":12"))));

        DistillResult result = service.distill(1L, "tester", true);

        assertEquals(1, result.getAcceptedCount());
        // 沿用已有那一行的标题与类别：record() 按（项目、类别、标题）找到它并就地更新，不会多出一行
        assertEquals(Collections.singletonList("拦截器注册位置"), recordedTitles());
        ArgumentCaptor<ProjectKnowledge> saved = ArgumentCaptor.forClass(ProjectKnowledge.class);
        verify(projectKnowledgeService).record(saved.capture());
        assertEquals(NEW_CONTENT, saved.getValue().getContent());
        assertEquals(Integer.valueOf(1), recordedEvent().getDetails().get("updatedInPlace"));
        assertTrue(result.getMessage().contains("其中 1 条是已有知识的就地更新"), result.getMessage());
        // 提示词带上了已沉淀知识，模型才知道对照什么
        ArgumentCaptor<NativeAgentRequest> request = ArgumentCaptor.forClass(NativeAgentRequest.class);
        verify(nativeAgentRuntime).run(request.capture(), isNull());
        assertTrue(request.getValue().getPrompt().contains("#12 拦截器注册位置"), request.getValue().getPrompt());
    }

    @Test
    void aTitleDifferingOnlyInCaseOrPunctuationIsTheSameFact() {
        when(projectKnowledgeService.listActiveDistilled(1L, 30)).thenReturn(Collections.singletonList(
                distilled(21L, "TokenKit 校验签名令牌", "TokenKit.verify 负责校验签名令牌")));
        when(nativeAgentRuntime.run(any(NativeAgentRequest.class), isNull()))
                .thenAnswer(invocation -> outcome(answerOf(
                        fact("tokenkit校验签名令牌！", "TokenKit.verify 负责校验签名令牌，未登录抛 BizException", ""))));

        service.distill(1L, "tester", true);

        // 模型没标 updateOf，但标题与已有知识只差大小写和标点：同一条
        assertEquals(Collections.singletonList("TokenKit 校验签名令牌"), recordedTitles());
        assertEquals(Integer.valueOf(1), recordedEvent().getDetails().get("updatedInPlace"));
    }

    @Test
    void onlyDistilledKnowledgeIsUpdatedAndUnknownIdsAreIgnored() {
        // 汇总行由覆盖计算写入：即便混在清单里也不去覆盖；对不上号的 id 只当新事实
        ProjectKnowledge seed = distilled(5L, "鉴权控制注册汇总", "制品内提取到鉴权控制注册 1 条");
        seed.setOrigin(ProjectKnowledge.Origin.DETERMINISTIC);
        when(projectKnowledgeService.listActiveDistilled(1L, 30))
                .thenReturn(Arrays.asList(seed, distilled(30L, "身份读取入口", "CurrentUserHolder 提供当前身份")));
        when(nativeAgentRuntime.run(any(NativeAgentRequest.class), isNull()))
                .thenAnswer(invocation -> outcome(answerOf(
                        fact("汇总的另一种说法", "拦截器注册在配置类中", ",\"updateOf\":5"),
                        fact("令牌结构", "令牌为三段式结构，payload 携带 ver 与 role 字段", ",\"updateOf\":999"))));

        DistillResult result = service.distill(1L, "tester", true);

        assertEquals(2, result.getAcceptedCount());
        assertEquals(Arrays.asList("汇总的另一种说法", "令牌结构"), recordedTitles());
        assertEquals(Integer.valueOf(0), recordedEvent().getDetails().get("updatedInPlace"));
    }

    @Test
    void theSameExistingRowIsUpdatedOnlyOncePerRun() {
        when(projectKnowledgeService.listActiveDistilled(1L, 30)).thenReturn(Collections.singletonList(
                distilled(12L, "拦截器注册位置", "WebMvcConfig 在 /api/** 上注册三个拦截器")));
        when(nativeAgentRuntime.run(any(NativeAgentRequest.class), isNull()))
                .thenAnswer(invocation -> outcome(answerOf(
                        fact("三个拦截器统一注册于 /api/**", NEW_CONTENT, ",\"updateOf\":12"),
                        fact("拦截器挂在配置类上", "WebMvcConfig 是拦截器的注册位置", ",\"updateOf\":12"))));

        DistillResult result = service.distill(1L, "tester", true);

        // 第一条更新了 #12；第二条又指向它，按新事实入库，避免同一轮里自己覆盖自己
        assertEquals(2, result.getAcceptedCount());
        assertEquals(Arrays.asList("拦截器注册位置", "拦截器挂在配置类上"), recordedTitles());
        assertEquals(Integer.valueOf(1), recordedEvent().getDetails().get("updatedInPlace"));
    }

    private Map<String, Object> recordedDetailsAfterRun() {
        service.distill(1L, "tester", false);
        return recordedEvent().getDetails();
    }

    private static String repeat(String text, int times) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < times; i++) {
            sb.append(text);
        }
        return sb.toString();
    }

}
