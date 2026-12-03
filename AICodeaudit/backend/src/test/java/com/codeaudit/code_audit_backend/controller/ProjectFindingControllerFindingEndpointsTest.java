package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.finding.FindingBackfillService;
import com.codeaudit.code_audit_backend.finding.FindingDiffService;
import com.codeaudit.code_audit_backend.finding.FindingLedgerQueryService;
import com.codeaudit.code_audit_backend.finding.FindingListQuery;
import com.codeaudit.code_audit_backend.finding.FindingMergeService;
import com.codeaudit.code_audit_backend.finding.FindingQueryService;
import com.codeaudit.code_audit_backend.finding.FindingRowEnhancer;
import com.codeaudit.code_audit_backend.finding.FindingTriageService;
import com.codeaudit.code_audit_backend.finding.OpsMetricsService;
import com.codeaudit.code_audit_backend.dto.BatchUpdateFindingResult;
import com.codeaudit.code_audit_backend.dto.OpsMetricsResponse;
import com.codeaudit.code_audit_backend.dto.FindingActivityLogDTO;
import com.codeaudit.code_audit_backend.dto.ProjectFindingDTO;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 台账控制器的结果体验增强端点：列表增量参数、下一步计数与修复点聚合（字面量路径不被 /findings/{id} 抢占）、
 * 不认同 AI / 提交复测、对比接口与处置接口出错时的 JSON 响应体、单条响应的行增强。
 * 方法级权限另见 {@link ProjectFindingControllerAuthorizationTest}。
 */
@ExtendWith(MockitoExtension.class)
class ProjectFindingControllerFindingEndpointsTest {

    private static final String BASE = "/api/projects/7";

    @Mock
    private OpsMetricsService opsMetricsService;
    @Mock
    private FindingDiffService findingDiffService;
    @Mock
    private FindingQueryService findingQueryService;
    @Mock
    private FindingTriageService findingTriageService;
    @Mock
    private FindingBackfillService findingBackfillService;
    @Mock
    private FindingMergeService findingMergeService;
    @Mock
    private ProjectConfigService projectConfigService;
    @Mock
    private FindingLedgerQueryService ledgerQueryService;
    @Mock
    private FindingRowEnhancer rowEnhancer;
    @Mock
    private com.codeaudit.code_audit_backend.finding.FindingProgressService progressService;
    @Mock
    private com.codeaudit.code_audit_backend.finding.RetestSummaryService retestSummaryService;
    @Mock
    private com.codeaudit.code_audit_backend.finding.AiCalibrationService aiCalibrationService;
    @Mock
    private com.codeaudit.code_audit_backend.finding.FindingFollowUpFacts followUpFacts;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(new ProjectFindingController(
                opsMetricsService, findingDiffService, findingQueryService, findingTriageService,
                findingBackfillService, findingMergeService, projectConfigService,
                ledgerQueryService, rowEnhancer, progressService, retestSummaryService,
                aiCalibrationService, followUpFacts)).build();
    }

    @Test
    void listPassesEveryIncrementalParameterToTheLedgerQuery() throws Exception {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("projectId", 7L);
        body.put("page", 2);
        body.put("size", 50);
        body.put("total", 0L);
        body.put("items", new ArrayList<ProjectFindingDTO>());
        body.put("aiAuditEnabled", Boolean.TRUE);
        when(ledgerQueryService.listFindings(any(FindingListQuery.class))).thenReturn(body);

        mockMvc.perform(get(BASE + "/findings")
                        .param("view", "light").param("seenInTaskId", "500").param("ids", "3,5")
                        .param("aiConclusion", "vulnerable").param("assigneeUserId", "9")
                        .param("overdue", "true").param("keyword", "SQL")
                        .param("nextStep", "priority_confirm").param("orderBy", "severity")
                        .param("kind", "sast").param("status", "open").param("severity", "HIGH")
                        .param("page", "2").param("size", "50"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.aiAuditEnabled").value(true))
                .andExpect(jsonPath("$.items").isArray());

        ArgumentCaptor<FindingListQuery> query = ArgumentCaptor.forClass(FindingListQuery.class);
        verify(ledgerQueryService).listFindings(query.capture());
        FindingListQuery captured = query.getValue();
        assertEquals(Long.valueOf(7L), captured.getProjectId());
        assertEquals("light", captured.getView());
        assertEquals(Long.valueOf(500L), captured.getSeenInTaskId());
        assertEquals(Arrays.asList(3L, 5L), captured.getIds());
        assertEquals("vulnerable", captured.getAiConclusion());
        assertEquals(Long.valueOf(9L), captured.getAssigneeUserId());
        assertEquals(Boolean.TRUE, captured.getOverdue());
        assertEquals("SQL", captured.getKeyword());
        assertEquals("priority_confirm", captured.getNextStep());
        assertEquals("severity", captured.getOrderBy());
        // 既有参数原样透传
        assertEquals("sast", captured.getKind());
        assertEquals("open", captured.getStatus());
        assertEquals("HIGH", captured.getSeverity());
        assertEquals(2, captured.getPage());
        assertEquals(50, captured.getSize());
    }

    @Test
    void listWithoutIncrementalParametersKeepsTheLegacyDefaults() throws Exception {
        Map<String, Object> body = new HashMap<String, Object>();
        body.put("items", Collections.emptyList());
        when(ledgerQueryService.listFindings(any(FindingListQuery.class))).thenReturn(body);

        mockMvc.perform(get(BASE + "/findings"))
                .andExpect(status().isOk());

        ArgumentCaptor<FindingListQuery> query = ArgumentCaptor.forClass(FindingListQuery.class);
        verify(ledgerQueryService).listFindings(query.capture());
        assertEquals(0, query.getValue().getPage());
        assertEquals(20, query.getValue().getSize());
        assertNull(query.getValue().getView());
        assertNull(query.getValue().getSeenInTaskId());
        assertNull(query.getValue().getIds());
        assertNull(query.getValue().getAiConclusion());
        assertNull(query.getValue().getOverdue());
        assertNull(query.getValue().getKeyword());
        assertNull(query.getValue().getNextStep());
        assertNull(query.getValue().getOrderBy());
        // 甄别标记与行增强已下沉到查询服务，控制器不再直接回查漏洞仓储
        verify(findingQueryService, never()).listFindings(anyLong(), any(), any(), any(), org.mockito.ArgumentMatchers.anyInt(), org.mockito.ArgumentMatchers.anyInt());
    }

    @Test
    void listRejectsUnsupportedFilterValuesWithJsonBody() throws Exception {
        when(ledgerQueryService.listFindings(any(FindingListQuery.class)))
                .thenThrow(new FindingTriageService.FindingTriageException(400, "nextStep 取值不支持: everything"));

        mockMvc.perform(get(BASE + "/findings").param("nextStep", "everything"))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.message").value("nextStep 取值不支持: everything"))
                .andExpect(jsonPath("$.status").value(400));
    }

    @Test
    void nextStepCountsLiteralPathIsNotCapturedByTheFindingIdPath() throws Exception {
        Map<String, Object> counts = new LinkedHashMap<String, Object>();
        counts.put("projectId", 7L);
        counts.put("taskId", 500L);
        counts.put("scopeTotal", 214);
        when(ledgerQueryService.nextStepCounts(7L, 500L, null)).thenReturn(counts);

        mockMvc.perform(get(BASE + "/findings/next-step-counts").param("taskId", "500"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scopeTotal").value(214));

        verify(ledgerQueryService).nextStepCounts(7L, 500L, null);
        verify(findingQueryService, never()).getFinding(anyLong(), anyLong());
    }

    @Test
    void nextStepCountsAcceptsScopeAndDefaultsItToNullWhenAbsent() throws Exception {
        when(ledgerQueryService.nextStepCounts(7L, null, "all"))
                .thenReturn(Collections.<String, Object>singletonMap("scopeTotal", 5));

        mockMvc.perform(get(BASE + "/findings/next-step-counts").param("scope", "all"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scopeTotal").value(5));
    }

    @Test
    void fixClustersLiteralPathIsNotCapturedByTheFindingIdPath() throws Exception {
        Map<String, Object> cluster = new LinkedHashMap<String, Object>();
        cluster.put("key", "SQL_INJECTION|src/A.java");
        cluster.put("count", 3);
        cluster.put("findingIds", Arrays.asList(1L, 3L, 6L));
        when(ledgerQueryService.fixClusters(7L, 500L, null))
                .thenReturn(Collections.singletonList(cluster));

        mockMvc.perform(get(BASE + "/findings/fix-clusters").param("taskId", "500"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].key").value("SQL_INJECTION|src/A.java"))
                .andExpect(jsonPath("$[0].count").value(3))
                .andExpect(jsonPath("$[0].findingIds[2]").value(6));

        verify(ledgerQueryService).fixClusters(7L, 500L, null);
        verify(findingQueryService, never()).getFinding(anyLong(), anyLong());
    }

    @Test
    void assignableUsersAreReturnedAsAPlainList() throws Exception {
        when(ledgerQueryService.listAssignableUsers()).thenReturn(Arrays.asList(
                new com.codeaudit.code_audit_backend.dto.AssignableUserDTO(3L, "alice", null)));

        mockMvc.perform(get(BASE + "/assignable-users"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].id").value(3))
                .andExpect(jsonPath("$[0].username").value("alice"))
                .andExpect(jsonPath("$[0].displayName").doesNotExist());
    }

    @Test
    void pendingAutoClosePassesTheViewThrough() throws Exception {
        when(ledgerQueryService.listPendingAutoClose(7L, "light"))
                .thenReturn(Collections.<ProjectFindingDTO>emptyList());

        mockMvc.perform(get(BASE + "/findings/pending-auto-close").param("view", "light"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isArray());
        mockMvc.perform(get(BASE + "/findings/pending-auto-close"))
                .andExpect(status().isOk());

        verify(ledgerQueryService).listPendingAutoClose(7L, "light");
        verify(ledgerQueryService).listPendingAutoClose(7L, null);
    }

    @Test
    void diffErrorsCarryAJsonBodyWithTheOriginalStatus() throws Exception {
        when(findingDiffService.diff(7L, 10L, 30L))
                .thenThrow(new FindingDiffService.FindingDiffException(400, "baseTaskId 与 targetTaskId 不能相同"))
                .thenThrow(new FindingDiffService.FindingDiffException(404, "任务不存在: 10"))
                .thenThrow(new FindingDiffService.FindingDiffException(409, "任务尚未成功完成: 30"));

        mockMvc.perform(get(BASE + "/findings/diff").param("baseTaskId", "10").param("targetTaskId", "30"))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.message").value("baseTaskId 与 targetTaskId 不能相同"))
                .andExpect(jsonPath("$.status").value(400));
        mockMvc.perform(get(BASE + "/findings/diff").param("baseTaskId", "10").param("targetTaskId", "30"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.message").value("任务不存在: 10"));
        mockMvc.perform(get(BASE + "/findings/diff").param("baseTaskId", "10").param("targetTaskId", "30"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.message").value("任务尚未成功完成: 30"))
                .andExpect(jsonPath("$.status").value(409));
    }

    @Test
    void diffSuccessIsUnchanged() throws Exception {
        Map<String, Object> diff = new HashMap<String, Object>();
        diff.put("baselineAvailable", Boolean.TRUE);
        when(findingDiffService.diff(7L, 10L, 30L)).thenReturn(diff);

        mockMvc.perform(get(BASE + "/findings/diff").param("baseTaskId", "10").param("targetTaskId", "30"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.baselineAvailable").value(true));
    }

    @Test
    void aiDissentReturnsTheActivityLogAndLeavesReasonValidationToTheService() throws Exception {
        FindingActivityLogDTO log = activity(88001L, 21L, "ai_dissent", "{\"reason\":\"已有全局白名单\"}");
        when(findingTriageService.dissentAi(eq(7L), eq(21L), eq("已有全局白名单"), eq("api"))).thenReturn(log);
        when(findingTriageService.dissentAi(eq(7L), eq(22L), eq("   "), eq("api")))
                .thenThrow(new FindingTriageService.FindingTriageException(400, "不认同 AI 的理由不能为空"));

        mockMvc.perform(post(BASE + "/findings/21/ai-dissent").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"reason\":\"已有全局白名单\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(88001))
                .andExpect(jsonPath("$.findingId").value(21))
                .andExpect(jsonPath("$.action").value("ai_dissent"));
        // 理由缺失：400 + JSON 体，前端拿得到原因
        mockMvc.perform(post(BASE + "/findings/22/ai-dissent").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"reason\":\"   \"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("不认同 AI 的理由不能为空"));
        // 没有请求体：同样是 400
        mockMvc.perform(post(BASE + "/findings/22/ai-dissent"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void retestRequestAcceptsAMissingBodyAndReturnsTheActivityLog() throws Exception {
        FindingActivityLogDTO log = activity(88002L, 21L, "retest_request", "{\"remark\":\"改完后复测\"}");
        when(findingTriageService.requestRetest(7L, 21L, "改完后复测", "api")).thenReturn(log);
        when(findingTriageService.requestRetest(7L, 21L, null, "api")).thenReturn(log);

        mockMvc.perform(post(BASE + "/findings/21/retest-request").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"remark\":\"改完后复测\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.action").value("retest_request"))
                .andExpect(jsonPath("$.operatorUsername").value("zhangsan"));
        mockMvc.perform(post(BASE + "/findings/21/retest-request"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(88002));
    }

    @Test
    void singleFindingResponsesAreEnriched() throws Exception {
        ProjectFindingDTO dto = new ProjectFindingDTO();
        dto.setId(21L);
        when(findingQueryService.getFinding(7L, 21L)).thenReturn(dto);
        when(findingTriageService.updateFindingStatus(eq(7L), eq(21L), any(), eq("api"))).thenReturn(dto);

        mockMvc.perform(get(BASE + "/findings/21"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(21));
        mockMvc.perform(patch(BASE + "/findings/21/status").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"confirmed\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(21));

        // 详情与处置返回的都是「要整行替换进列表」的行：与列表行同样补齐代表快照行等字段
        verify(rowEnhancer, org.mockito.Mockito.times(2)).enrich(eq(Collections.singletonList(dto)));
    }

    @Test
    void triageErrorsCarryAJsonBodyInsteadOfAnEmptyResponse() throws Exception {
        ProjectFindingDTO dto = new ProjectFindingDTO();
        dto.setId(21L);
        when(findingQueryService.getFinding(7L, 99L))
                .thenThrow(new FindingTriageService.FindingTriageException(404, "台账不属于该项目"));
        when(findingTriageService.updateFindingStatus(eq(7L), eq(21L), any(), eq("api")))
                .thenThrow(new FindingTriageService.FindingTriageException(400, "不支持的状态: closed"));

        mockMvc.perform(get(BASE + "/findings/99"))
                .andExpect(status().isNotFound())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.message").value("台账不属于该项目"))
                .andExpect(jsonPath("$.status").value(404));
        mockMvc.perform(patch(BASE + "/findings/21/status").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"closed\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("不支持的状态: closed"))
                .andExpect(jsonPath("$.status").value(400));
    }

    @Test
    void batchStatusCarriesFailedIdsThrough() throws Exception {
        BatchUpdateFindingResult result = new BatchUpdateFindingResult();
        result.setUpdated(3);
        result.setFailed(1);
        result.setFailedIds(Arrays.asList(52L));
        when(findingTriageService.batchUpdateStatus(eq(7L), any(), eq("api"))).thenReturn(result);

        mockMvc.perform(post(BASE + "/findings/batch-status").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"findingIds\":[51,52],\"status\":\"confirmed\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.updated").value(3))
                .andExpect(jsonPath("$.failed").value(1))
                .andExpect(jsonPath("$.failedIds[0]").value(52));
    }

    @Test
    void statusRequestAcceptsRemarkResolutionTypeAndExpiry_andPassesThemThrough() throws Exception {
        ProjectFindingDTO dto = new ProjectFindingDTO();
        when(findingTriageService.updateFindingStatus(eq(7L), eq(21L), any(), eq("api"))).thenReturn(dto);

        mockMvc.perform(patch(BASE + "/findings/21/status").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"risk_accepted\",\"remark\":\"内部接口\",\"resolutionType\":\"risk_accepted\","
                                + "\"statusExpiresAt\":\"2027-03-01\"}"))
                .andExpect(status().isOk());

        ArgumentCaptor<com.codeaudit.code_audit_backend.dto.UpdateFindingStatusRequest> request =
                ArgumentCaptor.forClass(com.codeaudit.code_audit_backend.dto.UpdateFindingStatusRequest.class);
        verify(findingTriageService).updateFindingStatus(eq(7L), eq(21L), request.capture(), eq("api"));
        assertEquals("risk_accepted", request.getValue().getStatus());
        assertEquals("内部接口", request.getValue().getRemark());
        assertEquals("risk_accepted", request.getValue().getResolutionType());
        assertEquals("2027-03-01", request.getValue().getStatusExpiresAt());
    }

    /* ═══════════════ TODO-240 新端点（B2 / B3 / B4 / B5）═══════════════ */

    @Test
    void retestSummaryEndpointDelegatesToTheReadOnlyAggregation() throws Exception {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("projectId", 7L);
        body.put("taskId", 500L);
        body.put("baselineTaskId", 488L);
        body.put("comparable", Boolean.TRUE);
        body.put("comparability", Collections.singletonList(
                java.util.Collections.singletonMap("key", "ok")));
        body.put("total", 3);
        body.put("notDetected", 2);
        body.put("detected", 1);
        body.put("undetermined", 0);
        body.put("items", new ArrayList<Map<String, Object>>());
        body.put("truncated", Boolean.FALSE);
        when(retestSummaryService.summary(7L, 500L)).thenReturn(body);

        mockMvc.perform(get(BASE + "/retests/summary").param("taskId", "500"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.comparable").value(true))
                .andExpect(jsonPath("$.total").value(3))
                .andExpect(jsonPath("$.detected").value(1));
        // 错误沿台账接口的 JSON 错误体
        when(retestSummaryService.summary(7L, 500L)).thenThrow(
                new com.codeaudit.code_audit_backend.finding.RetestSummaryService.RetestSummaryException(404, "任务不属于该项目"));
        mockMvc.perform(get(BASE + "/retests/summary").param("taskId", "500"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.status").value(404))
                .andExpect(jsonPath("$.message").value("任务不属于该项目"));
    }

    @Test
    void aiCalibrationEndpointDelegatesToTheAggregation() throws Exception {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("projectId", 7L);
        body.put("windowDays", 14);
        body.put("minSamples", 30);
        body.put("overall", java.util.Collections.singletonMap("samples", 2));
        when(aiCalibrationService.calibration(eq(7L), eq(14))).thenReturn(body);

        mockMvc.perform(get(BASE + "/ai-calibration").param("windowDays", "14"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.windowDays").value(14))
                .andExpect(jsonPath("$.minSamples").value(30));
    }

    @Test
    void batchRetestEndpointPassesIdsAndRemarkToTheService() throws Exception {
        BatchUpdateFindingResult result = new BatchUpdateFindingResult();
        result.setUpdated(2);
        result.setFailed(1);
        result.setFailedIds(Collections.singletonList(22L));
        when(findingTriageService.batchRequestRetest(eq(7L), eq(Arrays.asList(21L, 22L)),
                eq("第 3 批整改完成"), eq("api"))).thenReturn(result);

        mockMvc.perform(post(BASE + "/findings/batch-retest").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"findingIds\":[21,22],\"remark\":\"第 3 批整改完成\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.updated").value(2))
                .andExpect(jsonPath("$.failed").value(1))
                .andExpect(jsonPath("$.failedIds[0]").value(22));
    }

    @Test
    void opsMetricsResponseCarriesTheProgressIncrement() throws Exception {
        OpsMetricsResponse metrics = new OpsMetricsResponse();
        OpsMetricsResponse.SlaMetrics sla = new OpsMetricsResponse.SlaMetrics();
        sla.setOverdue(5);
        metrics.setSla(sla);
        when(opsMetricsService.getProjectMetrics(eq(7L), isNull(), any())).thenReturn(metrics);
        OpsMetricsResponse.Progress progress = new OpsMetricsResponse.Progress();
        progress.setPending(214L);
        progress.setHandledToday(36L);
        progress.setDailyAverage7d(41.0);
        progress.setDaysRemaining(5.2);
        progress.setOverdue(5);
        progress.setFirstConclusionMedianHours(52.3);
        progress.setFirstConclusionSamples(18L);
        when(progressService.progress(eq(7L), eq(5))).thenReturn(progress);

        mockMvc.perform(get(BASE + "/ops-metrics"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.progress.pending").value(214))
                .andExpect(jsonPath("$.progress.daysRemaining").value(5.2))
                .andExpect(jsonPath("$.progress.overdue").value(5));
    }

    @Test
    void activityAndCommentsStayReadableThroughTheExistingService() throws Exception {
        when(findingQueryService.listActivity(7L, 21L)).thenReturn(Collections.<FindingActivityLogDTO>emptyList());
        when(findingQueryService.listComments(7L, 21L)).thenReturn(Collections.<com.codeaudit.code_audit_backend.dto.FindingCommentDTO>emptyList());

        mockMvc.perform(get(BASE + "/findings/21/activity"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isArray());
        mockMvc.perform(get(BASE + "/findings/21/comments"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isArray());
        verify(rowEnhancer, never()).enrich(anyList());
    }

    private static FindingActivityLogDTO activity(Long id, Long findingId, String action, String afterJson) {
        FindingActivityLogDTO dto = new FindingActivityLogDTO();
        dto.setId(id);
        dto.setFindingId(findingId);
        dto.setAction(action);
        dto.setAfterJson(afterJson);
        dto.setOperatorUsername("zhangsan");
        return dto;
    }
}
