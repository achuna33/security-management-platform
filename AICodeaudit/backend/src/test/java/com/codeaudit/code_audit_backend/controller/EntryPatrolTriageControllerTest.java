package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditPatrolJobV2ViewService;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolDeepAuditService;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolJobService;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolSettingsService;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolTriageService;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolTriageService.EntryPatrolTriageException;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolTriageService.PatrolTriageResult;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.MediaType;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 采信 / 驳回端点（POST /api/ai-audit/entry-patrol/results/{resultId}/adopt|reject）：响应形状、操作人取登录用户、
 * 驳回原因透传、状态码映射（400 / 404 / 409 带原因）。
 * 方法级权限真实生效的验证见 {@link EntryPatrolTriageControllerSecurityTest}。
 */
@ExtendWith(MockitoExtension.class)
class EntryPatrolTriageControllerTest {

    private static final String BASE = "/api/ai-audit/entry-patrol/results/9001";

    @Mock
    private EntryPatrolJobService entryPatrolJobService;
    @Mock
    private EntryPatrolDeepAuditService entryPatrolDeepAuditService;
    @Mock
    private EntryPatrolSettingsService entryPatrolSettingsService;
    @Mock
    private EntryPatrolTriageService triageService;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        EntryPatrolController controller = new EntryPatrolController(
                entryPatrolJobService, entryPatrolDeepAuditService, entryPatrolSettingsService);
        ReflectionTestUtils.setField(controller, "v2Views", null);
        ReflectionTestUtils.setField(controller, "entryPatrolTriageService", triageService);
        mockMvc = MockMvcBuilders.standaloneSetup(controller).build();
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken("alice", "n/a", Collections.emptyList()));
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void adopt_returnsTheTriageResultAndUsesTheSignedInUserAsOperator() throws Exception {
        when(triageService.adopt(9001L, "alice"))
                .thenReturn(new PatrolTriageResult(123L, 456L, "confirmed"));

        mockMvc.perform(post(BASE + "/adopt"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.findingId").value(123))
                .andExpect(jsonPath("$.snapshotId").value(456))
                .andExpect(jsonPath("$.status").value("confirmed"));
    }

    @Test
    void adopt_withoutALedgerRowLeavesFindingIdNull() throws Exception {
        when(triageService.adopt(9001L, "alice")).thenReturn(new PatrolTriageResult(null, 456L, "confirmed"));

        mockMvc.perform(post(BASE + "/adopt"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.findingId").isEmpty())
                .andExpect(jsonPath("$.snapshotId").value(456))
                .andExpect(jsonPath("$.status").value("confirmed"));
    }

    @Test
    void reject_passesTheReasonThroughAndReturnsFalsePositive() throws Exception {
        when(triageService.reject(9001L, "网关已统一校验鉴权", "alice"))
                .thenReturn(new PatrolTriageResult(123L, 456L, "false_positive"));

        mockMvc.perform(post(BASE + "/reject").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"reason\":\"网关已统一校验鉴权\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.findingId").value(123))
                .andExpect(jsonPath("$.snapshotId").value(456))
                .andExpect(jsonPath("$.status").value("false_positive"));
    }

    @Test
    void reject_withoutABodyIs400NotAnEmptyReason() throws Exception {
        // 没有请求体时 reason 为 null：交给处置层按「原因必填」拒绝，不能把空原因落进台账
        when(triageService.reject(9001L, null, "alice"))
                .thenThrow(new EntryPatrolTriageException(400, "REASON_REQUIRED", "驳回原因不能为空"));

        mockMvc.perform(post(BASE + "/reject"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("驳回原因不能为空"));
    }

    @Test
    void aMissingResultIs404WithAJsonBody() throws Exception {
        when(triageService.adopt(9001L, "alice"))
                .thenThrow(new EntryPatrolTriageException(404, "RESULT_NOT_FOUND", "巡检结果不存在: 9001"));

        mockMvc.perform(post(BASE + "/adopt"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.errorCode").exists())
                .andExpect(jsonPath("$.message").value("巡检结果不存在: 9001"));
    }

    @Test
    void aVerdictThatCannotBeTriagedIs409AndTheBodyStatesWhy() throws Exception {
        when(triageService.reject(9001L, "原因", "alice")).thenThrow(new EntryPatrolTriageException(409,
                "VERDICT_NOT_TRIAGEABLE", "该巡检结果的结论为 rejected，只有 confirmed（存在漏洞）或 review（需人工复核）的结果可以采信或驳回"));

        mockMvc.perform(post(BASE + "/reject").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"reason\":\"原因\"}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("VERDICT_NOT_TRIAGEABLE"))
                .andExpect(jsonPath("$.message").value("该巡检结果的结论为 rejected，只有 confirmed（存在漏洞）或 review（需人工复核）的结果可以采信或驳回"));
    }

    @Test
    void aResultWithoutALinkedSnapshotIs409() throws Exception {
        when(triageService.adopt(9001L, "alice"))
                .thenThrow(new EntryPatrolTriageException(409, "NO_LINKED_SNAPSHOT", "该巡检结果没有关联漏洞快照行，无法采信或驳回"));

        mockMvc.perform(post(BASE + "/adopt"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("NO_LINKED_SNAPSHOT"));
    }

    @Test
    void anOverlongReasonIs400() throws Exception {
        when(triageService.reject(9001L, "太长", "alice"))
                .thenThrow(new EntryPatrolTriageException(400, "REASON_TOO_LONG", "驳回原因不能超过 500 字，当前 501 字"));

        mockMvc.perform(post(BASE + "/reject").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"reason\":\"太长\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("驳回原因不能超过 500 字，当前 501 字"));
    }

    @Test
    void anUnexpectedFailureIs500WithTheUnifiedErrorBody() throws Exception {
        when(triageService.adopt(9001L, "alice")).thenThrow(new IllegalStateException("boom"));

        mockMvc.perform(post(BASE + "/adopt"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.errorCode").exists());
    }

    @Test
    void bothEndpointsDeclareTheHandlingWritePermission() throws Exception {
        // 与台账处置写端点同一个开关（finding.server-authorization-enabled）：关掉开关时一并放开
        String expected = "@findingAuthz.canUpdate()";
        PreAuthorize adopt = EntryPatrolController.class.getMethod("adoptResult", Long.class)
                .getAnnotation(PreAuthorize.class);
        PreAuthorize reject = EntryPatrolController.class.getMethod("rejectResult", Long.class, java.util.Map.class)
                .getAnnotation(PreAuthorize.class);

        // 改处置状态的接口必须有方法级权限注解，且与台账处置写端点走同一个权限判定
        assertNotNull(adopt, "采信端点缺方法级权限注解");
        assertNotNull(reject, "驳回端点缺方法级权限注解");
        assertEquals(expected, adopt.value());
        assertEquals(expected, reject.value());
    }

    @Test
    void endpointsAreMappedUnderTheExistingPatrolPrefix() throws Exception {
        when(triageService.adopt(9001L, "alice")).thenReturn(new PatrolTriageResult(1L, 2L, "confirmed"));
        when(triageService.reject(9001L, "原因", "alice")).thenReturn(new PatrolTriageResult(1L, 2L, "false_positive"));

        mockMvc.perform(post("/api/ai-audit/entry-patrol/results/9001/adopt")).andExpect(status().isOk());
        mockMvc.perform(post("/api/ai-audit/entry-patrol/results/9001/reject")
                        .contentType(MediaType.APPLICATION_JSON).content("{\"reason\":\"原因\"}"))
                .andExpect(status().isOk());
        // 两个端点都是 POST；GET 不支持
        mockMvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                        .get("/api/ai-audit/entry-patrol/results/9001/adopt"))
                .andExpect(status().isMethodNotAllowed());
    }
}
