package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.supplement.AuditSupplementRuntimeBinding;
import com.codeaudit.code_audit_backend.audit.ai.supplement.AuditSupplementRuntimeStore;
import com.codeaudit.code_audit_backend.audit.ai.supplement.AuditSupplementSession;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementInDifyPolicy;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodItem;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodRequest;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodResult;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodService;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodStatus;
import com.codeaudit.code_audit_backend.dto.SupplementMethodsApiRequest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.ResponseEntity;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class SupplementMethodControllerTest {

    @Mock
    private SupplementMethodService supplementMethodService;

    @Mock
    private AuditSupplementRuntimeStore runtimeStore;

    private SupplementInDifyPolicy policy;
    private SupplementMethodController controller;

    @BeforeEach
    void setUp() {
        policy = new SupplementInDifyPolicy();
        policy.setGlobalEnabledForTests(true);
        policy.setProjectIdsRawForTests("");
        controller = new SupplementMethodController(supplementMethodService, runtimeStore, policy);
    }

    @Test
    void flagDisabled_returns403EvenWithValidToken() {
        policy.setGlobalEnabledForTests(false);
        AuditSupplementSession session = AuditSupplementSession.builder()
                .projectId(11L)
                .defectId(22L)
                .build();
        AuditSupplementRuntimeBinding binding = AuditSupplementRuntimeBinding.builder()
                .session(session)
                .build();
        when(runtimeStore.resolve("tok-1")).thenReturn(Optional.of(binding));

        SupplementMethodsApiRequest body = new SupplementMethodsApiRequest();
        body.setAuditToken("tok-1");

        ResponseEntity<Map<String, Object>> response = controller.supplementMethods(body);

        assertEquals(403, response.getStatusCodeValue());
        assertFalse((Boolean) response.getBody().get("ok"));
        assertEquals("supplement-in-dify disabled", response.getBody().get("message"));
        assertEquals(false, response.getBody().get("supplementInDifyEffective"));
        verify(supplementMethodService, never()).resolve(any(), any(), any());
    }

    @Test
    void projectAllowlist_allowsGrayProjectWhenGlobalOff() {
        policy.setGlobalEnabledForTests(false);
        policy.setProjectIdsRawForTests("11");
        AuditSupplementSession session = AuditSupplementSession.builder()
                .projectId(11L)
                .defectId(22L)
                .supplementedSignatures(new LinkedHashSet<>())
                .build();
        CallChainAuditContext ctx = mock(CallChainAuditContext.class);
        ProjectArchiveSession archive = mock(ProjectArchiveSession.class);
        when(runtimeStore.resolve("tok-g")).thenReturn(Optional.of(AuditSupplementRuntimeBinding.builder()
                .session(session)
                .auditContext(ctx)
                .archiveSession(archive)
                .build()));
        when(supplementMethodService.resolve(eq(ctx), eq(archive), any(SupplementMethodRequest.class)))
                .thenReturn(SupplementMethodResult.builder()
                        .ok(true)
                        .supplementText("X")
                        .maxPerRound(8)
                        .sentThisRound(1)
                        .totalSent(1)
                        .items(Collections.emptyList())
                        .build());

        SupplementMethodsApiRequest body = new SupplementMethodsApiRequest();
        body.setAuditToken("tok-g");

        ResponseEntity<Map<String, Object>> response = controller.supplementMethods(body);

        assertEquals(200, response.getStatusCodeValue());
        assertTrue((Boolean) response.getBody().get("supplementInDifyEffective"));
        assertEquals(false, response.getBody().get("supplementInDifyGlobal"));
    }

    @Test
    void missingToken_returns400() {
        SupplementMethodsApiRequest body = new SupplementMethodsApiRequest();
        ResponseEntity<Map<String, Object>> response = controller.supplementMethods(body);

        assertEquals(400, response.getStatusCodeValue());
        assertFalse((Boolean) response.getBody().get("ok"));
        assertEquals("auditToken required", response.getBody().get("message"));
    }

    @Test
    void invalidToken_returns401() {
        SupplementMethodsApiRequest body = new SupplementMethodsApiRequest();
        body.setAuditToken("bad-token");
        when(runtimeStore.resolve("bad-token")).thenReturn(Optional.empty());

        ResponseEntity<Map<String, Object>> response = controller.supplementMethods(body);

        assertEquals(401, response.getStatusCodeValue());
        assertEquals("invalid or expired auditToken", response.getBody().get("message"));
    }

    @Test
    void validToken_delegatesToServiceAndMapsResponse() {
        AuditSupplementSession session = AuditSupplementSession.builder()
                .projectId(11L)
                .defectId(22L)
                .supplementedSignatures(new LinkedHashSet<>(Collections.singletonList("already()V")))
                .build();
        CallChainAuditContext ctx = mock(CallChainAuditContext.class);
        ProjectArchiveSession archive = mock(ProjectArchiveSession.class);
        AuditSupplementRuntimeBinding binding = AuditSupplementRuntimeBinding.builder()
                .session(session)
                .auditContext(ctx)
                .archiveSession(archive)
                .build();
        when(runtimeStore.resolve("tok-1")).thenReturn(Optional.of(binding));

        SupplementMethodResult result = SupplementMethodResult.builder()
                .ok(true)
                .supplementText("### Foo\ncode")
                .guidance(null)
                .maxPerRound(8)
                .sentThisRound(1)
                .totalSent(2)
                .items(Collections.singletonList(SupplementMethodItem.builder()
                        .requested("com.example.Foo.bar()V")
                        .resolvedSignature("com.example.Foo.bar()V")
                        .status(SupplementMethodStatus.FOUND)
                        .message("ok")
                        .build()))
                .build();
        when(supplementMethodService.resolve(eq(ctx), eq(archive), any(SupplementMethodRequest.class)))
                .thenReturn(result);

        SupplementMethodsApiRequest body = new SupplementMethodsApiRequest();
        body.setAuditToken("tok-1");
        body.setRequestedMethods(Collections.singletonList("com.example.Foo.bar()V"));
        body.setReason("need helper");
        body.setMethod("legacy");

        ResponseEntity<Map<String, Object>> response = controller.supplementMethods(body);

        assertEquals(200, response.getStatusCodeValue());
        Map<String, Object> resp = response.getBody();
        assertNotNull(resp);
        assertTrue((Boolean) resp.get("ok"));
        assertEquals("### Foo\ncode", resp.get("supplementText"));
        assertEquals(true, resp.get("supplementInDifyFlag"));
        assertEquals(true, resp.get("supplementInDifyEffective"));

        ArgumentCaptor<SupplementMethodRequest> captor =
                ArgumentCaptor.forClass(SupplementMethodRequest.class);
        verify(supplementMethodService).resolve(eq(ctx), eq(archive), captor.capture());
        SupplementMethodRequest req = captor.getValue();
        assertEquals(Long.valueOf(11L), req.getProjectId());
        assertEquals(Long.valueOf(22L), req.getDefectId());
        assertEquals("need helper", req.getReason());
        assertEquals("legacy", req.getLegacyMethod());
        assertEquals(Collections.singletonList("com.example.Foo.bar()V"), req.getRequestedMethods());
        assertTrue(req.getAlreadySupplemented().contains("already()V"));
    }
}
