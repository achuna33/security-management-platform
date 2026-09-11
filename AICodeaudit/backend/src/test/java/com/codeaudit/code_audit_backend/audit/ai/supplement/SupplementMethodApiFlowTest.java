package com.codeaudit.code_audit_backend.audit.ai.supplement;

import com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.CallChainCodeExtractor;
import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.controller.SupplementMethodController;
import com.codeaudit.code_audit_backend.dto.SupplementMethodsApiRequest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.ResponseEntity;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

/**
 * 旁路联调路径：register → HTTP controller → SupplementMethodService（不经 Orchestrator）。
 */
@ExtendWith(MockitoExtension.class)
class SupplementMethodApiFlowTest {

    @Mock
    private CallChainCodeExtractor extractor;

    @Mock
    private ProjectArchiveSession archiveSession;

    private AuditSupplementTokenService tokenService;
    private AuditSupplementRuntimeStore runtimeStore;
    private SupplementMethodController controller;

    @BeforeEach
    void setUp() {
        tokenService = new AuditSupplementTokenService();
        ReflectionTestUtils.setField(tokenService, "ttlSeconds", 1800L);
        ReflectionTestUtils.setField(tokenService, "secret", "flow-test-secret");
        runtimeStore = new AuditSupplementRuntimeStore(tokenService);
        SupplementMethodService service = new SupplementMethodService(extractor,
                new com.codeaudit.code_audit_backend.audit.ai.codestore.SupplementSourceRouter(null, null, null, null, extractor, null, null));
        SupplementInDifyPolicy policy = new SupplementInDifyPolicy();
        policy.setGlobalEnabledForTests(true);
        policy.setProjectIdsRawForTests("");
        controller = new SupplementMethodController(service, runtimeStore, policy);
    }

    @Test
    void registerThenHttp_returnsFoundSupplement() {
        CallChainFrame frame = CallChainFrame.builder()
                .logicalSignature("com.example.Foo.bar()V")
                .normalizedSignature("com.example.Foo.bar()V")
                .className("com.example.Foo")
                .methodName("bar")
                .methodBlock("void bar(){}")
                .fullCode(true)
                .codeSource(CallChainFrame.CodeSource.PROJECT)
                .role(CallChainFrame.FrameRole.INTERMEDIATE)
                .index(0)
                .build();
        CallChainAuditContext ctx = CallChainAuditContext.builder()
                .defectId(99L)
                .chainFrames(new ArrayList<>(Collections.singletonList(frame)))
                .build();
        when(extractor.buildSupplementCodeBlocks(any())).thenReturn("### Foo.bar\nvoid bar(){}");

        AuditSupplementSession session = runtimeStore.register(9L, 99L, 1L, ctx, archiveSession);

        SupplementMethodsApiRequest body = new SupplementMethodsApiRequest();
        body.setAuditToken(session.getTokenId());
        body.setRequestedMethods(new ArrayList<>(Collections.singletonList("com.example.Foo.bar()V")));
        body.setReason("unit-flow");

        ResponseEntity<Map<String, Object>> response = controller.supplementMethods(body);

        assertEquals(200, response.getStatusCodeValue());
        assertTrue((Boolean) response.getBody().get("ok"));
        assertTrue(String.valueOf(response.getBody().get("supplementText")).contains("Foo.bar"));
        assertEquals(true, response.getBody().get("supplementInDifyFlag"));
    }

    @Test
    void flagOff_blocksEvenAfterRegister() {
        SupplementInDifyPolicy policy = new SupplementInDifyPolicy();
        policy.setGlobalEnabledForTests(false);
        policy.setProjectIdsRawForTests("");
        controller = new SupplementMethodController(
                new SupplementMethodService(extractor, new com.codeaudit.code_audit_backend.audit.ai.codestore.SupplementSourceRouter(null, null, null, null, extractor, null, null)), runtimeStore, policy);
        CallChainFrame frame = CallChainFrame.builder()
                .logicalSignature("com.example.Foo.bar()V")
                .normalizedSignature("com.example.Foo.bar()V")
                .className("com.example.Foo")
                .methodName("bar")
                .methodBlock("void bar(){}")
                .fullCode(true)
                .codeSource(CallChainFrame.CodeSource.PROJECT)
                .role(CallChainFrame.FrameRole.INTERMEDIATE)
                .index(0)
                .build();
        CallChainAuditContext ctx = CallChainAuditContext.builder()
                .defectId(99L)
                .chainFrames(new ArrayList<>(Collections.singletonList(frame)))
                .build();
        AuditSupplementSession session = runtimeStore.register(9L, 99L, 1L, ctx, archiveSession);

        SupplementMethodsApiRequest body = new SupplementMethodsApiRequest();
        body.setAuditToken(session.getTokenId());
        body.setRequestedMethods(new ArrayList<>(Collections.singletonList("com.example.Foo.bar()V")));

        ResponseEntity<Map<String, Object>> response = controller.supplementMethods(body);

        assertEquals(403, response.getStatusCodeValue());
        // ErrorResultMaps 标准失败体:消息落在 message 键(非 error)
        assertEquals("supplement-in-dify disabled", response.getBody().get("message"));
    }
}
