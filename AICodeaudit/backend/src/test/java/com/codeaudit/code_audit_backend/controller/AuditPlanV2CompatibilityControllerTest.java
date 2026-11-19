package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditAssessmentViewService;
import com.codeaudit.code_audit_backend.model.AuditPlanEntity;
import com.codeaudit.code_audit_backend.repository.AuditPlanRepository;
import com.codeaudit.code_audit_backend.repository.AuditPlanUnitRepository;
import com.codeaudit.code_audit_backend.security.SecurityAgentAuthorizationService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.server.ResponseStatusException;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class AuditPlanV2CompatibilityControllerTest {
    private final AuditPlanRepository plans = mock(AuditPlanRepository.class);
    private final AuditPlanUnitRepository units = mock(AuditPlanUnitRepository.class);
    private final AuditAssessmentViewService views = mock(AuditAssessmentViewService.class);
    private final SecurityAgentAuthorizationService authorization = mock(SecurityAgentAuthorizationService.class);
    private final AuditPlanViewController controller = new AuditPlanViewController();
    private AuditPlanEntity plan;

    @BeforeEach
    void setup() {
        ReflectionTestUtils.setField(controller, "planRepository", plans);
        ReflectionTestUtils.setField(controller, "unitRepository", units);
        ReflectionTestUtils.setField(controller, "assessmentViews", views);
        ReflectionTestUtils.setField(controller, "authorization", authorization);
        plan = new AuditPlanEntity();
        plan.setId(17L); plan.setProjectId(7L); plan.setSnapshotId(3L); plan.setContractVersion(2);
        when(plans.findById(17L)).thenReturn(Optional.of(plan));
    }

    @Test
    void defaultV1ViewOfV2PlanUsesAuthorizedProjectionInsteadOfLegacyRows() {
        Map<String, Object> projected = Collections.<String, Object>singletonMap("legacyProjectionLossy", true);
        when(views.legacyUnits(17L, 0, 20)).thenReturn(projected);
        when(views.legacyCoverage(17L)).thenReturn(projected);
        assertSame(projected, controller.planUnits(17L, "v1", 0, 20).getBody());
        assertSame(projected, controller.planCoverage(17L, "v1").getBody());
        verifyNoInteractions(units);
    }

    @Test
    void v1CannotBypassV2PermissionCheckOrTurnDenialIntoEmptySuccess() {
        when(views.legacyCoverage(17L)).thenThrow(new ResponseStatusException(HttpStatus.FORBIDDEN, "PROJECT_ACCESS_DENIED"));
        when(views.legacyUnits(17L, 0, 20)).thenThrow(new ResponseStatusException(HttpStatus.FORBIDDEN, "PROJECT_ACCESS_DENIED"));
        assertEquals(403, assertThrows(ResponseStatusException.class, () -> controller.planCoverage(17L, "v1")).getRawStatusCode());
        assertEquals(403, assertThrows(ResponseStatusException.class, () -> controller.planUnits(17L, "v1", 0, 20)).getRawStatusCode());
        verifyNoInteractions(units);
    }

    @Test
    void projectListChecksPermissionBeforeReadingAndDoesNotComputeV2FromAuditedRows() {
        assertEquals(403, assertThrows(ResponseStatusException.class, () -> controller.projectPlans(7L)).getRawStatusCode());
        verifyNoInteractions(plans, units, views);
        when(authorization.canViewExistingProject(7L)).thenReturn(true);
        when(plans.findByProjectIdOrderByIdDesc(7L)).thenReturn(Collections.singletonList(plan));
        Map<String, Object> coverage = new LinkedHashMap<>();
        coverage.put("totalUnits", 1); coverage.put("executionDispositionRate", 1.0); coverage.put("semanticClosureRate", 0.0);
        when(views.coverage(17L)).thenReturn(coverage);
        Map<String, Object> body = controller.projectPlans(7L).getBody();
        Map<?, ?> row = (Map<?, ?>) ((List<?>) body.get("plans")).get(0);
        assertEquals(0.0, row.get("semanticClosureRate"));
        assertNull(row.get("mandatoryDispositionRate"));
        assertEquals(true, row.get("legacyProjectionLossy"));
        verifyNoInteractions(units);
    }
}
