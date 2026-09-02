package com.audit.util;

import com.audit.dto.VulnerabilityTransitionDto;
import org.aopalliance.intercept.MethodInvocation;
import org.junit.jupiter.api.Test;
import org.springframework.expression.EvaluationContext;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.access.expression.method.DefaultMethodSecurityExpressionHandler;

import java.util.Arrays;
import java.lang.reflect.Method;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ActionPermissionsTest {

    private final SpelExpressionParser parser = new SpelExpressionParser();

    @Test
    void myVulnerabilitiesRequireTheMenuPermission() {
        assertTrue(evaluate(
                ActionPermissions.CAN_VIEW_MY_VULNERABILITIES,
                authentication("PERMISSION_VULNERABILITIES-MY"),
                "p1",
                null));
        assertFalse(evaluate(
                ActionPermissions.CAN_VIEW_MY_VULNERABILITIES,
                authentication("PERMISSION_VULNERABILITIES-TRANSITION"),
                "p1",
                null));
    }

    @Test
    void vulnerabilityListAllowsMenuOrManageActionPermissions() {
        assertTrue(evaluate(
                ActionPermissions.CAN_VIEW_VULNERABILITIES,
                authentication("PERMISSION_VULNERABILITIES"),
                "p1",
                null));
        assertTrue(evaluate(
                ActionPermissions.CAN_VIEW_VULNERABILITIES,
                authentication("PERMISSION_VULNERABILITIES-EDIT"),
                "p1",
                null));
        assertFalse(evaluate(
                ActionPermissions.CAN_VIEW_VULNERABILITIES,
                authentication("PERMISSION_VULNERABILITIES-MY"),
                "p1",
                null));
        assertFalse(evaluate(
                ActionPermissions.CAN_VIEW_VULNERABILITIES,
                authentication("PERMISSION_VULNERABILITIES-TRANSITION"),
                "p1",
                null));
    }

    @Test
    void vulnerabilityListAllowsTabViewPermissions() {
        assertTrue(evaluate(
                ActionPermissions.CAN_VIEW_VULNERABILITIES,
                authentication("PERMISSION_VULNERABILITIES-VIEW-SCAN"),
                "p1",
                null));
        assertFalse(evaluate(
                ActionPermissions.CAN_VIEW_VULNERABILITIES,
                authentication("PERMISSION_VULNERABILITIES-TRANSITION"),
                "p1",
                null));
    }

    @Test
    void vulnerabilityApprovalsAllowMenuOrReviewActionPermissions() {
        assertTrue(evaluate(
                ActionPermissions.CAN_VIEW_VULNERABILITY_APPROVALS,
                authentication("PERMISSION_VULNERABILITY-APPROVALS"),
                "p1",
                null));
        assertTrue(evaluate(
                ActionPermissions.CAN_VIEW_VULNERABILITY_APPROVALS,
                authentication("PERMISSION_VULNERABILITIES-APPROVE"),
                "p1",
                null));
        assertFalse(evaluate(
                ActionPermissions.CAN_VIEW_VULNERABILITY_APPROVALS,
                authentication("PERMISSION_VULNERABILITIES-EDIT"),
                "p1",
                null));
    }

    @Test
    void createImportPermissionCannotAuthorizeOverwriteMode() {
        Authentication authentication = authentication("PERMISSION_SYSTEMS-IMPORT-CREATE");

        assertTrue(evaluate(ActionPermissions.CAN_IMPORT_SYSTEMS, authentication, "p1", "create"));
        assertFalse(evaluate(ActionPermissions.CAN_IMPORT_SYSTEMS, authentication, "p1", "overwrite"));
        assertFalse(evaluate(ActionPermissions.CAN_IMPORT_SYSTEMS, authentication, "p1", "cover"));
    }

    @Test
    void overwriteImportPermissionOnlyAuthorizesOverwriteMode() {
        Authentication authentication = authentication("PERMISSION_SYSTEMS-IMPORT-OVERWRITE");

        assertFalse(evaluate(ActionPermissions.CAN_IMPORT_SYSTEMS, authentication, "p1", "create"));
        assertTrue(evaluate(ActionPermissions.CAN_IMPORT_SYSTEMS, authentication, "p1", "overwrite"));
    }

    @Test
    void closeAndIgnoreTransitionsRequireDedicatedPermissions() {
        VulnerabilityTransitionDto close = new VulnerabilityTransitionDto("closed", null, null);
        VulnerabilityTransitionDto nonVulnerabilityClose =
                new VulnerabilityTransitionDto("closed", "研发确认", null, "non_vulnerability", "研发确认");
        VulnerabilityTransitionDto ignore = new VulnerabilityTransitionDto("ignored", null, null);
        VulnerabilityTransitionDto progress = new VulnerabilityTransitionDto("in_progress", null, null);
        VulnerabilityTransitionDto pendingVerify = new VulnerabilityTransitionDto("pending_verify", null, null);
        Authentication transitionOnly = authentication("PERMISSION_VULNERABILITIES-TRANSITION");

        assertTrue(evaluate(ActionPermissions.CAN_TRANSITION_VULNERABILITY, transitionOnly, "p1", progress));
        assertFalse(evaluate(ActionPermissions.CAN_TRANSITION_VULNERABILITY, transitionOnly, "p1", close));
        assertFalse(evaluate(ActionPermissions.CAN_TRANSITION_VULNERABILITY,
                transitionOnly, "p1", nonVulnerabilityClose));
        assertFalse(evaluate(ActionPermissions.CAN_TRANSITION_VULNERABILITY, transitionOnly, "p1", pendingVerify));
        assertFalse(evaluate(ActionPermissions.CAN_TRANSITION_VULNERABILITY, transitionOnly, "p1", ignore));
        assertTrue(evaluate(ActionPermissions.CAN_TRANSITION_VULNERABILITY,
                authentication("PERMISSION_VULNERABILITIES-CLOSE"), "p1", close));
        assertTrue(evaluate(ActionPermissions.CAN_TRANSITION_VULNERABILITY,
                authentication("PERMISSION_VULNERABILITIES-CLOSE-NON-VULNERABILITY"), "p1", nonVulnerabilityClose));
        assertTrue(evaluate(ActionPermissions.CAN_TRANSITION_VULNERABILITY,
                authentication("PERMISSION_VULNERABILITIES-SUBMIT-FIX"), "p1", pendingVerify));
        assertTrue(evaluate(ActionPermissions.CAN_TRANSITION_VULNERABILITY,
                authentication("PERMISSION_VULNERABILITIES-IGNORE"), "p1", ignore));
    }

    @Test
    void transitionWithAssigneeRequiresAssignPermissionToo() {
        VulnerabilityTransitionDto progressWithAssignee =
                new VulnerabilityTransitionDto("in_progress", "转派修复", 9L);

        assertFalse(evaluate(ActionPermissions.CAN_TRANSITION_VULNERABILITY,
                authentication("PERMISSION_VULNERABILITIES-TRANSITION"), "p1", progressWithAssignee));
        assertTrue(evaluate(ActionPermissions.CAN_TRANSITION_VULNERABILITY,
                authentication(
                        "PERMISSION_VULNERABILITIES-TRANSITION",
                        "PERMISSION_VULNERABILITIES-ASSIGN"),
                "p1",
                progressWithAssignee));
    }

    @Test
    void genericTransitionPermissionSupportsFlowActionsWithoutTransitionDto() {
        assertTrue(evaluate(
                ActionPermissions.CAN_TRANSITION_VULNERABILITIES,
                authentication("PERMISSION_VULNERABILITIES-TRANSITION"),
                "p1",
                null));
        assertFalse(evaluate(
                ActionPermissions.CAN_TRANSITION_VULNERABILITIES,
                authentication("PERMISSION_VULNERABILITIES-EDIT"),
                "p1",
                null));
    }

    @Test
    void passwordAuditViewAllowsMenuOrTaskActionPermissions() {
        assertTrue(evaluate(
                ActionPermissions.CAN_VIEW_PASSWORD_AUDITS,
                authentication("PERMISSION_PASSWORD-AUDITS"),
                "p1",
                null));
        assertTrue(evaluate(
                ActionPermissions.CAN_VIEW_PASSWORD_AUDITS,
                authentication("PERMISSION_PASSWORD-AUDITS-CREATE"),
                "p1",
                null));
        assertFalse(evaluate(
                ActionPermissions.CAN_VIEW_PASSWORD_AUDITS,
                authentication("PERMISSION_PASSWORD-DICTIONARY-MANAGE"),
                "p1",
                null));
    }

    private Authentication authentication(String... authorities) {
        return new UsernamePasswordAuthenticationToken(
                "tester",
                "n/a",
                Arrays.stream(authorities)
                        .map(SimpleGrantedAuthority::new)
                        .collect(Collectors.toList()));
    }

    private boolean evaluate(String expression, Authentication authentication, String variable, Object value) {
        DefaultMethodSecurityExpressionHandler handler = new DefaultMethodSecurityExpressionHandler();
        MethodInvocation invocation = mock(MethodInvocation.class);
        when(invocation.getThis()).thenReturn(this);
        try {
            Method method = ActionPermissionsTest.class.getDeclaredMethod("securedMethod", Object.class);
            when(invocation.getMethod()).thenReturn(method);
        } catch (NoSuchMethodException e) {
            throw new IllegalStateException(e);
        }
        EvaluationContext context = handler.createEvaluationContext(authentication, invocation);
        context.setVariable(variable, value);
        return Boolean.TRUE.equals(parser.parseExpression(expression).getValue(context, Boolean.class));
    }

    @SuppressWarnings("unused")
    private void securedMethod(Object argument) {
    }
}
