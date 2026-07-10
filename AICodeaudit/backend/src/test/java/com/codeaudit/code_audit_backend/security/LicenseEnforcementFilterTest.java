package com.codeaudit.code_audit_backend.security;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.junit.jupiter.api.Assertions.assertEquals;

class LicenseEnforcementFilterTest {

    @Test
    void resolveApiPathUsesServletPath() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setContextPath("/app");
        request.setServletPath("/api/license/status");
        request.setRequestURI("/app/api/license/status");
        assertEquals("/api/license/status", LicenseEnforcementFilter.resolveApiPath(request));
    }

    @Test
    void resolveApiPathStripsContextPathWhenServletPathEmpty() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setContextPath("/ctx");
        request.setRequestURI("/ctx/api/license/upload");
        assertEquals("/api/license/upload", LicenseEnforcementFilter.resolveApiPath(request));
    }
}
