package com.codeaudit.code_audit_backend.security;

import com.codeaudit.code_audit_backend.license.LicenseAccessChecker;
import com.codeaudit.code_audit_backend.license.LicenseEnforcementPolicy;
import com.codeaudit.code_audit_backend.license.LicenseService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class LicenseEnforcementFilterAllowlistTest {

    private LicenseEnforcementFilter filter;
    private MockHttpServletResponse response;

    @BeforeEach
    void setUp() {
        LicenseAccessChecker accessChecker = mock(LicenseAccessChecker.class);
        LicenseEnforcementPolicy policy = mock(LicenseEnforcementPolicy.class);
        when(policy.isEnforcementActive()).thenReturn(true);
        when(accessChecker.isApiAccessAllowed()).thenReturn(false);
        LicenseService licenseService = mock(LicenseService.class);
        filter = new LicenseEnforcementFilter(accessChecker, policy, licenseService);
        response = new MockHttpServletResponse();
    }

    @Test
    void allowsUiConfigWithoutLicense() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/system/ui-config");
        request.setServletPath("/api/system/ui-config");
        MockFilterChain chain = new MockFilterChain();
        filter.doFilter(request, response, chain);
        assertEquals(200, response.getStatus());
    }

    @Test
    void allowsUiIconWithoutLicense() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/system/ui-icon");
        request.setServletPath("/api/system/ui-icon");
        MockFilterChain chain = new MockFilterChain();
        filter.doFilter(request, response, chain);
        assertEquals(200, response.getStatus());
    }

    @Test
    void allowsAuthLoginWithoutLicense() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/auth/login");
        request.setServletPath("/api/auth/login");
        MockFilterChain chain = new MockFilterChain();
        filter.doFilter(request, response, chain);
        assertEquals(200, response.getStatus());
    }
}
