package com.audit.integration.sast;

import com.audit.service.SastIntegrationConfigService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.util.ReflectionTestUtils;

import javax.servlet.ServletException;
import java.io.IOException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class SastIntegrationAuthFilterTest {

    @AfterEach
    void clearSecurityContext() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void rejectsInvalidToken() throws ServletException, IOException {
        SastIntegrationAuthFilter filter = filterWithToken("expected-token");
        MockHttpServletRequest request = integrationRequest("wrong-token");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, new MockFilterChain());

        assertEquals(401, response.getStatus());
        // TODO-017：机器对机器失败体为平台标准 JSON（原 sendError 纯文本退役）
        com.fasterxml.jackson.databind.JsonNode body = new com.fasterxml.jackson.databind.ObjectMapper()
                .readTree(response.getContentAsString());
        assertEquals(false, body.path("success").asBoolean(true));
        assertEquals("UNAUTHORIZED", body.path("errorCode").asText());
        assertEquals("Invalid integration token", body.path("message").asText());
        assertEquals(false, body.path("retryable").asBoolean(true));
    }

    @Test
    void grantsDedicatedIntegrationAuthority() throws ServletException, IOException {
        SastIntegrationAuthFilter filter = filterWithToken("expected-token");
        MockHttpServletRequest request = integrationRequest("expected-token");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, new MockFilterChain());

        assertEquals(200, response.getStatus());
        assertNotNull(SecurityContextHolder.getContext().getAuthentication());
        assertEquals(
                IntegrationSyncConstants.AUTHORITY,
                SecurityContextHolder.getContext().getAuthentication()
                        .getAuthorities().iterator().next().getAuthority());
    }

    @Test
    void rejectsWhenIntegrationDisabled() throws ServletException, IOException {
        SastIntegrationAuthFilter filter = filterWithConfig(false, "expected-token");
        MockHttpServletRequest request = integrationRequest("expected-token");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, new MockFilterChain());

        assertEquals(503, response.getStatus());
    }

    private SastIntegrationAuthFilter filterWithToken(String token) {
        return filterWithConfig(true, token);
    }

    private SastIntegrationAuthFilter filterWithConfig(boolean enabled, String token) {
        SastIntegrationConfigService configService = mock(SastIntegrationConfigService.class);
        when(configService.getEffectiveConfig()).thenReturn(
                new SastIntegrationConfigService.EffectiveConfig(enabled, token, "http://127.0.0.1:8080/api", true));
        SastIntegrationAuthFilter filter = new SastIntegrationAuthFilter();
        ReflectionTestUtils.setField(filter, "configService", configService);
        return filter;
    }

    private MockHttpServletRequest integrationRequest(String token) {
        MockHttpServletRequest request = new MockHttpServletRequest(
                "POST", "/api/integrations/sast/vulnerabilities/upsert-batch");
        request.addHeader(SastIntegrationAuthFilter.INTEGRATION_TOKEN_HEADER, token);
        return request;
    }
}
