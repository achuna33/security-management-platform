package com.codeaudit.scanorch.log;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.util.ReflectionTestUtils;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class InternalLogTokenFilterTest {

    @Test
    void emptyConfiguredToken_rejects() throws Exception {
        InternalLogTokenFilter filter = new InternalLogTokenFilter();
        ReflectionTestUtils.setField(filter, "configuredToken", "");
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/internal/logs");
        req.addHeader(InternalLogTokenFilter.TOKEN_HEADER, "any");
        MockHttpServletResponse resp = new MockHttpServletResponse();
        filter.doFilter(req, resp, new MockFilterChain());
        assertEquals(401, resp.getStatus());
    }

    @Test
    void matchingToken_passes() throws Exception {
        InternalLogTokenFilter filter = new InternalLogTokenFilter();
        ReflectionTestUtils.setField(filter, "configuredToken", "secret-token");
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/internal/logs");
        req.addHeader(InternalLogTokenFilter.TOKEN_HEADER, "secret-token");
        MockHttpServletResponse resp = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        filter.doFilter(req, resp, chain);
        assertEquals(200, resp.getStatus());
        assertTrue(chain.getRequest() != null);
    }

    @Test
    void wrongToken_rejects() throws Exception {
        InternalLogTokenFilter filter = new InternalLogTokenFilter();
        ReflectionTestUtils.setField(filter, "configuredToken", "secret-token");
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/internal/logs");
        req.addHeader(InternalLogTokenFilter.TOKEN_HEADER, "nope");
        MockHttpServletResponse resp = new MockHttpServletResponse();
        filter.doFilter(req, resp, new MockFilterChain());
        assertEquals(401, resp.getStatus());
        assertFalse(resp.getContentAsString().contains("secret-token"));
    }

    @Test
    void shouldNotFilter_otherPaths() {
        InternalLogTokenFilter filter = new InternalLogTokenFilter();
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/actuator/health");
        assertTrue(filter.shouldNotFilter(req));
        MockHttpServletRequest logs = new MockHttpServletRequest("GET", "/internal/logs");
        assertFalse(filter.shouldNotFilter(logs));
    }
}
