package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ClientIpUtilsTest {

    @Test
    void resolveClientIp_prefersXForwardedFor() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("X-Forwarded-For", "203.0.113.10, 10.0.0.1");
        assertEquals("203.0.113.10", ClientIpUtils.resolveClientIp(request));
    }

    @Test
    void resolveClientIp_usesXRealIpWhenForwardedMissing() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("X-Real-IP", "198.51.100.5");
        request.setRemoteAddr("10.0.0.2");
        assertEquals("198.51.100.5", ClientIpUtils.resolveClientIp(request));
    }

    @Test
    void resolveClientIp_fallsBackToRemoteAddr() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("192.168.1.20");
        assertEquals("192.168.1.20", ClientIpUtils.resolveClientIp(request));
    }

    @Test
    void resolveClientIp_returnsUnknownWhenMissing() {
        assertEquals("unknown", ClientIpUtils.resolveClientIp(null));
    }
}
