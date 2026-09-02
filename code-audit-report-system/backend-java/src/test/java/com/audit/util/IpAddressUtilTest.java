package com.audit.util;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IpAddressUtilTest {

    @Test
    void looksLikeIpAddress_detectsIpv4() {
        assertTrue(IpAddressUtil.looksLikeIpAddress("10.1.70.11"));
        assertTrue(IpAddressUtil.looksLikeIpAddress(" 10.1.48.159 "));
        assertFalse(IpAddressUtil.looksLikeIpAddress("核心交易系统"));
        assertFalse(IpAddressUtil.looksLikeIpAddress("999.999.999.999"));
    }
}
