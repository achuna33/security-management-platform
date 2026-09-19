package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class MaskingUtilTest {

    @Test
    void maskShorterThanEightIsFullyMasked() {
        assertEquals("****", MaskingUtil.mask("abc"));
        assertEquals("****", MaskingUtil.mask("1234567"));
    }

    @Test
    void maskEightToElevenKeepsLastTwoOnly() {
        assertEquals("******89", MaskingUtil.mask("12345689"));
        assertEquals("*********yz", MaskingUtil.mask("123456789yz"));
    }

    @Test
    void maskAtLeastTwelveKeepsFirstThreeAndLastFour() {
        assertEquals("sk-*****efgh", MaskingUtil.mask("sk-abcdeefgh"));
        assertEquals("abc*****ijkl", MaskingUtil.mask("abcdefghijkl"));
    }

    @Test
    void maskNullOrEmptyIsNull() {
        assertNull(MaskingUtil.mask(null));
        assertNull(MaskingUtil.mask(""));
    }
}
