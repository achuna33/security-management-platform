package com.codeaudit.code_audit_backend.vulnintel;

import com.alibaba.fastjson2.JSONObject;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class OsvVulnJsonMapperCvssTest {

    @Test
    void extractCvssScore_readsNumericScore() {
        JSONObject vuln = new JSONObject();
        vuln.put("severity", com.alibaba.fastjson2.JSON.parseArray(
                "[{\"type\":\"CVSS_V3\",\"score\":\"9.8\"}]"));
        assertEquals(9.8, OsvVulnJsonMapper.extractCvssScore(vuln), 0.001);
    }

    @Test
    void extractCvssScore_whenMissing_returnsNull() {
        assertNull(OsvVulnJsonMapper.extractCvssScore(new JSONObject()));
    }
}
