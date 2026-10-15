package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * TODO-138：finding 级「Web 输入源」标记聚合规则回归。
 *
 * 口径：任一链 sourceKind ∈ {WEB_REQUEST, FILE_UPLOAD} → WEB；其他信任边界源 → OTHER_SOURCE；
 * 污点型规则未识别到源 → UNKNOWN（未发现 ≠ 不存在）；非污点型规则 → NOT_APPLICABLE。
 */
class InputSourceMarkAggregationTest {

    private static VulnerabilityDTO mark(String type, java.util.Set<String> chainKinds,
            String breakdownKind, Integer basePercent, Map<String, Object> entryChain) {
        VulnerabilityDTO dto = new VulnerabilityDTO();
        dto.setType(type);
        VulnerabilityServiceImpl.resolveInputSourceMark(dto,
                chainKinds == null ? Collections.<String>emptySet() : chainKinds,
                new LinkedHashSet<String>(),
                breakdownKind, null, basePercent,
                entryChain == null ? null : Collections.singletonList(entryChain));
        return dto;
    }

    @Test
    void anyWebChainYieldsWeb() {
        VulnerabilityDTO dto = mark("SQL_INJECTION",
                new LinkedHashSet<>(Arrays.asList("DESERIALIZATION", "WEB_REQUEST")), null, null, null);
        assertEquals("WEB", dto.getInputSourceMark());
    }

    @Test
    void headerCategoryFlowsThroughBreakdown() {
        VulnerabilityDTO dto = new VulnerabilityDTO();
        dto.setType("SQL_INJECTION");
        VulnerabilityServiceImpl.resolveInputSourceMark(dto,
                Collections.<String>emptySet(),
                new LinkedHashSet<String>(Collections.singletonList("HTTP_HEADER")),
                "WEB_REQUEST", "HTTP_HEADER", null, null);
        assertEquals("WEB", dto.getInputSourceMark());
        assertEquals(Collections.singletonList("HTTP_HEADER"), dto.getInputSourceCategories());
    }

    @Test
    void onlyNonWebKindsYieldOtherSource() {
        VulnerabilityDTO dto = mark("UNSAFE_DESERIALIZATION",
                new LinkedHashSet<>(Collections.singletonList("DESERIALIZATION")), null, null, null);
        assertEquals("OTHER_SOURCE", dto.getInputSourceMark());
    }

    @Test
    void legacyBasePercentFallback() {
        assertEquals("WEB", mark("XSS", null, null, 50, null).getInputSourceMark());
        assertEquals("WEB", mark("XSS", null, null, 45, null).getInputSourceMark());
        assertEquals("UNKNOWN", mark("XSS", null, null, 20, null).getInputSourceMark());
    }

    @Test
    void assumedAndUnknownKindsStayUnknownForTaintRules() {
        assertEquals("UNKNOWN",
                mark("SSRF", new LinkedHashSet<>(Collections.singletonList("ASSUMED_ALL_PARAMS")),
                        null, null, null).getInputSourceMark());
        assertEquals("UNKNOWN",
                mark("SSRF", new LinkedHashSet<>(Collections.singletonList("UNKNOWN")),
                        null, null, null).getInputSourceMark());
    }

    @Test
    void phpEntryReachControllerCrossValidatesWeb() {
        Map<String, Object> chain = new LinkedHashMap<String, Object>();
        chain.put("entryType", "controller");
        assertEquals("WEB", mark("SQL_INJECTION", null, null, null, chain).getInputSourceMark());

        Map<String, Object> route = new LinkedHashMap<String, Object>();
        route.put("entryType", "route");
        route.put("routeUri", "/user/search");
        assertEquals("WEB", mark("SQL_INJECTION", null, null, null, route).getInputSourceMark());

        Map<String, Object> cron = new LinkedHashMap<String, Object>();
        cron.put("entryType", "artisan-command");
        assertEquals("UNKNOWN", mark("SQL_INJECTION", null, null, null, cron).getInputSourceMark());
    }

    @Test
    void nonTaintRuleTypeIsNotApplicable() {
        VulnerabilityDTO dto = mark("WEAK_CRYPTO", null, null, null, null);
        assertEquals("NOT_APPLICABLE", dto.getInputSourceMark());
        assertNull(dto.getInputSourceCategories());
    }
}
