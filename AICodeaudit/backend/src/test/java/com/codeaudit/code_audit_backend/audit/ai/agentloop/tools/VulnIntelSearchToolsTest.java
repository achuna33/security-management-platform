package com.codeaudit.code_audit_backend.audit.ai.agentloop.tools;

import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox;
import com.codeaudit.code_audit_backend.dto.ComponentRiskFindingDTO;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelQueryService;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * WI-2：本地漏洞情报查询工具——CVE 编号走精确通道、包名走关键词通道、
 * 空库/未命中可区分、渲染上限防上下文爆炸。
 */
class VulnIntelSearchToolsTest {

    private static ComponentRiskFindingDTO finding(String vulnId, String pkg, String severity) {
        ComponentRiskFindingDTO dto = new ComponentRiskFindingDTO();
        dto.setVulnId(vulnId);
        dto.setPackageName(pkg);
        dto.setSeverity(severity);
        dto.setSummary("Remote Code Execution (RCE) vulnerability in geoserver");
        dto.setDetailsUrl("https://osv.dev/vulnerability/GHSA-record");
        dto.getAffectedVersions().add("[, 2.23.5]");
        return dto;
    }

    @Test
    void CVE编号走精确查询通道() {
        VulnIntelQueryService queryService = mock(VulnIntelQueryService.class);
        VulnIntelQueryService.LocalSearchResult result = new VulnIntelQueryService.LocalSearchResult();
        result.findings.add(finding("CVE-2024-36401", "org.geoserver:gs-wfs", "HIGH"));
        when(queryService.searchLocalByVulnId("CVE-2024-36401", "all")).thenReturn(result);
        when(queryService.hasLocalData()).thenReturn(true);
        AgentToolbox.Tool tool = VulnIntelSearchTools.searchVulnIntel(queryService);

        String output = tool.execute(args("CVE-2024-36401", null));

        assertTrue(output.contains("CVE-2024-36401"));
        assertTrue(output.contains("org.geoserver:gs-wfs"));
        assertTrue(output.contains("2.23.5"));
        verify(queryService).searchLocalByVulnId(eq("CVE-2024-36401"), eq("all"));
    }

    @Test
    void 产品名走关键词通道且生态透传() {
        VulnIntelQueryService queryService = mock(VulnIntelQueryService.class);
        VulnIntelQueryService.LocalSearchResult result = new VulnIntelQueryService.LocalSearchResult();
        result.findings.add(finding("GHSA-xxxx", "geoserver", "MEDIUM"));
        when(queryService.searchLocal("geoserver", "Maven")).thenReturn(result);
        when(queryService.hasLocalData()).thenReturn(true);
        AgentToolbox.Tool tool = VulnIntelSearchTools.searchVulnIntel(queryService);

        String output = tool.execute(args("geoserver", "Maven"));

        assertTrue(output.contains("geoserver"));
        verify(queryService).searchLocal(eq("geoserver"), eq("Maven"));
    }

    @Test
    void 空库与未命中给出可区分提示() {
        VulnIntelQueryService empty = mock(VulnIntelQueryService.class);
        when(empty.hasLocalData()).thenReturn(false);
        AgentToolbox.Tool tool = VulnIntelSearchTools.searchVulnIntel(empty);
        assertTrue(tool.execute(args("geoserver", null)).contains("情报库为空"));

        VulnIntelQueryService miss = mock(VulnIntelQueryService.class);
        when(miss.hasLocalData()).thenReturn(true);
        when(miss.searchLocal(anyString(), anyString()))
                .thenReturn(new VulnIntelQueryService.LocalSearchResult());
        AgentToolbox.Tool missTool = VulnIntelSearchTools.searchVulnIntel(miss);
        assertTrue(missTool.execute(args("unknown-product", null)).contains("未命中"));
    }

    @Test
    void 渲染上限防上下文爆炸() {
        VulnIntelQueryService queryService = mock(VulnIntelQueryService.class);
        VulnIntelQueryService.LocalSearchResult result = new VulnIntelQueryService.LocalSearchResult();
        result.findingsTruncated = true;
        for (int i = 0; i < 20; i++) {
            result.findings.add(finding("CVE-2024-" + String.format("%05d", i), "pkg-" + i, "LOW"));
        }
        when(queryService.searchLocal("pkg", "all")).thenReturn(result);
        when(queryService.hasLocalData()).thenReturn(true);
        AgentToolbox.Tool tool = VulnIntelSearchTools.searchVulnIntel(queryService);

        String output = tool.execute(args("pkg", null));

        assertEquals(12, countOccurrences(output, "CVE-2024-"), "只渲染前 12 条");
        assertTrue(output.contains("省略"), "超出部分要有省略提示");
    }

    @Test
    void 缺参必填提示() {
        AgentToolbox.Tool tool = VulnIntelSearchTools.searchVulnIntel(mock(VulnIntelQueryService.class));
        assertTrue(tool.execute(new HashMap<String, Object>()).contains("必填"));
        assertTrue(tool.execute(null).contains("必填"));
    }

    private static Map<String, Object> args(String keyword, String ecosystem) {
        Map<String, Object> map = new HashMap<String, Object>();
        map.put("keyword", keyword);
        if (ecosystem != null) {
            map.put("ecosystem", ecosystem);
        }
        return map;
    }

    private static int countOccurrences(String text, String token) {
        int count = 0;
        int idx = 0;
        while ((idx = text.indexOf(token, idx)) >= 0) {
            count++;
            idx += token.length();
        }
        return count;
    }
}
