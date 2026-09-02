package com.codeaudit.code_audit_backend.integration.vulnops;

import com.codeaudit.code_audit_backend.integration.vulnops.dto.VulnOpsSystemListItem;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

class SystemMappingMatcherTest {

    private final SystemMappingMatcher matcher = new SystemMappingMatcher();

    @Test
    void bestMatch_exactIdentity_scoresAboveAutoThreshold() {
        VulnOpsSystemListItem candidate = new VulnOpsSystemListItem();
        candidate.setId(10L);
        candidate.setSystemName("电商系统");
        candidate.setBusinessLine("零售业务线");
        candidate.setSystemOwner("张三");

        Optional<SystemMappingMatcher.MatchResult> result = matcher.bestMatch(
                "电商系统", "零售业务线", "张三", Collections.singletonList(candidate));
        assertTrue(result.isPresent());
        assertEquals(10L, result.get().getCandidate().getId());
        assertTrue(result.get().getScore() >= SystemMappingMatcher.THRESHOLD_AUTO);
    }

    @Test
    void bestMatch_differentBusinessLine_notSuggested() {
        VulnOpsSystemListItem candidate = new VulnOpsSystemListItem();
        candidate.setId(10L);
        candidate.setSystemName("电商系统");
        candidate.setBusinessLine("金融业务线");
        candidate.setSystemOwner("张三");

        Optional<SystemMappingMatcher.MatchResult> result = matcher.bestMatch(
                "电商系统", "零售业务线", "张三", Collections.singletonList(candidate));
        assertTrue(!result.isPresent());
    }

    @Test
    void normalize_trimsAndLowercases() {
        assertEquals("电商系统", SystemMappingMatcher.normalize("  电商系统  "));
        assertEquals("a b", SystemMappingMatcher.normalize("A   B"));
    }
}
