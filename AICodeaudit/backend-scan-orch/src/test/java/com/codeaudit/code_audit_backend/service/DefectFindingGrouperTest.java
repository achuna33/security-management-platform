package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.service.DefectFindingGrouper.FindingGroup;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * finding 级分组单测：16652/16678 场景——同 finding 的多条链路行折叠为代表行（最小 id），
 * findingId 缺失回退指纹，两者皆缺各自成组。
 */
class DefectFindingGrouperTest {

    @Test
    void sameFindingIdFoldsIntoOneGroupWithSmallestIdRepresentative() {
        // 模拟 16652：同一 finding（d.a() L51）的 4 条链路行 + 另一 finding 的 1 行
        List<FindingGroup> groups = DefectFindingGrouper.groupLightRows(Arrays.asList(
                new Object[]{101L, 16652L, "fp-a", "ARBITRARY_FILE_WRITE"},
                new Object[]{102L, 16652L, "fp-a", "ARBITRARY_FILE_WRITE"},
                new Object[]{103L, 16652L, "fp-a", "ARBITRARY_FILE_WRITE"},
                new Object[]{104L, 16652L, "fp-a", "ARBITRARY_FILE_WRITE"},
                new Object[]{105L, 16678L, "fp-b", "TEMPLATE_INJECTION"}));

        assertEquals(2, groups.size());
        FindingGroup first = groups.get(0);
        assertEquals(Long.valueOf(101L), first.getRepresentativeId());
        assertEquals(4, first.getChainCount());
        assertEquals("ARBITRARY_FILE_WRITE", first.getType());
        FindingGroup second = groups.get(1);
        assertEquals(Long.valueOf(105L), second.getRepresentativeId());
        assertEquals(1, second.getChainCount());
    }

    @Test
    void findingIdMissingFallsBackToFingerprint() {
        List<FindingGroup> groups = DefectFindingGrouper.groupLightRows(Arrays.asList(
                new Object[]{201L, null, "fp-x", "SQL_INJECTION"},
                new Object[]{202L, null, "fp-x", "SQL_INJECTION"},
                new Object[]{203L, null, "fp-y", "XSS"}));

        assertEquals(2, groups.size());
        assertEquals(Long.valueOf(201L), groups.get(0).getRepresentativeId());
        assertEquals(2, groups.get(0).getChainCount());
        assertEquals(1, groups.get(1).getChainCount());
    }

    @Test
    void rowsWithoutFindingIdentityStayIndividual() {
        List<FindingGroup> groups = DefectFindingGrouper.groupLightRows(Arrays.asList(
                new Object[]{301L, null, null, "XSS"},
                new Object[]{302L, null, "", "XSS"}));

        // 无 findingId 且指纹缺失/空白：各自成组，绝不误并
        assertEquals(2, groups.size());
        for (FindingGroup group : groups) {
            assertEquals(1, group.getChainCount());
        }
    }

    @Test
    void groupsPreserveFirstSeenOrderForStablePaging() {
        List<FindingGroup> groups = DefectFindingGrouper.groupLightRows(Arrays.asList(
                new Object[]{10L, 2L, null, "T2"},
                new Object[]{11L, 1L, null, "T1"},
                new Object[]{12L, 2L, null, "T2"}));

        assertEquals(2, groups.size());
        assertEquals(Long.valueOf(10L), groups.get(0).getRepresentativeId());
        assertEquals(Long.valueOf(11L), groups.get(1).getRepresentativeId());
    }

    @Test
    void nullOrMalformedRowsAreSkippedOrTolerated() {
        List<FindingGroup> groups = DefectFindingGrouper.groupLightRows(Arrays.asList(
                new Object[]{null, 1L, null, "T"},
                new Object[]{401L, "402", null, "T"},
                new Object[]{403L, "402", null, "T"}));

        // null id 跳过；数字字符串 findingId 可解析并参与分组
        assertEquals(1, groups.size());
        assertEquals(2, groups.get(0).getChainCount());
    }

    @Test
    void emptyInputYieldsNoGroups() {
        assertEquals(0, DefectFindingGrouper.groupLightRows(Collections.emptyList()).size());
        assertEquals(0, DefectFindingGrouper.groupLightRows(null).size());
    }
}
