package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * PR-H1 §9.3：同形态跨入口聚类——patternKey = 类目|层级集合，confirmed/review 行参与，
 * 组内 ≥2 才输出，按组规模降序；safe/review 之外（skipped/failed/无类目）不聚。
 */
class EntryPatrolPatternGroupTest {

    private static EntryPatrolResult row(String logicalId, String verdict,
                                         String category, String layersJson) {
        EntryPatrolResult r = new EntryPatrolResult();
        r.setJobId(1L);
        r.setProjectId(99L);
        r.setLogicalId(logicalId);
        r.setVerdict(verdict);
        r.setCategory(category);
        r.setLayersJson(layersJson);
        return r;
    }

    @Test
    void groupsSameShapeAcrossEntries() {
        List<Map<String, Object>> groups = EntryPatrolJobService.derivePatternGroups(Arrays.asList(
                row("middleware/echoauth.go#RequireToken#10", "confirmed", "AUTH_BYPASS", "[\"FILTER\"]"),
                row("middleware/ginauth.go#AuthRequired#15", "review", "AUTH_BYPASS", "[\"FILTER\"]"),
                row("auth/token.go#ParseToken#6", "rejected", "AUTH_BYPASS", "[\"FILTER\"]"),
                row("biz/Order.java#view#20", "confirmed", "IDOR", "[\"NOT_FOUND\"]")));

        assertEquals(1, groups.size(), "仅同形态 ≥2 的组输出（safe 行不参与；IDOR 单行不成组）");
        Map<String, Object> group = groups.get(0);
        assertEquals("AUTH_BYPASS", group.get("category"));
        assertEquals(2, group.get("entryCount"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> entries = (List<Map<String, Object>>) group.get("entries");
        assertEquals("middleware/echoauth.go#RequireToken#10", entries.get(0).get("logicalId"));
        assertTrue(group.get("patternKey").toString().startsWith("AUTH_BYPASS|"));
    }

    @Test
    void differentLayersDoNotMergeAndOrderBySizeDesc() {
        List<Map<String, Object>> groups = EntryPatrolJobService.derivePatternGroups(Arrays.asList(
                row("a#A#1", "confirmed", "AUTH_BYPASS", "[\"FILTER\"]"),
                row("b#B#1", "confirmed", "AUTH_BYPASS", "[\"FILTER\"]"),
                row("c#C#1", "confirmed", "AUTH_BYPASS", "[\"INTERCEPTOR\"]"),
                row("d#D#1", "review", "AUTH_BYPASS", "[\"INTERCEPTOR\"]"),
                row("e#E#1", "review", "AUTH_BYPASS", "[\"INTERCEPTOR\"]")));

        assertEquals(2, groups.size(), "层级集合不同形态不同组");
        assertEquals(3, groups.get(0).get("entryCount"), "大组在前");
        assertEquals(2, groups.get(1).get("entryCount"));
    }

    @Test
    void skipsUncategorizedFailedAndSkippedRows() {
        assertTrue(EntryPatrolJobService.derivePatternGroups(Arrays.asList(
                row("a#A#1", "failed", null, null),
                row("b#B#1", "skipped", "AUTH_BYPASS", "[\"FILTER\"]"),
                row("c#C#1", "confirmed", null, "[\"FILTER\"]"),
                row("d#D#1", "confirmed", "AUTH_BYPASS", null)))
                .isEmpty(), "无类目/skipped/failed 不参与聚类");
        assertTrue(EntryPatrolJobService.derivePatternGroups(Collections.<EntryPatrolResult>emptyList())
                .isEmpty());
    }
}
