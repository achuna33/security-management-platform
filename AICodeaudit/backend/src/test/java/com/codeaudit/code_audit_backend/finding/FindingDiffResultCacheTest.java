package com.codeaudit.code_audit_backend.finding;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

class FindingDiffResultCacheTest {

    @Test
    void getAndPutUseDefensiveCopies() {
        FindingDiffResultCache cache = new FindingDiffResultCache(true, 60, 10);
        Map<String, Object> summary = new LinkedHashMap<String, Object>();
        summary.put("added", 1);
        List<Map<String, Object>> changes = new ArrayList<Map<String, Object>>();
        Map<String, Object> change = new LinkedHashMap<String, Object>();
        change.put("status", "open");
        changes.add(change);
        Map<String, Object> response = new LinkedHashMap<String, Object>();
        response.put("summary", summary);
        response.put("changes", changes);

        cache.put(1L, 10L, 20L, response);
        summary.put("added", 99);
        change.put("status", "fixed");

        Map<String, Object> firstRead = cache.get(1L, 10L, 20L);
        castMap(firstRead.get("summary")).put("added", 88);
        castMap(((List<?>) firstRead.get("changes")).get(0)).put("status", "ignored");

        Map<String, Object> secondRead = cache.get(1L, 10L, 20L);
        assertEquals(1, castMap(secondRead.get("summary")).get("added"));
        assertEquals("open", castMap(((List<?>) secondRead.get("changes")).get(0)).get("status"));
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> castMap(Object value) {
        return (Map<String, Object>) value;
    }
}
