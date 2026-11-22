package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.scan.inventory.EntryInventoryService;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

/**
 * 入口路由事实多锚并集单测（一号多路径 P0 纠偏）：
 * 多路径多入口时取「各锚事实并集，任一路由命中即过」，单锚会把路径 A 的入口
 * 拿去校路径 B 的 POC（误拦/漏拦）；锚去重；无匹配返回空（不裁决）。
 */
@ExtendWith(MockitoExtension.class)
class EntryRouteFactsServiceTest {

    @Mock
    private EntryInventoryService entryInventoryService;

    private EntryRouteFactsService service;

    @BeforeEach
    void setUp() {
        service = new EntryRouteFactsService(entryInventoryService);
        ReflectionTestUtils.setField(service, "enabled", true);
    }

    private static EntryRecord entry(String file, String method, String route) {
        EntryRecord record = new EntryRecord();
        record.setFilePath(file);
        record.setMethodName(method);
        record.setRoute(route);
        record.setHttpMethod("POST");
        return record;
    }

    @Test
    void 多锚并集_任一路由命中即过() {
        when(entryInventoryService.loadEntries(1L)).thenReturn(Arrays.asList(
                entry("src/main/java/com/acme/resource/AvatarController.java", "avatar", "/api/resource/file/avatar"),
                entry("src/main/java/com/acme/report/ExportController.java", "export", "/api/resource/file/export")));

        List<PocRouteConsistency.RouteFact> facts = service.routeFactsForAnchors(1L, Arrays.asList(
                new String[]{"src/main/java/com/acme/service/FileStorageService.java", "save"},
                new String[]{"src/main/java/com/acme/report/ExportController.java", "export"},
                // 归一化：前导 ./ 与反斜杠应命中同一锚
                new String[]{"./src/main/java/com/acme/resource/AvatarController.java", "avatar"}));

        assertEquals(2, facts.size(), "两个入口锚各自的事实并入并集");
        List<String> routes = new ArrayList<String>();
        for (PocRouteConsistency.RouteFact fact : facts) {
            routes.add(fact.getRoute());
        }
        assertTrue(routes.contains("/api/resource/file/avatar"));
        assertTrue(routes.contains("/api/resource/file/export"));
        // POC 打任一入口都应通过
        assertTrue(PocRouteConsistency.matches(
                PocRouteConsistency.parseRequestLine("POST /api/resource/file/export HTTP/1.1\nHost: h"), facts));
        assertTrue(PocRouteConsistency.matches(
                PocRouteConsistency.parseRequestLine("POST /api/resource/file/avatar HTTP/1.1\nHost: h"), facts));
    }

    @Test
    void 锚去重与无匹配() {
        when(entryInventoryService.loadEntries(1L)).thenReturn(Collections.singletonList(
                entry("src/A.java", "a", "/a")));
        List<PocRouteConsistency.RouteFact> facts = service.routeFactsForAnchors(1L, Arrays.asList(
                new String[]{"src/A.java", "a"},
                new String[]{"src/A.java", "a"}));
        assertEquals(1, facts.size(), "重复锚去重");

        assertTrue(service.routeFactsForAnchors(1L, Collections.singletonList(
                        new String[]{"src/NotFound.java", "x"})).isEmpty(),
                "无匹配锚返回空（不裁决）");
        assertTrue(service.routeFactsForAnchors(1L, Collections.<String[]>emptyList()).isEmpty());
        assertTrue(service.routeFactsForAnchors(null, Collections.singletonList(
                        new String[]{"src/A.java", "a"})).isEmpty(), "无 projectId 不裁决");
    }
}
