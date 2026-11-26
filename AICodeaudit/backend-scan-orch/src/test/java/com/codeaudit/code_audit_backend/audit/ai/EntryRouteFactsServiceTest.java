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
import static org.junit.jupiter.api.Assertions.assertFalse;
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
    void 清单可得性_非空为真_空或异常为假() {
        // AVUL-SAST-00022004 复发形态整改 W1：组键入口锚化判「事实可得」的事实源
        when(entryInventoryService.loadEntries(1L)).thenReturn(Collections.singletonList(
                entry("src/main/java/com/acme/resource/FileController.java", "avatar", "/api/resource/file/avatar")));
        assertTrue(service.hasEntries(1L), "清单非空 → 事实可得");

        when(entryInventoryService.loadEntries(2L)).thenReturn(Collections.<EntryRecord>emptyList());
        assertFalse(service.hasEntries(2L), "清单空 → 事实不可得");

        when(entryInventoryService.loadEntries(3L)).thenThrow(new RuntimeException("db down"));
        assertFalse(service.hasEntries(3L), "读清单失败 → 事实不可得（诚实面）");
        assertFalse(service.hasEntries(null), "项目缺失 → 事实不可得");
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

    // ── 路由证据（HTTP 请求面板兜底数据源）：文件锚 ∪ 类锚 ──

    private static EntryRecord controller(String classFqn, String method, String file, String route) {
        EntryRecord record = entry(file, method, route);
        record.setClassFqn(classFqn);
        return record;
    }

    @Test
    void 路由证据_链首入口按类锚命中_重复锚去重() {
        // SAST 行 sink 在服务层（文件锚不命中入口清单），链首控制器节点只有类全限定名
        when(entryInventoryService.loadEntries(1L)).thenReturn(Arrays.asList(
                controller("com.acme.resource.FileController", "avatar",
                        "src/main/java/com/acme/resource/FileController.java", "/api/resource/file/avatar"),
                entry("src/A.java", "a", "/a")));

        List<PocRouteConsistency.RouteFact> facts = service.entryRouteFactsFor(1L,
                Collections.singletonList(new String[]{"src/main/java/com/acme/service/FileStorageService.java", "save"}),
                Arrays.asList(new String[]{"com.acme.resource.FileController", "avatar"},
                        new String[]{"com.acme.resource.FileController", "avatar"}));

        assertEquals(1, facts.size(), "只有类锚命中控制器入口，重复类锚去重");
        assertEquals("/api/resource/file/avatar", facts.get(0).getRoute());
        assertEquals("src/main/java/com/acme/resource/FileController.java", facts.get(0).getFilePath());
    }

    @Test
    void 路由证据_行自身即链首时按事实去重_不受一致性开关约束() {
        when(entryInventoryService.loadEntries(1L)).thenReturn(Collections.singletonList(
                controller("com.acme.resource.FileController", "avatar",
                        "src/main/java/com/acme/resource/FileController.java", "/api/resource/file/avatar")));

        assertEquals(1, service.entryRouteFactsFor(1L,
                Collections.singletonList(new String[]{"src/main/java/com/acme/resource/FileController.java", "avatar"}),
                Collections.singletonList(new String[]{"com.acme.resource.FileController", "avatar"})).size(),
                "文件锚与类锚命中同一入口只算一条");

        // 一致性裁决受开关约束，路由事实不受——二者语义不同
        ReflectionTestUtils.setField(service, "enabled", false);
        assertEquals(1, service.entryRouteFactsFor(1L, Collections.<String[]>emptyList(),
                Collections.singletonList(new String[]{"com.acme.resource.FileController", "avatar"})).size());
        assertTrue(service.routeFactsForAnchors(1L, Collections.singletonList(
                new String[]{"src/main/java/com/acme/resource/FileController.java", "avatar"})).isEmpty(),
                "一致性裁决仍受开关约束");
    }

    @Test
    void 路由证据_无项目或清单读失败返回空() {
        when(entryInventoryService.loadEntries(9L)).thenThrow(new IllegalStateException("entry_inventory 不存在"));

        assertTrue(service.entryRouteFactsFor(null,
                Collections.singletonList(new String[]{"src/A.java", "a"}), null).isEmpty());
        assertTrue(service.entryRouteFactsFor(9L,
                Collections.singletonList(new String[]{"src/A.java", "a"}), null).isEmpty(),
                "scan-orch 独立部署无入口清单表时降级为无路由证据");
        assertTrue(service.entryRouteFactsFor(1L, null, null).isEmpty());
    }
}
