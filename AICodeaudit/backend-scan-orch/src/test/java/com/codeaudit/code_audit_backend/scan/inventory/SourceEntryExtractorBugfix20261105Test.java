package com.codeaudit.code_audit_backend.scan.inventory;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 2026-11-05 系统排查回归（入口提取器侧）：
 * H——Node 路由带前置中间件时入口名误取中间件名（logicalId 跨流合并键失真）；
 * I——Python re_path 裸字符串形态永不匹配（入口漏采）+ include() 被当视图（清单噪声）。
 */
class SourceEntryExtractorBugfix20261105Test {

    private static String soleHandlerName(List<EntryRecord> records) {
        return records.size() == 1 ? records.get(0).getMethodName() : "<size=" + records.size() + ">";
    }

    // ---- H：Node 提取器 ----

    @Test
    void 前置中间件路由_入口名应取真实handler() {
        List<EntryRecord> records = NodeSourceEntryExtractor.extract(
                "app.get('/admin/users', requireAuth, listUsers);", "routes/a.js");
        assertEquals("listUsers", soleHandlerName(records),
                "Express 语义：参数表末尾的函数才是 handler，中间件（requireAuth）不是入口名");
    }

    @Test
    void 多中间件路由_入口名应取最后一个具名实参() {
        List<EntryRecord> records = NodeSourceEntryExtractor.extract(
                "router.post('/x', requireAuth, checkRole, createItem);", "routes/b.js");
        assertEquals("createItem", soleHandlerName(records), "多中间件形态同样取末尾 handler");
    }

    @Test
    void 中间件后接匿名回调_入口名回落路由末段() {
        List<EntryRecord> records = NodeSourceEntryExtractor.extract(
                "app.get('/x', requireAuth, (req, res) => res.end());", "routes/c.js");
        assertEquals("x", soleHandlerName(records),
                "handler 为匿名回调时回落路由末段，不得把中间件名当入口名");
    }

    @Test
    void 无中间件路由_入口名语义保持() {
        List<EntryRecord> records = NodeSourceEntryExtractor.extract(
                "app.get('/x', listUsers);", "routes/d.js");
        assertEquals("listUsers", soleHandlerName(records), "无中间件形态保持既有语义");
    }

    // ---- I：Python 提取器 ----

    @Test
    void re_path裸字符串形态应提取视图函数() {
        List<EntryRecord> records = PythonSourceEntryExtractor.extract(
                "re_path(r'^articles/(?P<year>[0-9]{4})/$', views.year_archive)", "app/urls.py");
        assertEquals("year_archive", soleHandlerName(records),
                "re_path 的 r'...' 前缀形态是规范写法，不得漏采");
    }

    @Test
    void path普通形态应提取视图函数() {
        List<EntryRecord> records = PythonSourceEntryExtractor.extract(
                "path('articles/<int:year>/', views.year_archive)", "app/urls.py");
        assertEquals("year_archive", soleHandlerName(records), "path('x', views.fn) 既有语义保持");
    }

    @Test
    void include子路由挂载不得产生入口条目() {
        List<EntryRecord> records = PythonSourceEntryExtractor.extract(
                "path('blog/', include('blog.urls'))", "app/urls.py");
        assertTrue(records.isEmpty(), "include() 是子路由挂载非视图函数，不得产生 methodName=include 的垃圾条目");
    }
}
