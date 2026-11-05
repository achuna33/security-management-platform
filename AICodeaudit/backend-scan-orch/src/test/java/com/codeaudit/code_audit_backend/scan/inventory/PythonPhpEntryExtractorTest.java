package com.codeaudit.code_audit_backend.scan.inventory;

import org.junit.jupiter.api.Test;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

/** PHP + Python 入口提取器（各语言 Web 输入源判定调研 §10-4 回归）。 */
class PythonPhpEntryExtractorTest {

    @Test
    void pythonDecoratorRouteExtracted() {
        String src = "from flask import request\n"
            + "@app.route('/users/<int:uid>')\n"
            + "def list_users():\n"
            + "    uid = request.args.get('id')\n"
            + "    return str(uid)\n";
        List<EntryRecord> entries = PythonSourceEntryExtractor.extract(src, "app.py");
        assertEquals(1, entries.size());
        EntryRecord entry = entries.get(0);
        assertEquals("flask", entry.getFramework());
        assertEquals("GET", entry.getHttpMethod());
        assertTrue(entry.getRoute().contains("users"));
        assertEquals("list_users", entry.getMethodName());
        // logicalId 与 python worker 的 logical_id 同形态——跨流合并键对齐
        assertEquals("python:app.py#list_users", entry.getLogicalId());
        assertTrue(entry.getParamProfile().isTakesExternalId(), "路径 <int:uid> 应标记外部 ID");
    }

    @Test
    void pythonRouterVerbAndMethodsKwExtracted() {
        String src = "@router.post('/items')\n"
            + "async def create_item(payload):\n"
            + "    return payload\n";
        List<EntryRecord> entries = PythonSourceEntryExtractor.extract(src, "api.py");
        assertEquals(1, entries.size());
        assertEquals("fastapi", entries.get(0).getFramework());
        assertEquals("POST", entries.get(0).getHttpMethod());
        assertEquals("create_item", entries.get(0).getMethodName());

        String flaskPost = "@app.route('/ping', methods=['POST'])\n"
            + "def ping():\n"
            + "    return 'pong'\n";
        assertEquals("POST", PythonSourceEntryExtractor.extract(flaskPost, "p.py").get(0).getHttpMethod());
    }

    @Test
    void djangoPathRegistrationExtracted() {
        String src = "from . import views\n"
            + "urlpatterns = [\n"
            + "    path('orders/<int:order_id>', views.order_detail),\n"
            + "]\n";
        List<EntryRecord> entries = PythonSourceEntryExtractor.extract(src, "urls.py");
        assertEquals(1, entries.size());
        assertEquals("django", entries.get(0).getFramework());
        assertEquals("ANY", entries.get(0).getHttpMethod());
        assertEquals("order_detail", entries.get(0).getMethodName());
    }

    @Test
    void phpRouteDefinitionExtracted() {
        String src = "use think\\facade\\Route;\n"
            + "Route::get('hello/:name', 'index/Index@hello');\n"
            + "Route::post('admin/wipe', 'app\\\\controller\\\\Admin@wipe');\n"
            + "Route::group('x', function () { });\n";
        List<EntryRecord> entries = PHPSourceEntryExtractor.extract(src, "route/app.php");
        assertEquals(2, entries.size(), "group/闭包形态不产入口: " + entries.size());
        EntryRecord first = entries.get(0);
        assertEquals("php", first.getFramework());
        assertEquals("GET", first.getHttpMethod());
        assertEquals("Index", first.getClassName());
        assertEquals("hello", first.getMethodName());
        assertEquals("Index@hello", first.getLogicalId());
        EntryRecord admin = entries.get(1);
        assertEquals("Admin", admin.getClassName());
        assertTrue(admin.getParamProfile().isAdminFlavored(), "admin 路由应标 adminFlavored");
    }

    @Test
    void thinkphpControllerConventionExtracted() {
        String src = "namespace app\\controller;\n"
            + "class UserCenterController {\n"
            + "    public function detail() { return 1; }\n"
            + "    public function _initialize() { }\n"
            + "    private function helper() { }\n"
            + "}\n";
        List<EntryRecord> entries = PHPSourceEntryExtractor.extract(src, "app/controller/UserCenter.php");
        assertEquals(1, entries.size(), "下划线生命周期/私有方法不产入口: " + entries.size());
        EntryRecord entry = entries.get(0);
        assertEquals("thinkphp", entry.getFramework());
        assertEquals("detail", entry.getMethodName());
        assertEquals("/user_center/detail", entry.getRoute(), "驼峰控制器应转 snake 路由");
        assertEquals("UserCenterController@detail", entry.getLogicalId());
    }

    @Test
    void laravelControllerLayoutSkipsConvention() {
        String src = "namespace App\\Http\\Controllers;\n"
            + "class OrderController extends Controller {\n"
            + "    public function index() { return 1; }\n"
            + "}\n";
        List<EntryRecord> entries = PHPSourceEntryExtractor.extract(src, "app/Http/Controllers/OrderController.php");
        assertTrue(entries.isEmpty(), "Laravel 控制器无显式路由不可达，不做约定提取");
    }
}
