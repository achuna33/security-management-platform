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
        assertEquals("orders/<int:order_id>", entries.get(0).getRoute(), "Django 注册的路由串随条目记录");
        // 函数视图：没有类，逻辑 ID 仍是「注册文件#函数名」
        assertNull(entries.get(0).getClassName());
        assertEquals("python:urls.py#order_detail", entries.get(0).getLogicalId());
    }

    @Test
    void djangoClassBasedViewIsRecordedAsClassPlusDispatch() {
        String src = "from app import views\n"                                  // 1
            + "from cart import views as cart_views\n"                          // 2
            + "urlpatterns = [\n"                                               // 3
            + "    path('orders/<int:pk>', views.OrderView.as_view()),\n"       // 4
            + "    re_path(r'^carts/$', cart_views.CartView.as_view()),\n"      // 5
            + "    path('home/', views.HomeView.as_view(template_name='home.html')),\n"   // 6：as_view 带关键字参数
            + "    path('items/', include('app.items.urls')),\n"               // 7
            + "    path('admin/', admin.site.urls),\n"                          // 8
            + "]\n";
        List<EntryRecord> entries = PythonSourceEntryExtractor.extract(src, "app/urls.py");

        // 类视图不再是「名为 as_view 的函数」（此前贪婪前缀吃掉 views.OrderView.，叶子名落到 as_view）：
        // 类 + dispatch（Django View.as_view 的入口方法）
        assertEquals(3, entries.size());
        EntryRecord order = entries.get(0);
        assertEquals("django", order.getFramework());
        assertEquals("OrderView", order.getClassName());
        assertEquals("views.OrderView", order.getClassFqn());
        assertEquals("dispatch", order.getMethodName());
        assertEquals("python:app/urls.py#OrderView.dispatch", order.getLogicalId());
        assertEquals("app/urls.py", order.getFilePath());
        assertEquals(4, order.getLine());
        assertEquals("orders/<int:pk>", order.getRoute());
        assertTrue(order.getProvenance().contains("django-as-view"));
        assertTrue(order.getParamProfile().isTakesExternalId(), "路由含 <int:pk>");

        EntryRecord cart = entries.get(1);
        assertEquals("CartView", cart.getClassName());
        assertEquals("cart_views.CartView", cart.getClassFqn());
        assertEquals("python:app/urls.py#CartView.dispatch", cart.getLogicalId());

        assertEquals("HomeView", entries.get(2).getClassName());
        assertEquals(6, entries.get(2).getLine());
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
