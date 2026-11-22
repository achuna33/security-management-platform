package com.codeaudit.code_audit_backend.scan.inventory;

import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-191 PR-A 入口提取器边界单测：import 门控（Solon/MapStruct 撞名）、
 * 类级前缀拼接、RequestMapping method 属性、Servlet 生命周期排除、
 * 属性访问器排除、各框架 handler 形态、多语言 routes 归一。
 */
class AnnotationRouteEntryExtractorTest {
    @org.junit.jupiter.api.Test
    void springMappingArraysKeepAllVerbsAndAliases() {
        String source = "@RequestMapping({\"/v1\",\"/v2\"}) class Orders { "
                + "@RequestMapping(path={\"/Orders\",\"/orders/\"}, method={RequestMethod.GET,RequestMethod.HEAD}, headers=\"X-Mode=admin\") "
                + "public void load() {} }";
        java.util.List<EntryRecord> entries = AnnotationRouteEntryExtractor.extract(source, "Orders.java");
        org.junit.jupiter.api.Assertions.assertEquals(8, entries.size());
        java.util.Set<String> bindings = new java.util.HashSet<String>();
        for (EntryRecord entry : entries) {
            bindings.add(entry.getHttpMethod() + " " + entry.getRoute());
            org.junit.jupiter.api.Assertions.assertTrue(entry.getTransportBinding().containsKey("method:headers"));
        }
        org.junit.jupiter.api.Assertions.assertEquals(8, bindings.size());
        org.junit.jupiter.api.Assertions.assertTrue(bindings.contains("HEAD /v2/orders/"));
        org.junit.jupiter.api.Assertions.assertTrue(bindings.contains("GET /v1/Orders"));
    }

    private static EntryRecord first(List<EntryRecord> records, String method) {
        for (EntryRecord record : records) {
            if (method.equals(record.getMethodName())) {
                return record;
            }
        }
        return null;
    }

    @Test
    void springMvcClassPrefixConcatAndVerb() {
        String source = "import org.springframework.web.bind.annotation.*;\n"
                + "@RequestMapping(\"/api\")\n"
                + "public class UserController {\n"
                + "    @GetMapping(\"/users\")\n"
                + "    public String list() { return \"ok\"; }\n"
                + "}\n";
        List<EntryRecord> records = AnnotationRouteEntryExtractor.extract(source, "UserController.java");
        EntryRecord record = first(records, "list");
        assertNotNull(record, "Spring 注解路由应被提取");
        assertEquals("spring-mvc", record.getFramework());
        assertEquals("/api/users", record.getRoute());
        assertEquals("GET", record.getHttpMethod());
    }

    @Test
    void requestMappingMethodAttributeMapsHttpVerb() {
        String source = "import org.springframework.web.bind.annotation.*;\n"
                + "public class OrderController {\n"
                + "    @RequestMapping(value = \"/submit\", method = RequestMethod.POST)\n"
                + "    public String submit() { return \"ok\"; }\n"
                + "}\n";
        EntryRecord record = first(AnnotationRouteEntryExtractor.extract(source, "OrderController.java"), "submit");
        assertNotNull(record);
        assertEquals("POST", record.getHttpMethod());
        assertTrue(record.getParamProfile().isWriteOperation());
    }

    // ── V2 参数事实（AVUL-SAST-00022004 整改·参数级校准）：别名/对象绑定/版本标记 ──

    @Test
    void v2参数事实_注解别名与形参名都入清单() {
        // 00022004 形态的对照：@RequestParam("file") MultipartFile upload——真实字段名是 file
        String source = "import org.springframework.web.bind.annotation.*;\n"
                + "@RestController\n"
                + "public class FileController {\n"
                + "    @PostMapping(\"/api/resource/file/avatar\")\n"
                + "    public String avatar(@RequestParam(\"file\") org.springframework.web.multipart.MultipartFile upload) {\n"
                + "        return \"ok\"; }\n"
                + "}\n";
        EntryRecord record = first(AnnotationRouteEntryExtractor.extract(source, "FileController.java"), "avatar");
        assertNotNull(record);
        EntryRecord.ParamProfile profile = record.getParamProfile();
        assertEquals(2, profile.getParamFactsVersion(), "V2 提取器应打版本标记");
        assertTrue(profile.getInjectedParams().contains("upload"), "形参名入清单");
        assertTrue(profile.getParamAliases().contains("file"), "注解别名值入清单");
        assertFalse(profile.isObjectBoundParams(), "MultipartFile 标量绑定不算对象绑定");
    }

    @Test
    void v2参数事实_对象绑定形参标记不可枚举() {
        String source = "import org.springframework.web.bind.annotation.*;\n"
                + "public class OrderController {\n"
                + "    @PostMapping(\"/orders\")\n"
                + "    public String create(@RequestBody OrderForm form, @RequestParam(\"src\") String channel) {\n"
                + "        return \"ok\"; }\n"
                + "}\n";
        EntryRecord record = first(AnnotationRouteEntryExtractor.extract(source, "OrderController.java"), "create");
        assertNotNull(record);
        EntryRecord.ParamProfile profile = record.getParamProfile();
        assertTrue(profile.isObjectBoundParams(), "@RequestBody DTO → 参数键不可枚举");
        assertEquals(2, profile.getParamFactsVersion());
        assertTrue(profile.getInjectedParams().contains("form"));
        assertTrue(profile.getParamAliases().contains("src"));
    }

    @Test
    void v2参数事实_无注解复杂类型按对象绑定() {
        String source = "import org.springframework.web.bind.annotation.*;\n"
                + "public class QueryController {\n"
                + "    @GetMapping(\"/q\")\n"
                + "    public String q(SearchForm form) { return \"ok\"; }\n"
                + "}\n";
        EntryRecord record = first(AnnotationRouteEntryExtractor.extract(source, "QueryController.java"), "q");
        assertNotNull(record);
        assertTrue(record.getParamProfile().isObjectBoundParams(),
                "无 Web 绑定注解的复杂类型形参按 DTO 属性绑定，参数键不可枚举");
    }

    @Test
    void solonMappingGatedByImport() {
        String solon = "import org.noear.solon.annotation.Controller;\n"
                + "import org.noear.solon.annotation.Mapping;\n"
                + "@Controller\n"
                + "public class LogViewController {\n"
                + "    @Mapping(\"/admin/logs\")\n"
                + "    public String logs() { return \"logs\"; }\n"
                + "}\n";
        EntryRecord record = first(AnnotationRouteEntryExtractor.extract(solon, "LogViewController.java"), "logs");
        assertNotNull(record, "Solon @Mapping（带 solon import）应被提取");
        assertEquals("solon", record.getFramework());
        assertEquals("/admin/logs", record.getRoute());
        assertTrue(record.getParamProfile().isAdminFlavored());

        // MapStruct 同名 @Mapping（无 solon import）不得被当作入口
        String mapStruct = "import org.mapstruct.Mapping;\n"
                + "public class UserMapper {\n"
                + "    @Mapping(target = \"name\", source = \"fullName\")\n"
                + "    public UserDto toDto(UserEntity entity) { return null; }\n"
                + "}\n";
        assertEquals(0, AnnotationRouteEntryExtractor.extract(mapStruct, "UserMapper.java").size(),
                "MapStruct @Mapping 撞名必须被 import 门控排除");
    }

    @Test
    void jaxrsVerbWithPath() {
        String source = "import javax.ws.rs.GET;\n"
                + "import javax.ws.rs.Path;\n"
                + "import javax.ws.rs.PathParam;\n"
                + "@Path(\"/users\")\n"
                + "public class UserResource {\n"
                + "    @GET\n"
                + "    @Path(\"{uid}\")\n"
                + "    public String lookup(@PathParam(\"uid\") Long uid) { return \"u\"; }\n"
                + "}\n";
        EntryRecord record = first(AnnotationRouteEntryExtractor.extract(source, "UserResource.java"), "lookup");
        assertNotNull(record);
        assertEquals("jaxrs", record.getFramework());
        assertEquals("GET", record.getHttpMethod());
        assertEquals("/users/{uid}", record.getRoute());
        assertTrue(record.getParamProfile().isTakesExternalId(), "uid @PathParam 应标 takesExternalId");
        assertTrue(record.getParamProfile().getInjectedParams().contains("uid"));
    }

    @Test
    void servletVerbsAndPublicNonLifecycle() {
        String source = "import javax.servlet.http.HttpServlet;\n"
                + "import javax.servlet.http.HttpServletRequest;\n"
                + "import javax.servlet.http.HttpServletResponse;\n"
                + "public class MaintenanceServlet extends HttpServlet {\n"
                + "    protected void doGet(HttpServletRequest req, HttpServletResponse resp) { }\n"
                + "    public void adminWipe(HttpServletRequest req, HttpServletResponse resp) { }\n"
                + "    public void init() { }\n"
                + "    public String getInfo() { return \"x\"; }\n"
                + "}\n";
        List<EntryRecord> records = AnnotationRouteEntryExtractor.extract(source, "MaintenanceServlet.java");
        EntryRecord doGet = first(records, "doGet");
        assertNotNull(doGet, "Servlet 动词方法应被提取");
        assertEquals(EntryRecord.EntryKind.SERVLET_VERB, doGet.getEntryKind());
        assertEquals("GET", doGet.getHttpMethod());
        assertNotNull(first(records, "adminWipe"), "HttpServlet 子类公开非生命周期方法应入清单（过近似）");
        assertEquals(null, first(records, "init"), "生命周期方法不入清单");
        assertEquals(null, first(records, "getInfo"), "属性访问器不入清单");
    }

    @Test
    void strutsActionExcludesPropertyAccessors() {
        String source = "import com.opensymphony.xwork2.ActionSupport;\n"
                + "public class StrutsAction extends ActionSupport {\n"
                + "    private String keyword;\n"
                + "    public void setKeyword(String k) { this.keyword = k; }\n"
                + "    public String getKeyword() { return keyword; }\n"
                + "    public String execute() { return SUCCESS; }\n"
                + "}\n";
        List<EntryRecord> records = AnnotationRouteEntryExtractor.extract(source, "StrutsAction.java");
        assertNotNull(first(records, "execute"));
        assertEquals(null, first(records, "setKeyword"), "setter 不入清单");
        assertEquals(null, first(records, "getKeyword"), "getter 不入清单");
    }

    @Test
    void vertxNettyJfinalHandlers() {
        String vertx = "import io.vertx.ext.web.RoutingContext;\n"
                + "public class PanelHandler {\n"
                + "    public void handleAdminPanel(RoutingContext ctx) { ctx.response().end(\"p\"); }\n"
                + "}\n";
        EntryRecord vertxRecord = first(AnnotationRouteEntryExtractor.extract(vertx, "PanelHandler.java"), "handleAdminPanel");
        assertNotNull(vertxRecord, "RoutingContext 形参方法应被提取");
        assertEquals("vertx", vertxRecord.getFramework());
        assertTrue(vertxRecord.getParamProfile().isAdminFlavored(), "handleAdminPanel 方法名应标 adminFlavored");

        String netty = "import io.netty.channel.ChannelHandlerContext;\n"
                + "import io.netty.channel.SimpleChannelInboundHandler;\n"
                + "public class NettyHandler extends SimpleChannelInboundHandler<String> {\n"
                + "    protected void channelRead(ChannelHandlerContext ctx, Object msg) { }\n"
                + "}\n";
        EntryRecord nettyRecord = first(AnnotationRouteEntryExtractor.extract(netty, "NettyHandler.java"), "channelRead");
        assertNotNull(nettyRecord);
        assertEquals("netty", nettyRecord.getFramework());

        String jfinal = "import com.jfinal.core.Controller;\n"
                + "public class PostController extends Controller {\n"
                + "    public void index() { renderText(\"ok\"); }\n"
                + "}\n";
        EntryRecord jfinalRecord = first(AnnotationRouteEntryExtractor.extract(jfinal, "PostController.java"), "index");
        assertNotNull(jfinalRecord);
        assertEquals("jfinal", jfinalRecord.getFramework());
    }

    @Test
    void plainClassMethodIsNotEntry() {
        String source = "public class Calculator {\n"
                + "    public int add(int a, int b) { return a + b; }\n"
                + "}\n";
        assertEquals(0, AnnotationRouteEntryExtractor.extract(source, "Calculator.java").size(),
                "无框架形态的普通类方法不是入口");
    }

    @Test
    void factsRouteNormalizer() {
        Map<String, Object> route = new HashMap<String, Object>();
        route.put("method", "get");
        route.put("path", "/admin/users");
        route.put("handlerLogicalId", "src/routes/users.js#listUsers#3");
        List<EntryRecord> records = FactsRouteEntryNormalizer.normalize(
                java.util.Collections.singletonList(route), "javascript", "src/routes/users.js");
        assertEquals(1, records.size());
        EntryRecord record = records.get(0);
        assertEquals("node", record.getFramework());
        assertEquals("GET", record.getHttpMethod());
        assertEquals("listUsers", record.getMethodName());
        assertEquals("users", record.getClassName());
        assertFalse(record.getParamProfile().isWriteOperation());
        assertTrue(record.getParamProfile().isAdminFlavored());
    }
}
