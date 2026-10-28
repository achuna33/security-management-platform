package com.codeaudit.code_audit_backend.audit.parser;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-138：Web 输入源细档类别（SourceType）收集回归。
 *
 * Header/Cookie 与参数/请求体/路径变量/文件上传同为攻击者可控 Web 输入面，
 * {@link WebFrameworkTaintSourceCollector#collectCategories} 须逐注解/读取方法给出正确细档，
 * 且不影响既有 {@link WebFrameworkTaintSourceCollector#collect} 污点表行为。
 */
class WebFrameworkTaintSourceCollectorCategoriesTest {

    private static CodeParser.MethodInfo method(String name, int paramCount) {
        CodeParser.MethodInfo method = new CodeParser.MethodInfo();
        method.setName(name);
        CodeParser.ParameterInfo[] params = new CodeParser.ParameterInfo[paramCount];
        for (int i = 0; i < paramCount; i++) {
            CodeParser.ParameterInfo p = new CodeParser.ParameterInfo();
            p.setName("p" + i);
            p.setType("String");
            params[i] = p;
        }
        method.setParameters(Arrays.asList(params));
        return method;
    }

    @Test
    void bindingAnnotationsMapToFineGrainedCategories() {
        String code = "import org.springframework.web.bind.annotation.*;\n"
                + "public class Foo {\n"
                + "  @GetMapping(\"/x\")\n"
                + "  public String handler(@RequestParam String q, @RequestHeader(\"X-A\") String ua,\n"
                + "      @CookieValue(\"sid\") String sid, @PathVariable String id, @RequestBody String body,\n"
                + "      @RequestPart(\"f\") org.springframework.web.multipart.MultipartFile file,\n"
                + "      String implicit) {\n"
                + "    return ua + q;\n"
                + "  }\n"
                + "}";
        Set<String> categories = WebFrameworkTaintSourceCollector.collectCategories(
                method("handler", 7), code);
        assertEquals(new java.util.LinkedHashSet<>(Arrays.asList(
                "HTTP_PARAMETER", "HTTP_HEADER", "COOKIE", "PATH_VARIABLE",
                "HTTP_BODY", "FILE_UPLOAD")), categories);
    }

    @Test
    void servletApiReadsMapToCategories() {
        String code = "public class Foo {\n"
                + "  public String handler(javax.servlet.http.HttpServletRequest request) {\n"
                + "    String ua = request.getHeader(\"User-Agent\");\n"
                + "    String q = request.getParameter(\"q\");\n"
                + "    String qs = request.getQueryString();\n"
                + "    java.io.BufferedReader reader = request.getReader();\n"
                + "    return ua + q;\n"
                + "  }\n"
                + "}";
        Set<String> categories = WebFrameworkTaintSourceCollector.collectCategories(
                method("handler", 1), code);
        assertEquals(new java.util.LinkedHashSet<>(Arrays.asList(
                "HTTP_HEADER", "HTTP_PARAMETER", "SERVER_META", "HTTP_BODY")), categories);
    }

    @Test
    void collectStillReturnsTaintVarsUnchanged() {
        String code = "public class Foo {\n"
                + "  public String handler(javax.servlet.http.HttpServletRequest request) {\n"
                + "    String ua = request.getHeader(\"User-Agent\");\n"
                + "    return ua;\n"
                + "  }\n"
                + "}";
        Map<String, String> taint = WebFrameworkTaintSourceCollector.collect(method("handler", 1), code);
        assertTrue(taint.containsKey("ua"), "getHeader 赋值变量仍是污点源: " + taint);
    }

    @Test
    void defaultParserCategoryOverrideSharesContext() {
        DefaultCodeParser parser = new DefaultCodeParser();
        String code = "public class Foo {\n"
                + "  public String handler(javax.servlet.http.HttpServletRequest request) {\n"
                + "    String token = request.getHeader(\"X-Token\");\n"
                + "    return token;\n"
                + "  }\n"
                + "}";
        assertEquals(Collections.singleton("HTTP_HEADER"),
                parser.collectWebInputTaintSourceCategories(method("handler", 1), code));
    }

    // ---- TODO-141：Spring 隐式 POJO 数据绑定视作 Web 输入（AVUL-SAST-00016749 根因）----

    @Test
    void implicitPojoBindingMarkedAsHttpParameter() {
        String code = "import org.springframework.web.bind.annotation.*;\n"
                + "public class DbController {\n"
                + "  @PostMapping(\"/test\")\n"
                + "  public Result test(javax.servlet.http.HttpServletRequest request,\n"
                + "      JmreportDynamicDataSourceVo dbSource, Model model, BindingResult br,\n"
                + "      String token) {\n"
                + "    return service.run(dbSource);\n"
                + "  }\n"
                + "}";
        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(
                method("test", 5), code);
        assertTrue(sources.containsKey("dbSource"), "无注解 POJO 应按隐式绑定标污: " + sources);
        assertTrue(sources.containsKey("token"), "简单类型维持旧口径: " + sources);
        assertTrue(!sources.containsKey("request"),
                "request 对象本身不经 collector 标污（body 读取与 V2 proven-type 路径负责）: " + sources);
        assertTrue(!sources.containsKey("model") && !sources.containsKey("br"),
                "框架注入型参数不标污: " + sources);
        Set<String> categories = WebFrameworkTaintSourceCollector.collectCategories(
                method("test", 5), code);
        assertTrue(categories.contains("HTTP_PARAMETER"), "POJO 隐式绑定细档为 HTTP_PARAMETER: " + categories);
    }

    @Test
    void obfuscatedControllerWithoutMethodAnnotationMarkedViaRequestSignature() {
        // 混淆构建可能剥离方法注解；controller 签名携带 HttpServletRequest 即视为 handler
        String code = "public class a {\n"
                + "  public Result a(JmreportDynamicDataSourceVo dbSource,\n"
                + "      jakarta.servlet.http.HttpServletRequest request) {\n"
                + "    return Result.ok();\n"
                + "  }\n"
                + "}";
        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(
                method("a", 2), code);
        assertTrue(sources.containsKey("dbSource"), "混淆 controller 的 POJO 形参应标污: " + sources);
        assertTrue(!sources.containsKey("request"), "request 对象不在此路径标污: " + sources);
    }

    @Test
    void nonHandlerPojoNotMarked() {
        String code = "public class Service {\n"
                + "  public void biz(JmreportDynamicDataSourceVo dbSource, int depth) {\n"
                + "    dao.run(dbSource);\n"
                + "  }\n"
                + "}";
        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(
                method("biz", 2), code);
        assertTrue(sources.isEmpty(), "非 handler、无 request 签名的方法不启用隐式绑定: " + sources);
    }

    @Test
    void frameworkCarrierTypesNotMarked() {
        String code = "import org.springframework.web.bind.annotation.*;\n"
                + "public class Foo {\n"
                + "  @GetMapping(\"/l\")\n"
                + "  public String list(java.util.List<String> rows,\n"
                + "      org.springframework.web.multipart.MultipartFile file,\n"
                + "      java.util.Locale locale) {\n"
                + "    return rows.toString();\n"
                + "  }\n"
                + "}";
        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(
                method("list", 3), code);
        assertTrue(!sources.containsKey("rows") && !sources.containsKey("file") && !sources.containsKey("locale"),
                "容器/上传/本地化等框架承载类型不启用隐式绑定: " + sources);
    }

    // ---- TODO-175：JAX-RS（javax.ws.rs / jakarta.ws.rs）注解入口 ----

    @Test
    void jaxrsBindingAnnotationsMapToCategories() {
        String code = "import javax.ws.rs.*;\n"
                + "@Path(\"/users\")\n"
                + "public class UserResource {\n"
                + "  @GET\n"
                + "  public String find(@QueryParam(\"q\") String q, @HeaderParam(\"X-A\") String ua,\n"
                + "      @CookieParam(\"sid\") String sid, @PathParam(\"id\") String id) {\n"
                + "    return ua + q + sid + id;\n"
                + "  }\n"
                + "}";
        Set<String> categories = WebFrameworkTaintSourceCollector.collectCategories(
                method("find", 4), code);
        assertEquals(new java.util.LinkedHashSet<>(Arrays.asList(
                "HTTP_PARAMETER", "HTTP_HEADER", "COOKIE", "PATH_VARIABLE")), categories);
        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(
                method("find", 4), code);
        assertTrue(sources.containsKey("q") && sources.containsKey("ua")
                        && sources.containsKey("sid") && sources.containsKey("id"),
                "JAX-RS 绑定形参全部标污: " + sources);
    }

    @Test
    void jaxrsEntityParamMarkedAsRequestBody() {
        // JAX-RS 资源方法无注解参数即请求体（entity body）
        String code = "import javax.ws.rs.*;\n"
                + "@Path(\"/orders\")\n"
                + "public class OrderResource {\n"
                + "  @POST\n"
                + "  public String create(OrderRequest body, @Context UriInfo uriInfo) {\n"
                + "    return service.create(body);\n"
                + "  }\n"
                + "}";
        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(
                method("create", 2), code);
        assertTrue(sources.containsKey("body"), "JAX-RS entity 形参按隐式请求体标污: " + sources);
        assertTrue(!sources.containsKey("uriInfo"), "@Context 注入形参不标污: " + sources);
    }

    @Test
    void jaxrsVerbImpliesHandlerForImplicitBinding() {
        String code = "import javax.ws.rs.*;\n"
                + "public class SearchResource {\n"
                + "  @POST\n"
                + "  @Path(\"/search\")\n"
                + "  public java.util.List<String> search(String keyword) {\n"
                + "    return repo.search(keyword);\n"
                + "  }\n"
                + "}";
        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(
                method("search", 1), code);
        assertTrue(sources.containsKey("keyword"),
                "动词注解（无 Spring mapping）方法的无注解参数按请求体标污: " + sources);
    }

    // ---- TODO-176：Struts2 动作入口（dvja 形态）----

    private static final String DVJA_PING_ACTION = "import com.opensymphony.xwork2.ActionSupport;\n"
            + "public class PingAction extends ActionSupport {\n"
            + "  private String ip;\n"
            + "  public void setIp(String ip) { this.ip = ip; }\n"
            + "  public String getIp() { return ip; }\n"
            + "  public String execute() throws Exception {\n"
            + "    Runtime.getRuntime().exec(\"ping \" + getIp());\n"
            + "    return SUCCESS;\n"
            + "  }\n"
            + "}";

    @Test
    void strutsActionSetterParamsMarkedAsHttpParameter() {
        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(
                method("setIp", 1), DVJA_PING_ACTION);
        assertTrue(sources.containsKey("ip"),
                "动作类 public setter 形参应按 params 拦截器绑定标污: " + sources);
        Set<String> categories = WebFrameworkTaintSourceCollector.collectCategories(
                method("setIp", 1), DVJA_PING_ACTION);
        assertTrue(categories.contains("HTTP_PARAMETER"), "Struts setter 细档为 HTTP_PARAMETER: " + categories);
        // TODO-186 字段流：execute 无参，但经绑定字段的访问器可读出外部输入——
        // setIp 存在时 getIp 播种为访问器伪源（dvja setter→字段→getter→sink 单方法闭环）
        Map<String, String> executeSources = WebFrameworkTaintSourceCollector.collect(
                method("execute", 0), DVJA_PING_ACTION);
        assertTrue(executeSources.containsKey("getIp"),
                "绑定字段访问器应播种伪源（setIp→getIp）: " + executeSources);
        assertTrue(!executeSources.containsKey("ip"),
                "裸字段名不作键（\\b 边界防 description 类名碰撞）: " + executeSources);
        Set<String> executeCategories = WebFrameworkTaintSourceCollector.collectCategories(
                method("execute", 0), DVJA_PING_ACTION);
        assertTrue(executeCategories.contains("HTTP_PARAMETER"),
                "访问器伪源细档为 HTTP_PARAMETER: " + executeCategories);
    }

    @Test
    void strutsAccessorSeedingOnlyForActionClassesAndBindableSetters() {
        // 注入型 setter（HttpServletRequest）不产生访问器伪源
        Map<String, String> injected = WebFrameworkTaintSourceCollector.collect(
                method("execute", 0),
                "import com.opensymphony.xwork2.interceptor.ServletRequestAware;\n"
                        + "import javax.servlet.http.HttpServletRequest;\n"
                        + "public class ProfileAction implements ServletRequestAware {\n"
                        + "  private HttpServletRequest request;\n"
                        + "  public void setServletRequest(HttpServletRequest request) { this.request = request; }\n"
                        + "  public String execute() { return \"ok\"; }\n"
                        + "}");
        assertTrue(!injected.containsKey("getServletRequest"),
                "注入回调 setter 不产生字段访问器伪源: " + injected);
        // 非动作类（POJO service）同名 setter 不播种
        Map<String, String> pojo = WebFrameworkTaintSourceCollector.collect(
                method("handle", 0),
                "public class OrderService {\n"
                        + "  public void setNote(String note) { this.note = note; }\n"
                        + "  private String note;\n"
                        + "  public String handle() { return \"ok\"; }\n"
                        + "}");
        assertTrue(pojo.isEmpty(), "非动作类不播种访问器伪源: " + pojo);
    }

    @Test
    void strutsActionContextGetParameterReadsMarked() {
        String code = "import com.opensymphony.xwork2.ActionContext;\n"
                + "public class BatchAction extends com.opensymphony.xwork2.ActionSupport {\n"
                + "  public String execute() throws Exception {\n"
                + "    String cmd = (String) ActionContext.getContext().getParameter(\"cmd\");\n"
                + "    Runtime.getRuntime().exec(cmd);\n"
                + "    return SUCCESS;\n"
                + "  }\n"
                + "}";
        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(
                method("execute", 0), code);
        assertTrue(sources.containsKey("cmd"),
                "ActionContext.getContext().getParameter() 读取应按 Web 输入标污: " + sources);
    }

    @Test
    void strutsServletRequestAwareInjectionFieldNotMarkedDirectly() {
        String code = "import com.opensymphony.xwork2.interceptor.ServletRequestAware;\n"
                + "import javax.servlet.http.HttpServletRequest;\n"
                + "public class ProfileAction implements ServletRequestAware {\n"
                + "  private HttpServletRequest request;\n"
                + "  public void setServletRequest(HttpServletRequest request) { this.request = request; }\n"
                + "  public void setName(String name) { this.name = name; }\n"
                + "  private String name;"
                + "}";
        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(
                method("setServletRequest", 1), code);
        assertTrue(!sources.containsKey("request"),
                "框架注入回调的 request 参数本身不标（后续 getParameter 调用按读方法口径覆盖）: " + sources);
        Map<String, String> nameSources = WebFrameworkTaintSourceCollector.collect(
                method("setName", 1), code);
        assertTrue(nameSources.containsKey("name"),
                "ServletRequestAware 动作的业务 setter 仍按绑定标污: " + nameSources);
    }

    @Test
    void nonActionClassSetterNotMarked() {
        String code = "public class ConfigService {\n"
                + "  private String timeout;\n"
                + "  public void setTimeout(String timeout) { this.timeout = timeout; }\n"
                + "  public String getTimeout() { return timeout; }\n"
                + "}";
        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(
                method("setTimeout", 1), code);
        assertTrue(sources.isEmpty(), "非动作类的 setter 不标污: " + sources);
        String listener = "public class UiListener implements java.awt.event.ActionListener {\n"
                + "  public void actionPerformed(java.awt.event.ActionEvent e) { } \n"
                + "}";
        Map<String, String> listenerSources = WebFrameworkTaintSourceCollector.collect(
                method("actionPerformed", 1), listener);
        assertTrue(listenerSources.isEmpty(),
                "implements ActionListener 不属于 Struts 动作识别（AST 精确匹配）: " + listenerSources);
    }

    // ---- J04-1：Netty / Vert.x / Solon / JFinal ----

    @Test
    void nettyChannelReadMessageParamMarked() {
        String code = "import io.netty.channel.ChannelHandlerContext;\n"
                + "import io.netty.channel.SimpleChannelInboundHandler;\n"
                + "public class TelnetHandler extends SimpleChannelInboundHandler<String> {\n"
                + "  protected void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {\n"
                + "    Runtime.getRuntime().exec(String.valueOf(msg));\n"
                + "  }\n"
                + "}";
        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(
                method("channelRead", 2), code);
        assertTrue(sources.containsKey("msg"), "Netty 入站消息形参应标污: " + sources);
        assertTrue(!sources.containsKey("ctx"), "ctx 为注入载体不标污: " + sources);
        Set<String> categories = WebFrameworkTaintSourceCollector.collectCategories(
                method("channelRead", 2), code);
        assertTrue(categories.contains("HTTP_BODY"), "Netty 消息细档为 HTTP_BODY: " + categories);
    }

    @Test
    void nettyNonHandlerContextMethodNotMarked() {
        String code = "public class Service {\n"
                + "  public void channelRead(String source, Object payload) {\n"
                + "    sink(payload);\n"
                + "  }\n"
                + "}";
        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(
                method("channelRead", 2), code);
        assertTrue(sources.isEmpty(), "非 ChannelHandlerContext 首参的 channelRead 不标污: " + sources);
    }

    @Test
    void vertxRoutingContextParamReadsMarked() {
        String code = "import io.vertx.ext.web.RoutingContext;\n"
                + "public class PingHandler implements io.vertx.ext.web.Handler<RoutingContext> {\n"
                + "  public void handle(RoutingContext ctx) {\n"
                + "    String cmd = ctx.request().getParam(\"cmd\");\n"
                + "    Runtime.getRuntime().exec(cmd);\n"
                + "  }\n"
                + "}";
        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(
                method("handle", 1), code);
        assertTrue(sources.containsKey("cmd"), "ctx.request().getParam 读取应标污: " + sources);
        assertTrue(!sources.containsKey("ctx"), "RoutingContext 为载体不标污: " + sources);
    }

    @Test
    void solonParamAndBodyBindingMarked() {
        String code = "import org.noear.solon.annotation.Controller;\n"
                + "import org.noear.solon.annotation.Mapping;\n"
                + "import org.noear.solon.annotation.Param;\n"
                + "import org.noear.solon.annotation.Body;\n"
                + "@Controller\n"
                + "public class ToolController {\n"
                + "  @Mapping(\"/ping\")\n"
                + "  public String ping(@Param(\"host\") String host, @Body String payload) throws Exception {\n"
                + "    return host + payload;\n"
                + "  }\n"
                + "}";
        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(
                method("ping", 2), code);
        assertTrue(sources.containsKey("host") && sources.containsKey("payload"),
                "Solon @Param/@Body 绑定形参应标污: " + sources);
        Set<String> categories = WebFrameworkTaintSourceCollector.collectCategories(
                method("ping", 2), code);
        assertTrue(categories.contains("HTTP_PARAMETER") && categories.contains("HTTP_BODY"),
                "Solon 绑定细档: " + categories);
    }

    @Test
    void solonMappingImpliesHandlerForImplicitBinding() {
        String code = "import org.noear.solon.annotation.*;\n"
                + "@Controller\n"
                + "public class SearchController {\n"
                + "  @Mapping(\"/search\")\n"
                + "  public java.util.List<String> search(String keyword) {\n"
                + "    return repo.search(keyword);\n"
                + "  }\n"
                + "}";
        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(
                method("search", 1), code);
        assertTrue(sources.containsKey("keyword"),
                "Solon @Mapping handler 的无注解参数按查询参数隐式绑定标污: " + sources);
    }

    @Test
    void mybatisParamAndMapStructMappingNotTreatedAsWebBinding() {
        // MyBatis @Param（org.apache.ibatis.annotations.Param）与 MapStruct @Mapping 不触发 Web 绑定
        String mybatis = "import org.apache.ibatis.annotations.Param;\n"
                + "public interface UserMapper {\n"
                + "  org.apache.ibatis.annotations.Select(\"select * from users where id = #{id}\")\n"
                + "  User findById(@Param(\"id\") String id);\n"
                + "}";
        Map<String, String> mybatisSources = WebFrameworkTaintSourceCollector.collect(
                method("findById", 1), mybatis);
        assertTrue(mybatisSources.isEmpty(), "MyBatis @Param 不标污: " + mybatisSources);
        String mapstruct = "import org.mapstruct.Mapping;\n"
                + "public interface UserConverter {\n"
                + "  @Mapping(target = \"name\", source = \"fullName\")\n"
                + "  UserDto toDto(UserEntity entity);\n"
                + "}";
        Map<String, String> mapstructSources = WebFrameworkTaintSourceCollector.collect(
                method("toDto", 1), mapstruct);
        assertTrue(mapstructSources.isEmpty(),
                "MapStruct @Mapping 不触发隐式绑定（FQN 防护）: " + mapstructSources);
    }

    @Test
    void jfinalGetParaReadsMarked() {
        String code = "import com.jfinal.core.Controller;\n"
                + "public class HostController extends Controller {\n"
                + "  public void ping() throws Exception {\n"
                + "    String ip = getPara(\"ip\");\n"
                + "    Runtime.getRuntime().exec(\"ping -c 1 \" + ip);\n"
                + "  }\n"
                + "}";
        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(
                method("ping", 0), code);
        assertTrue(sources.containsKey("ip"), "JFinal getPara 读取应标污: " + sources);
    }

    @Test
    void oldSpringCommandObjectBoundViaServletStyleGuard() {
        // XML 配置式一代：onSubmit(request, response, command, errors)——具体 command 类型经既有
        // Servlet 形参守卫隐式绑定（Object 基类签名属通用承载，按排除表口径不标）
        String code = "import javax.servlet.http.HttpServletRequest;\n"
                + "import javax.servlet.http.HttpServletResponse;\n"
                + "import org.springframework.validation.BindException;\n"
                + "public class UserFormController extends SimpleFormController {\n"
                + "  protected void onSubmit(HttpServletRequest request, HttpServletResponse response,\n"
                + "      UserForm command, BindException errors) throws Exception {\n"
                + "    dao.save(command);\n"
                + "  }\n"
                + "}";
        Map<String, String> sources = WebFrameworkTaintSourceCollector.collect(
                method("onSubmit", 4), code);
        assertTrue(sources.containsKey("command"),
                "老 Spring 表单 command 对象应按隐式绑定标污: " + sources);
        assertTrue(!sources.containsKey("request") && !sources.containsKey("errors"),
                "request/BindException 为框架载体不标污: " + sources);
    }
}
