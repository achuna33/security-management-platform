package com.codeaudit.code_audit_backend.scan.inventory;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/**
 * 入口巡检轨道（TODO-191 PR-A）的项目级入口清单条目——「哪个方法以什么形态对外暴露」。
 *
 * <p>与既有入口类产物的分工：{@code WebFrameworkTaintSourceCollector} 产出方法内污点变量表
 * （污点核消费），{@code FrameworkConfigEntryRegistry.ConfigEntry} 只覆盖配置声明式入口
 * （web.xml/struts/spring-xml/dubbo）；本结构是两者的注解式补全——入口方法 + 框架 +
 * 路由 + 参数画像 + 优先级，供入口巡检编排器（PR-B）作为审计单元消费。</p>
 *
 * <p>清单语义是「尽力而为的过近似」：识别不了的入口不出清单（漏报入口=漏检，登记边界），
 * 多识别的入口只消耗巡检 token 不产生错误结论（由巡检守门兜底）。</p>
 */
@Data
public class EntryRecord {

    /** 入口识别来源（同类内可并存多种形态时取首个命中）。 */
    public enum EntryKind {
        ANNOTATION_ROUTE,    // Spring MVC / JAX-RS / Solon 注解路由
        SERVLET_VERB,        // HttpServlet/Servlet 的 doGet/doPost/service 等动词方法
        SERVLET_PUBLIC,      // HttpServlet 子类的公开非生命周期方法（过近似：管理面板类自定义入口）
        STRUTS_ACTION,       // ActionSupport/Action 的公开动作方法（execute 等）
        SPRING_XML_FORM,     // SimpleFormController 系 XML 配置式控制器（onSubmit/handleRequestInternal）
        VERTX_HANDLER,       // Vert.x RoutingContext 处理方法
        NETTY_HANDLER,       // Netty channelRead/messageReceived
        JFINAL_ACTION,       // JFinal Controller 公开方法
        CONFIG_DECLARED,     // 配置声明式入口（FrameworkConfigEntryRegistry 并轨，PR-F 接入）
        // ── TODO-212/PR-H（TODO-220）：非 HTTP 入口（无会话上下文——越权高危面）──
        MQ_LISTENER,         // @RabbitListener/@KafkaListener/@JmsListener/@StreamListener 消费者
        SCHEDULED_JOB,       // @Scheduled / Quartz Job 定时任务
        RPC_SERVICE,         // Dubbo @Service / gRPC BindableService 服务端方法（import 门控）
        GRAPHQL_RESOLVER,    // GraphQLResolver / @QueryMapping/@MutationMapping/@SchemaMapping
        // ── round2 修复（2026-11-17，miss-analysis 杠杆 6 最小形态，开关默认关）──
        DATA_DRIVEN_EXEC     // 数据驱动反射执行点：invokeTarget/glueSource 类字段的消费端（Method.invoke 包裹器）
    }

    private String framework;
    private EntryKind entryKind;
    /** GET/POST/...（RequestMapping 无 method 属性或非 HTTP 形态时为空）。 */
    private String httpMethod;
    /** 尽力拼接的路由片段（类级前缀 + 方法级值；无路由形态为空）。 */
    private String route;
    private String className;
    private String classFqn;
    private String methodName;
    /** 与调用图/检测器同形的锚：filePath#methodName#beginLine。 */
    private String logicalId;
    private String filePath;
    private int line;
    private ParamProfile paramProfile = new ParamProfile();
    private int priorityScore;
    private String language;
    private java.util.Map<String, Object> transportBinding = new java.util.TreeMap<String, Object>();
    private List<java.util.Map<String, Object>> mountChain = new ArrayList<java.util.Map<String, Object>>();
    private List<java.util.Map<String, Object>> controlBindings = new ArrayList<java.util.Map<String, Object>>();
    private List<String> provenance = new ArrayList<String>();

    /** 入口参数画像——巡检优先级排序信号（PR-B 消费），非结论。 */
    @Data
    public static class ParamProfile {
        /** 形参名 id-like 且为 Web 绑定注解注入（IDOR 高危信号）。 */
        private boolean takesExternalId;
        /** 形参名角色类且为 Web 绑定注解注入（垂直越权高危信号）。 */
        private boolean takesRoleParam;
        /** 写操作：HTTP 动词为写，或命令式方法名（save/delete/wipe...）。 */
        private boolean writeOperation;
        /** 路由/方法名/类名含 admin 面（管理入口信号）。 */
        private boolean adminFlavored;
        /**
         * 中间件形态（基准评测 2026-10-30 发现的打分缺口）：参数为 HandlerFunc/
         * Handler/MiddlewareFunc 的控制面函数——鉴权中间件正是巡检目标的控制层，
         * 函数名中性（如 RequireToken 无 auth 字样）时画像四信号全空、score=1 被
         * 默认 floor=3 过滤（echo 盲区样本漏审的根因）。中间件形态 +2 兜底过 floor。
         */
        private boolean middlewareShaped;
        /**
         * TODO-212/PR-H（TODO-220）：非 HTTP 入口（MQ/定时/RPC/GQL）——无会话上下文，
         * 鉴权假设与数据属主须显式论证（优先级加权 + prompt 注入）。
         */
        private boolean noSessionContext;
        /** Web 绑定注解注入的形参名清单（供巡检 prompt 呈现）。 */
        private List<String> injectedParams = new ArrayList<String>();
        /**
         * V2 参数事实（AVUL-SAST-00022004 整改·参数级校准）：Web 绑定注解的别名值清单
         * （@RequestParam("file") 的 "file"；与形参名同名不重复记）。请求侧参数名的
         * 权威来源——形参名与注解别名不同时（@RequestParam("file") MultipartFile upload），
         * 仅形参名清单会漏掉真实字段名。
         */
        private List<String> paramAliases = new ArrayList<String>();
        /**
         * V2 参数事实：存在对象绑定形参（@RequestBody/@ModelAttribute/BeanParam/无 Web
         * 绑定注解的复杂类型）——请求参数键来自 DTO 字段/任意键，签名层不可枚举，
         * 参数级一致性校验对这类入口不裁决（只校路径与动词）。
         */
        private boolean objectBoundParams;
        /**
         * 参数事实提取器版本：2=含别名与对象绑定标记。旧清单（version&lt;2 或字段缺失）
         * 缺别名信息，参数级校验自动跳过——防 @RequestParam 别名形参被形参名误拦。
         */
        private int paramFactsVersion;
        /**
         * TODO-227 / W1：路径变量绑定形参名清单（@PathVariable / @PathParam）——纯事实产出，
         * 默认口径不参与计分；scoring-v2 开启时路径变量不论命名一律视为外部标识。
         */
        private List<String> pathBoundParams = new ArrayList<String>();
        /**
         * TODO-227 / W1（scoring-v2）：读取类入口——GET 且方法名或路由含导出 / 下载 / 检索 /
         * 列表 / 明细 / 追踪等语义词。默认口径恒 false。
         */
        private boolean dataScopeRead;
    }
}
